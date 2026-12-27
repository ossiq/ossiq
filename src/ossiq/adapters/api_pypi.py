"""
Implementation of Package Registry API client for PyPI
"""

import logging
from collections.abc import Iterable, Mapping

import requests
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion
from packaging.version import Version as PackagingVersion

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.adapters.detectors import is_repository_root_url
from ossiq.adapters.package_managers.api_pypi import batch_fetch_info, json_api_root, run_info_batch
from ossiq.clients.batch import BatchClient, BatchRunSummary
from ossiq.clients.client_pypi import (
    MetadataSource,
    PypiMetadataFileBatchStrategy,
    PypiSimpleIndexBatchStrategy,
    PypiWheelMetadataBatchStrategy,
    metadata_source,
)
from ossiq.clients.common import PrefixAuth, credential_for, make_session
from ossiq.domain.common import CapReach, ConstraintType, ProjectPackagesRegistry, RegistryCredential, RegistryStatus
from ossiq.domain.diagnostics import SourceFetch
from ossiq.domain.package import Package
from ossiq.domain.provenance import TrustTier
from ossiq.domain.requirement_scope import RequirementScope
from ossiq.domain.version import (
    VERSION_DIFF_BUILD,
    VERSION_DIFF_MAJOR,
    VERSION_DIFF_MINOR,
    VERSION_DIFF_PATCH,
    VERSION_DIFF_PRERELEASE,
    VERSION_INVERSED_DIFF_TYPES_MAP,
    VERSION_LATEST,
    VERSION_NO_DIFF,
    PackageVersion,
    VersionsDifference,
    create_version_difference_no_diff,
)
from ossiq.settings import Settings
from ossiq.solver.pep508 import applicable_requirements
from ossiq.solver.range_widening import widen_pypi_range
from ossiq.solver.version_matchers import pypi_version_satisfies_specifier
from ossiq.timeutil import parse_iso_datetime

logger = logging.getLogger(__name__)

PYPI_REGISTRY_FRONT = "https://pypi.org"


def pypi_registry_status(project_status: dict[str, str] | None) -> RegistryStatus | None:
    """Map a parsed PEP 792 project status onto `RegistryStatus`.

    Args:
        project_status: The `{"status": ..., "reason"?: ...}` object from the Simple API, or None
            when that request failed.

    Returns:
        `ACTIVE` when the index declares no status (PEP 792 lets it omit one for an active
        project), `None` when the request failed or the status is not one this code knows. Not
        guessing `ACTIVE` for an unknown value keeps a future status from reading as healthy.
    """
    if project_status is None:
        return None
    declared = project_status.get("status")
    if declared is None:
        return RegistryStatus.ACTIVE
    try:
        return RegistryStatus(declared)
    except ValueError:
        logger.debug("Unrecognised PEP 792 project status %r", declared)
        return None


def is_valid_pep440_version(version_str: str) -> bool:
    """
    Check if a version string is valid PEP 440.

    Returns False for legacy versions like "0.1dev-r1716" that don't
    conform to modern PEP 440 specification.

    Args:
        version_str: Version string to validate

    Returns:
        True if valid PEP 440, False otherwise
    """
    try:
        PackagingVersion(version_str)
        return True
    except InvalidVersion:
        return False


REPO_URL_KEYS: tuple[str, ...] = ("repository", "source", "source code", "sourcecode", "code")
"""project_urls keys that name the repository outright, lowercased, most explicit first. Checked
before any URL-shape guess so a project that says where its source lives is always believed."""


def get_repo_url(project_urls: dict | None) -> str | None:
    """Find the source repository among a PyPI project's declared URLs.

    PyPI has no required key for it, and the three exact-case keys this used to check missed the
    majority of real projects: `rich` and `coverage` file theirs under "Homepage", `pandas` uses a
    lowercase "repository", `semver` calls it "GitHub Homepage". Each miss cost that package every
    maintenance and activity signal, silently — a scan cannot fetch a repository it never found.

    Args:
        project_urls: The `info.project_urls` mapping from the PyPI JSON API.

    Returns:
        The repository URL, or None when no entry names or looks like one.
    """
    if not project_urls:
        return None

    normalized = {str(key).strip().lower(): value for key, value in project_urls.items() if value}

    for key in REPO_URL_KEYS:
        if key in normalized:
            return normalized[key]

    # No key named it, so fall back to shape: any entry pointing at a repository root. Sub-pages
    # (Issues, Releases, Changelog) share the host but carry a third path segment, so they cannot
    # be mistaken for the repository itself.
    for value in normalized.values():
        if is_repository_root_url(value):
            return value

    return None


def detect_pypi_install_execution(release_files: list[dict]) -> tuple[bool | None, str | None]:
    """Return (runs_code_at_install, reason) from a PyPI release's file list.

    A source distribution invokes the build backend during install; a wheel is unpack-only. Both
    present means the resolved artifact depends on interpreter/platform, so the signal is unknown."""

    packagetypes = {f.get("packagetype") for f in release_files}
    has_wheel = "bdist_wheel" in packagetypes
    has_sdist = "sdist" in packagetypes

    if has_sdist and not has_wheel:
        return True, "PyPI source distribution build"
    if has_wheel and not has_sdist:
        return False, None

    return None, None


def earliest_upload_iso(release_files: list[dict]) -> str | None:
    """Return the upload time of the release's earliest file, as PyPI wrote it.

    The earliest file is when the version first became installable, and it is what an installer's
    release-age gate checks: uv's `exclude-newer` keeps a version while any one of its files
    predates the cutoff. PyPI usually lists files in upload order, but not always.
    """
    dated = [
        (parsed, raw)
        for f in release_files
        if (parsed := parse_iso_datetime(raw := f.get("upload_time_iso_8601"))) is not None
    ]
    return min(dated)[1] if dated else None


def pypi_trust_tier(release_files: list[dict], provenance: Mapping[str, str | None] | None) -> TrustTier | None:
    """The build evidence PyPI holds for one release.

    PyPI accepts attestations only from Trusted Publishing, so an attested file is a
    trusted-publisher file. A release counts as attested only when *every* file is: a file added
    later with a stolen token carries no attestation.

    Args:
        release_files: The release's entries from the legacy JSON `releases` map.
        provenance: Provenance URL per file name from the Simple API page; None when that page could
            not be read.

    Returns:
        The tier, or None when the page is unavailable or does not list one of the files. The two
        sources disagree there (or one is stale), and either way the release stays unjudged.
    """
    if provenance is None or not release_files:
        return None
    attested: list[bool] = []
    for entry in release_files:
        filename = entry.get("filename")
        if not isinstance(filename, str) or filename not in provenance:
            return None
        attested.append(bool(provenance[filename]))
    return TrustTier.TRUSTED_PUBLISHER if all(attested) else TrustTier.NONE


def latest_release(releases: dict[str, list[dict]]) -> str | None:
    """Return the version a scan treats as latest, from the releases a Simple page lists.

    That is the highest release not fully yanked (any release, when all are), stepped back from a
    prerelease by `latest_stable_version`.

    Returns:
        The version as the page spells it, or None when it lists no usable release.
    """
    published = {version: files for version, files in releases.items() if files and is_valid_pep440_version(version)}
    live = {version: files for version, files in published.items() if not all(f.get("yanked") for f in files)}
    candidates = live or published
    if not candidates:
        return None
    return PackageRegistryApiPypi.latest_stable_version(max(candidates, key=PackagingVersion), releases)


class PackageRegistryApiPypi(AbstractPackageRegistryApi):
    """Package registry API client for PyPI."""

    package_registry = ProjectPackagesRegistry.PYPI
    settings: Settings

    # What each registry document is turned into on arrival; the document itself is not kept, since
    # holding every one cost about 1.3 MB a package.
    packages: dict[str, Package]
    releases: dict[str, list[PackageVersion]]

    @staticmethod
    def compare_versions(v1: str, v2: str) -> int:
        """
        Compare two versions following PEP 440.

        Invalid versions should be filtered out by is_valid_pep440_version() before
        reaching this method. If invalid versions slip through other paths, this will
        raise InvalidVersion to be caught at the view layer.

        Args:
            v1: First version string
            v2: Second version string

        Returns:
            -1 if v1 < v2
             0 if v1 == v2
             1 if v1 > v2

        Raises:
            InvalidVersion: If either version string is not valid PEP 440
        """
        ver1 = PackagingVersion(v1)
        ver2 = PackagingVersion(v2)

        if ver1 < ver2:
            return -1
        if ver1 > ver2:
            return 1
        return 0

    @staticmethod
    def calculate_pep440_diff_index(v1: PackagingVersion, v2: PackagingVersion) -> int:
        """
        Calculate the most significant difference between two PEP 440 versions.

        Compares release, pre-release, then post/dev components in that order of
        significance — see the inline comments below for the exact precedence.

        Args:
            v1: First parsed PEP 440 version
            v2: Second parsed PEP 440 version

        Returns:
            Diff index constant indicating the most significant difference level
        """
        # Guard: ensure both versions have release tuples
        if not (v1.release and v2.release):
            return VERSION_NO_DIFF

        # Compare release components (major.minor.patch...)
        r1, r2 = v1.release, v2.release

        # Major version differs
        if r1[0] != r2[0]:
            return VERSION_DIFF_MAJOR

        # Minor version differs (if both have it)
        if len(r1) > 1 and len(r2) > 1 and r1[1] != r2[1]:
            return VERSION_DIFF_MINOR

        # Patch version differs (if both have it)
        if len(r1) > 2 and len(r2) > 2 and r1[2] != r2[2]:
            return VERSION_DIFF_PATCH

        # Any other release segment differs
        if r1 != r2:
            return VERSION_DIFF_PATCH

        # Pre-release differs (alpha, beta, rc)
        if v1.pre != v2.pre:
            return VERSION_DIFF_PRERELEASE

        # Post-release or dev differs
        if v1.post != v2.post or v1.dev != v2.dev:
            return VERSION_DIFF_BUILD

        # Versions are identical
        return VERSION_NO_DIFF

    @staticmethod
    def difference_versions(v1_str: str | None, v2_str: str | None) -> VersionsDifference:
        """
        Calculate version difference using PEP 440 (Python packaging) semantics.

        Invalid versions should be filtered out by is_valid_pep440_version() before
        reaching this method. If invalid versions slip through other paths, this will
        raise InvalidVersion to be caught at the view layer.

        Args:
            v1_str: First version string (e.g., installed version)
            v2_str: Second version string (e.g., latest version)

        Returns:
            VersionsDifference with categorized diff index

        Raises:
            InvalidVersion: If either version string is not valid PEP 440
        """
        # Handle None/empty versions
        if not v1_str or not v2_str:
            return create_version_difference_no_diff(v1_str, v2_str)

        # Optimize: check string equality before parsing
        if v1_str == v2_str:
            return VersionsDifference(
                v1_str, v2_str, VERSION_LATEST, diff_name=VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_LATEST]
            )

        # Parse versions (may raise InvalidVersion for invalid strings)
        v1 = PackagingVersion(v1_str)
        v2 = PackagingVersion(v2_str)

        # Calculate the difference
        diff_index = PackageRegistryApiPypi.calculate_pep440_diff_index(v1, v2)

        return VersionsDifference(str(v1), str(v2), diff_index, diff_name=VERSION_INVERSED_DIFF_TYPES_MAP[diff_index])

    def __init__(self, settings: Settings, credentials: Mapping[str, RegistryCredential] | None = None):
        """Build the registry client.

        Args:
            settings: Run settings, with the index URLs to ask.
            credentials: What the package manager's config sends to an index, by URL prefix. Attached to a
                request only when its URL sits under a prefix, so pypistats never sees an index's login.
        """
        self.settings = settings
        self.session = make_session(settings.http_pool_size)
        self.credentials = credentials or {}
        # Only with something to send: a session's `auth` turns `.netrc` off for it.
        if self.credentials:
            self.session.auth = PrefixAuth(self.credentials)
        self.packages = {}
        self.releases = {}
        self.unavailable = {}
        # The Simple API is the one a scan cannot do without: it lists the releases the installer sees.
        self.registry_url = settings.pypi_simple_url
        # Raw requires_dist per release, as published; what applies is decided per read, under the
        # scope in force, so a scope set after a warm-up still takes effect.
        self._version_requires_raw: dict[tuple[str, str], list[str]] = {}
        self._version_requires_cache: dict[tuple[str, str], dict[str, str]] = {}
        # PEP 792 status per package, from the Simple API page.
        self._project_status: dict[str, dict[str, str]] = {}
        # PEP 740 provenance URL per file name, from the same page; a package missing here has no verdict.
        self._release_provenance: dict[str, dict[str, str | None]] = {}
        self._index_strategy = PypiSimpleIndexBatchStrategy(
            self.session, self.registry_url, settings.pypi_extra_index_urls, settings.pypi_package_indexes
        )
        self._index_batch_client = BatchClient(self._index_strategy)
        # Where a release's metadata can be read from when the JSON API has none, from the same page.
        self._metadata_sources: dict[tuple[str, str], MetadataSource] = {}
        # Packages whose Simple page this adapter has read, so that `release_infos` need not read it again.
        self._paged: set[str] = set()
        # Releases asked for whose requirements no source could give, so that an empty list is not read as "none".
        self.unread_requires: set[tuple[str, str]] = set()

    def __repr__(self):
        return "<PackageRegistryApiPypi instance>"

    def registry_credential_for(self, url: str) -> RegistryCredential | None:
        return credential_for(url, self.credentials)

    @staticmethod
    def all_releases_yanked(releases: dict) -> bool:
        """True when every published PyPI release is yanked - a package-wide "do not use"."""
        published = [files for files in releases.values() if files]
        return bool(published) and all(all(file.get("yanked") for file in files) for files in published)

    @staticmethod
    def latest_stable_version(info_version: str, releases: dict) -> str:
        """Return the newest installable stable version, falling back from `info_version` when
        it's a prerelease.

        Args:
            info_version: PyPI's `info.version` — the maintainer's most recent upload, which may
                itself be a prerelease.
            releases: The `releases` mapping from the same PyPI JSON payload.

        Returns:
            The newest non-prerelease, non-yanked version among `releases` (as the exact string
            key PyPI published it under — never a `packaging.Version`-normalized rewrite, since
            callers match this against raw release keys by string equality), or `info_version`
            unchanged if it's already stable, unparseable, or no such stable release exists.
        """
        try:
            if not PackagingVersion(info_version).is_prerelease:
                return info_version
        except InvalidVersion:
            return info_version

        stable: list[tuple[PackagingVersion, str]] = []
        for raw, release_files in (releases or {}).items():
            # Skip versions with no files (removed/traceless) and fully-yanked versions - pip
            # won't silently install either, so neither is a usable "latest".
            if not release_files or all(f.get("yanked") for f in release_files):
                continue
            try:
                parsed = PackagingVersion(raw)
            except InvalidVersion:
                continue
            if not parsed.is_prerelease:
                stable.append((parsed, raw))
        return max(stable)[1] if stable else info_version

    @staticmethod
    def map_raw_to_package(name: str, data: dict, project_status: dict[str, str] | None = None) -> Package:
        info = data["info"]
        return Package(
            registry=ProjectPackagesRegistry.PYPI,
            # NOTE: package_name could be uppercase like Jinja2
            name=name,
            # PyPI has no alias support, so canonical_name always equals name
            canonical_name=name,
            latest_version=PackageRegistryApiPypi.latest_stable_version(info["version"], data.get("releases") or {}),
            next_version=None,
            repo_url=get_repo_url(info.get("project_urls", {})),
            author=info.get("author"),
            homepage_url=info.get("home_page"),
            description=info.get("summary"),
            package_url=info.get("package_url"),
            classifiers=info.get("classifiers") or [],
            all_releases_yanked=PackageRegistryApiPypi.all_releases_yanked(data.get("releases") or {}),
            registry_status=pypi_registry_status(project_status),
            deprecation_message=(project_status or {}).get("reason"),
            # license intentionally omitted — PyPI classifiers map is unreliable
            # (e.g. "BSD License" → BSD-2-Clause, wrong for BSD-3-Clause packages like Django).
            # ScanRecord falls back to the repository's license from changelog IQ, which is accurate.
            # maintainers_count omitted — PyPI only exposes author_email metadata,
            # not actual upload collaborators. npm exposes real accounts; PyPI does not.
        )

    def fetch_downloads_recent(self, package_name: str) -> int | None:
        """Fetch last-month download count from pypistats.org."""
        try:
            resp = self.session.get(
                f"{self.settings.pypistats_api_url}/packages/{package_name}/recent",
                timeout=5,
            )
            if resp.ok:
                return resp.json().get("data", {}).get("last_month")
        except (requests.RequestException, ValueError):
            pass
        return None

    def packages_info_batch(self, names: list[str]) -> SourceFetch[dict[str, Package]]:
        """Fetch each package's Simple page and its latest release's `info`; stored or unavailable names cost nothing.

        A package no index serves is reported unavailable; a latest release with no readable metadata is stored bare.
        """
        to_fetch = [n for n in names if n not in self.packages and n not in self.unavailable]
        if not to_fetch:
            return self.fetch_result(names, BatchRunSummary())
        pages = {name: page for chunk in self._index_batch_client.run_batch(to_fetch) for name, page in chunk.items()}
        summary = self._index_batch_client.last_summary
        latest = {name: latest_release(page.releases) for name, page in pages.items()}
        for name, page in pages.items():
            self.remember_sources(name, page.releases)
        infos = self.release_infos([(name, version) for name, version in latest.items() if version])
        for name, page in pages.items():
            if (version := latest[name]) is None:
                continue
            self._project_status[name] = page.status
            self._release_provenance[name] = page.provenance
            info = infos.get((name, version), {})
            self.store_project(name, {"info": {**info, "version": version}, "releases": page.releases})
        return self.fetch_result(names, summary)

    def registry_url_for(self, name: str) -> str:
        pin = self.settings.pypi_package_indexes.get(canonicalize_name(name))
        return self._index_strategy.asked_at.get(name) or pin or self.registry_url

    def json_root_for(self, name: str) -> str | None:
        """The JSON API root of the index serving *name*: the setting, if set, for the default index, else a guess.

        The guess is what keeps `OSSIQ_PYPI_SIMPLE_URL` set alone from being paired with pypi.org's JSON API.
        """
        url = self.registry_url_for(name)
        if url == self.registry_url and "pypi_json_url" in self.settings.model_fields_set:
            return self.settings.pypi_json_url
        return json_api_root(url)

    def remember_sources(self, name: str, releases: dict[str, list[dict]]) -> None:
        """Note where each release of *name* can have its metadata read from, for `release_infos`."""
        self._paged.add(name)
        for version, files in releases.items():
            if (source := metadata_source(files)) is not None:
                self._metadata_sources[(name, version)] = source

    def release_infos(self, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
        """Return `info` per release from the JSON API, else `.metadata`, else the wheel.

        A release none of them describes is left out and added to `unread_requires`.

        Args:
            pairs: The releases to look up.
        """
        if self.settings.pypi_extra_index_urls:
            # With extras, only a package's page says which index serves it: read it before any JSON API is
            # asked, or a name only an extra index serves would be asked about at the default index's.
            self.read_pages([name for name, _ in pairs])
        roots: dict[str | None, list[tuple[str, str]]] = {}
        for pair in pairs:
            roots.setdefault(self.json_root_for(pair[0]), []).append(pair)
        infos: dict[tuple[str, str], dict] = {}
        for root, group in roots.items():
            infos.update(batch_fetch_info(group, self.session, root))
        missing = [pair for pair in pairs if pair not in infos]
        self.read_pages([name for name, _ in missing])
        infos.update(self.infos_from_files(missing))
        # Reported, so "unread" is not taken for "no dependencies".
        self.unread_requires |= set(pairs) - infos.keys()
        self.unread_requires -= infos.keys()
        return infos

    def read_pages(self, names: list[str]) -> None:
        """Read the Simple page of each name not read yet, noting where its metadata lives and which index serves it."""
        unread = sorted({name for name in names if name not in self._paged and name not in self.unavailable})
        if not unread:
            return
        for chunk in self._index_batch_client.run_batch(unread):
            for name, page in chunk.items():
                self.remember_sources(name, page.releases)
        self.unavailable.update(self._index_batch_client.last_summary.failed_items)

    def infos_from_files(self, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
        """Read each release's metadata from its `.metadata` file (PEP 658), else from its wheel's zip directory."""
        sources = {pair: source for pair in pairs if (source := self._metadata_sources.get(pair)) is not None}
        infos = run_info_batch(
            PypiMetadataFileBatchStrategy(self.session),
            [(*pair, source.metadata_url) for pair, source in sources.items() if source.metadata_url],
        )
        wheels = [
            (*pair, source.wheel_url) for pair, source in sources.items() if source.wheel_url and pair not in infos
        ]
        infos.update(run_info_batch(PypiWheelMetadataBatchStrategy(self.session), wheels))
        for pair in pairs:
            if pair not in infos:
                logger.debug(
                    "No requirements for %s %s: %s",
                    *pair,
                    "its files offer no .metadata file or wheel to read"
                    if pair not in sources
                    else "its wheel could not be read and the index serves no .metadata file",
                )
        return infos

    def fetch_requires_dist(self, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]]:
        """The raw `requires_dist` of each (name, version); a release whose metadata could not be read is left out."""
        return {pair: info.get("requires_dist") or [] for pair, info in self.release_infos(pairs).items()}

    def unread_requirements(self) -> frozenset[tuple[str, str]]:
        return frozenset(self.unread_requires)

    def store_project(self, name: str, data: dict) -> None:
        """Turn one registry document into its Package and releases, then let the document go."""
        self.packages[name] = self.map_raw_to_package(name, data, self._project_status.get(name))
        self.releases[name] = list(self.build_package_versions(name, data))

    def package_versions(self, package_name: str) -> list[PackageVersion]:
        """
        Fetch PyPI versions for a given package, served from what `packages_info_batch` stored
        and fetching if not stored yet.
        """
        if package_name not in self.releases and package_name not in self.unavailable:
            self.packages_info_batch([package_name])
        return list(self.releases.get(package_name, []))

    def build_package_versions(self, package_name: str, data: dict) -> Iterable[PackageVersion]:
        """
        Build the PyPI versions of a package from its registry document.

        PyPI's main endpoint omits dependency info for older versions, and fetching it
        per-version is expensive — so only the latest version's dependencies are populated here.
        """
        info = data["info"]
        releases = data.get("releases") or {}

        latest_version_dependencies = info.get("requires_dist") or []

        for version, release_files in releases.items():
            if not release_files:
                # No files for this version, maybe a yanked/removed version with no trace.
                continue

            # WARNING: Ignoring invalid/legacy versions (pre-PEP 440)
            if not is_valid_pep440_version(version):
                continue

            published_date_iso = earliest_upload_iso(release_files)

            # A version is considered yanked if all its files are yanked.
            is_yanked = all(f.get("yanked") for f in release_files)
            runs_code_at_install, install_exec_reason = detect_pypi_install_execution(release_files)

            # requires_python is per-file but consistent across files for a given version.
            requires_python = next(
                (f.get("requires_python") for f in release_files if f.get("requires_python")),
                None,
            )

            # Only the latest version has requires_dist in the main response.
            dependencies = {}
            if version == info["version"]:
                # This is a list of strings, convert it to the dict format like npm's.
                dependencies = {dep: "" for dep in latest_version_dependencies}
                # Zero-cost cache warmup: populate _version_requires_raw from data we already have.
                self._version_requires_raw.setdefault((package_name, version), list(latest_version_dependencies))

            # PyPI API gap: No equivalent for 'unpublished_date_iso'.
            yield PackageVersion(
                version=version,
                published_date_iso=published_date_iso,
                declared_dependencies=dependencies,
                license=info.get("license"),
                description=info.get("summary"),
                package_url=f"{PYPI_REGISTRY_FRONT}/project/{package_name}/{version}/",
                is_yanked=is_yanked,
                unpublished_date_iso=None,
                is_prerelease=PackagingVersion(version).is_prerelease,
                runtime_requirements={"python": requires_python} if requires_python else None,
                runs_code_at_install=runs_code_at_install,
                install_execution_reason=install_exec_reason,
                trust_tier=pypi_trust_tier(release_files, self._release_provenance.get(package_name)),
            )

    def package_version_requires(self, package_name: str, version: str) -> dict[str, str]:
        """Return {normalized_dep_name: version_specifier} for a specific published version.

        Only requirements that apply to this project are returned: those gated on an extra the
        package does not enable, or on a marker no supported environment reaches, are left out.
        Returns empty dict if the version is not found or has no runtime dependencies.
        """
        key = (package_name, version)
        if key not in self._version_requires_cache:
            if key not in self._version_requires_raw:
                self._version_requires_raw[key] = self.fetch_requires_dist([key]).get(key, [])
            self._version_requires_cache[key] = self.applicable_requires(key)
        return self._version_requires_cache[key]

    @staticmethod
    def rewrite_specifier(
        specifier: str | None,
        new_version: str,
        constraint_type: ConstraintType | None = None,
        reach: CapReach = CapReach.LINE,
    ) -> str | None:
        """Rewrite a PyPI version specifier for an updated package version.

        When the return value equals the input specifier, no manifest edit is needed — callers
        should skip pyproject.toml edits and pass the package to --upgrade-package on uv lock
        instead.

        Returns:
            DECLARED (>=x): unchanged — lockfile-only update.
            PINNED (==x.y.z): rewritten to ==new_version.
            NARROWED, a single ~=: preserves the N-part format using parts of new_version, and ends there
                when `reach` says so and the range has to widen.
            NARROWED other (compound, ==x.*, !=, etc.): unchanged while it admits new_version, else widened
                to admit it, since a pin would freeze the package out of later updates; ==new_version when
                it cannot be widened (see widen_pypi_range).
            OVERRIDE / ADDITIVE: unchanged — managed by external tooling.
        """
        if constraint_type in (ConstraintType.DECLARED, ConstraintType.OVERRIDE, ConstraintType.ADDITIVE):
            return specifier

        if constraint_type == ConstraintType.PINNED:
            return f"=={new_version}"

        # NARROWED: try to preserve ~= operator
        if specifier and specifier.startswith("~=") and "," not in specifier:
            old_parts = specifier[2:].strip().split(".")
            public = new_version.partition("+")[0]  # only `==` may name a local version
            new_parts = public.split(".")
            result_parts = new_parts[: len(old_parts)]
            while len(result_parts) < len(old_parts):
                result_parts.append("0")
            capped = reach is CapReach.VERSION and not pypi_version_satisfies_specifier(new_version, specifier)
            return f"~={'.'.join(result_parts)}{f',<={public}' if capped else ''}"

        # Other NARROWED (compound >=x,<y, ==x.*, !=x, <x, etc.)
        return (widen_pypi_range(specifier, new_version, reach) if specifier else None) or f"=={new_version}"

    def warmup_version_requires(self, pairs: list[tuple[str, str]]) -> None:
        """Batch-fetch requires_dist for (package, version) pairs not yet in the cache.

        Uses the existing parallel batch client — replaces N sequential HTTP calls
        (one per simulate_single invocation) with a single parallel prefetch.
        """
        missing = [p for p in pairs if p not in self._version_requires_raw]
        if not missing:
            return
        raw = self.fetch_requires_dist(missing)
        for key in missing:
            self._version_requires_raw[key] = raw.get(key, [])

    def use_requirement_scope(self, scope: RequirementScope) -> None:
        """Read declared requirements under *scope*; what was parsed under the previous one is dropped."""
        super().use_requirement_scope(scope)
        self._version_requires_cache.clear()

    def applicable_requires(self, key: tuple[str, str]) -> dict[str, str]:
        """Filter the raw requires_dist of a (package, version) pair through the scope in force."""
        scope = self.requirement_scope
        return applicable_requirements(self._version_requires_raw[key], scope.extras_for(key[0]), scope.python_floor)
