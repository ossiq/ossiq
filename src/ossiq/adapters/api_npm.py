"""
Implementation of Package Registry API client for NPM
"""

import functools
import json
import logging
import re
from base64 import b64decode
from collections.abc import Iterable, Mapping
from datetime import datetime
from importlib.resources import files

import requests
import semver
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.clients.batch import BatchClient
from ossiq.clients.client_npm import NpmBatchStrategy
from ossiq.clients.common import PrefixAuth, credential_for, make_session
from ossiq.domain.common import ConstraintType, ProjectPackagesRegistry, RegistryCredential, RegistryStatus
from ossiq.domain.diagnostics import SourceFetch
from ossiq.domain.exceptions import UnknownPackageVersion
from ossiq.domain.package import Package
from ossiq.domain.provenance import TrustTier
from ossiq.domain.runtime import ModuleSystem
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
    PeerDependency,
    VersionsDifference,
    create_version_difference_no_diff,
)
from ossiq.settings import Settings
from ossiq.timeutil import parse_iso_datetime

logger = logging.getLogger(__name__)

NPM_REGISTRY_FRONT = "https://www.npmjs.com"
NPM_INSTALL_LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall")
NPM_REGISTRY_KEYS_FILE = "npm_registry_keys.json"

NPM_BARE_SEMVER = re.compile(r"^v?\d+(\.\d+){0,2}([.-][a-zA-Z0-9_]+)*$")

# `exports` is untrusted registry JSON (anyone can publish a package.json), so the walk over it is
# bounded rather than trusting the blob to be shallow and small.
NPM_EXPORTS_MAX_NODES = 10_000


@functools.lru_cache(maxsize=4096)
def parse_semver(v: str) -> semver.Version:
    return semver.Version.parse(v)


@functools.lru_cache(maxsize=4096)
def is_npm_prerelease(version_str: str) -> bool:
    try:
        return semver.Version.parse(version_str).prerelease is not None
    except ValueError:
        return False


def normalize_npm_license(value: str | dict[str, object] | None) -> str | None:
    # Older npm packages use {"type": "MIT", "url": "..."} instead of a plain string.
    # See https://docs.npmjs.com/cli/v8/configuring-npm/package-json#license
    if isinstance(value, dict):
        t = value.get("type")
        return t if isinstance(t, str) else None
    return value or None


def normalize_npm_engines(value: object) -> dict[str, str] | None:
    """Coerce a registry `engines` field into the {engine: range} shape PackageVersion declares.

    npm also accepts the legacy array form, `["node >=0.6.0"]`, which is still present in
    published metadata (extsprintf@1.3.0, for one). Callers downstream do `.get(engine)` on this,
    so letting a list through is an AttributeError waiting for the first package that uses it.
    See https://docs.npmjs.com/cli/v8/configuring-npm/package-json#engines

    Args:
        value: Whatever the registry put in `engines`.

    Returns:
        {engine: version range}, or None when there is nothing usable to compare against.
    """
    if isinstance(value, dict):
        return {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, str)} or None
    if isinstance(value, list):
        entries: dict[str, str] = {}
        for item in value:
            if not isinstance(item, str):
                continue
            engine, _, spec = item.strip().partition(" ")
            if engine and spec:
                entries[engine] = spec.strip()
        return entries or None
    return None


def npm_deprecation_message(details: dict) -> str | None:
    """The maintainer's deprecation note on one release, if it carries one.

    npm clears a deprecation by publishing the empty string, so an empty value is "not deprecated"
    and has no message.

    Args:
        details: One entry of the packument's `versions` map.

    Returns:
        The message, or None when the release is not deprecated or the registry sent no text.
    """
    deprecated = details.get("deprecated")
    return deprecated if isinstance(deprecated, str) and deprecated else None


def npm_trust_tier(details: dict) -> TrustTier:
    """The build evidence npm holds for one release.

    Same rule as npm's own `trust-policy`: a provenance attestation is `PROVENANCE`, and it is a
    `TRUSTED_PUBLISHER` only when the publish also went through OIDC trusted publishing.

    Args:
        details: One entry of the packument's `versions` map.

    Returns:
        The tier. `NONE` means the release carries no attestation, which is a fact about the
        release rather than a gap in what the registry sent.
    """
    # Presence, not truthiness: npm's own check is a JS truthiness test, where an empty object counts.
    attested = ((details.get("dist") or {}).get("attestations") or {}).get("provenance") is not None
    if not attested:
        return TrustTier.NONE
    trusted_publisher = bool((details.get("_npmUser") or {}).get("trustedPublisher"))
    return TrustTier.TRUSTED_PUBLISHER if trusted_publisher else TrustTier.PROVENANCE


@functools.cache
def npm_registry_keys() -> dict[str, tuple[ec.EllipticCurvePublicKey, datetime | None]]:
    """npm's registry signing keys by key id, each with the time it stopped signing (None while it still does)."""
    # Bundled, never read from the scope's registry: a proxy serves its own signing key at the same path and
    # signs its private packages with it. shortcut: when npm rotates keys, releases signed with the new one
    # stay private until this file is refreshed from registry.npmjs.org/-/npm/v1/keys.
    raw = json.loads(files("ossiq.data").joinpath(NPM_REGISTRY_KEYS_FILE).read_text(encoding="utf-8"))
    keys: dict[str, tuple[ec.EllipticCurvePublicKey, datetime | None]] = {}
    for entry in raw["keys"]:
        key = load_der_public_key(b64decode(entry["key"]))
        if isinstance(key, ec.EllipticCurvePublicKey):
            keys[entry["keyid"]] = (key, parse_iso_datetime(entry["expires"]))
    return keys


def npm_signatures(details: dict) -> tuple[tuple[str, str], ...]:
    """The (key id, signature) pairs of one release's `dist.signatures`, without entries that lack either."""
    entries = (details.get("dist") or {}).get("signatures") or ()
    return tuple(
        (entry["keyid"], entry["sig"])
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("keyid"), str) and isinstance(entry.get("sig"), str)
    )


def npm_signed(message: str, signatures: Iterable[tuple[str, str]], published: datetime | None) -> bool:
    """Say whether npm's public registry signed *message*, the `name@version:integrity` of one tarball.

    The check `npm audit signatures` makes: an expired key counts only for releases published before it expired.

    Args:
        message: What npm signs for a release: its name, version and `dist.integrity`.
        signatures: (key id, base64 signature) pairs from the release's `dist.signatures`.
        published: When the release was published. None fails every key that has expired.

    Returns:
        True when one signature verifies with one of npm's keys.
    """
    keys = npm_registry_keys()
    for keyid, sig in signatures:
        if keyid not in keys:
            continue
        key, expires = keys[keyid]
        if expires is not None and (published is None or published >= expires):
            continue
        try:
            key.verify(b64decode(sig), message.encode(), ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            continue
        return True
    return False


def npm_peer_dependencies(details: dict) -> dict[str, PeerDependency]:
    """Read a packument version's `peerDependencies` with `peerDependenciesMeta` applied.

    npm (arborist) also treats a name that appears only in the meta with `optional: true` as an
    optional peer on any version, so it is kept here as `*` rather than dropped. Both fields are
    untrusted registry JSON, so anything not shaped like name -> string / name -> {optional: bool}
    is skipped.

    Args:
        details: One version's entry from the packument.

    Returns:
        {package name: PeerDependency}; empty when the version declares no peers.
    """
    declared = details.get("peerDependencies")
    meta = details.get("peerDependenciesMeta")
    optional_names = {
        name
        for name, entry in (meta.items() if isinstance(meta, dict) else ())
        if isinstance(name, str) and isinstance(entry, dict) and entry.get("optional") is True
    }
    peers: dict[str, PeerDependency] = {
        name: PeerDependency(spec=spec, optional=name in optional_names)
        for name, spec in (declared.items() if isinstance(declared, dict) else ())
        if isinstance(name, str) and isinstance(spec, str)
    }
    for name in optional_names - peers.keys():
        peers[name] = PeerDependency(spec="*", optional=True)
    return peers


def detect_npm_install_execution(details: dict) -> tuple[bool | None, str | None]:
    """Return (runs_code_at_install, reason) from a single npm registry version object."""
    scripts = details.get("scripts") or {}
    for script_name in NPM_INSTALL_LIFECYCLE_SCRIPTS:
        if scripts.get(script_name):
            return True, f"npm lifecycle: {script_name}"

    if details.get("gypfile"):
        return True, "npm implicit node-gyp"

    return False, None


def exports_conditions(exports: object) -> tuple[bool, bool]:
    """Return (has_require, has_import) by scanning an `exports` field for those condition keys.

    Handles the common shapes: a single conditions object, a map of subpath -> conditions object,
    conditions nested under an environment key (e.g. {"node": {"require": ...}}), and fallback
    arrays (e.g. {".": [{"import": ...}, "./index.js"]}). Not a spec-complete `exports`-map
    resolver.

    The walk is iterative and capped at NPM_EXPORTS_MAX_NODES: this input comes from the registry,
    so a pathological `exports` must not blow the interpreter stack or stall a scan. Parsed JSON
    cannot contain reference cycles, so the node budget is the only bound needed.
    """
    has_require = False
    has_import = False
    stack: list[object] = [exports]
    visited = 0

    while stack and not (has_require and has_import):
        if visited >= NPM_EXPORTS_MAX_NODES:
            logger.debug("exports walk truncated after %d nodes; module system may be misread", visited)
            break
        visited += 1
        node = stack.pop()

        if isinstance(node, dict):
            for key, value in node.items():
                if key == "require":
                    has_require = True
                elif key == "import":
                    has_import = True
                elif isinstance(value, dict | list):
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(item for item in node if isinstance(item, dict | list))

    return has_require, has_import


def detect_npm_module_system(details: dict) -> ModuleSystem | None:
    """Return this release's own module format from its `type`/`exports` registry fields.

    Approximates Node's own dual-package heuristic without reimplementing full `exports`-map
    resolution: both a `require` and an `import` condition in `exports` -> DUAL, whatever `type`
    says; `type == "module"` alone (or no `type` but an `import` condition and no `require`)
    -> ESM_ONLY; otherwise CJS.
    """
    has_require, has_import = exports_conditions(details.get("exports"))
    is_esm_type = details.get("type") == "module"

    # Both conditions means the package ships both formats, whether or not it declares a `type`.
    # Reading the no-`type` case as CJS mislabelled every dual package that relies on the default.
    if has_require and has_import:
        return ModuleSystem.DUAL
    if is_esm_type and has_require:
        return ModuleSystem.DUAL
    if is_esm_type or has_import:
        return ModuleSystem.ESM_ONLY
    return ModuleSystem.CJS


class PackageRegistryApiNpm(AbstractPackageRegistryApi):
    """
    Implementation of Package Registry API client for NPM
    """

    package_registry = ProjectPackagesRegistry.NPM
    # npm nests a further copy rather than make dependents share one, and installs past an engines
    # mismatch with only a warning.
    one_copy_per_name = False
    refuses_engine_mismatch = False
    settings: Settings
    session: requests.Session

    # What each registry document is turned into on arrival. The document itself is not kept: one
    # packument carries every version ever published, and holding them all cost about 2.5 MB a package.
    packages: dict[str, Package]
    releases: dict[str, dict[str, PackageVersion]]

    @staticmethod
    def compare_versions(v1: str, v2: str) -> int:
        """
        Compare two versions following Semantic Versioning.
        """
        try:
            return parse_semver(v1).compare(parse_semver(v2))
        except ValueError as e:
            raise UnknownPackageVersion(str(e))  # noqa: B904

    @staticmethod
    def _calculate_semver_diff_index(v1: semver.Version, v2: semver.Version) -> int:
        """
        Calculate the most significant difference between two semver versions.

        Compares version components in order of significance:
        1. Major version
        2. Minor version
        3. Patch version
        4. Prerelease
        5. Build metadata

        Args:
            v1: First parsed semver version
            v2: Second parsed semver version

        Returns:
            Diff index constant indicating the most significant difference level
        """
        if v1.major != v2.major:
            return VERSION_DIFF_MAJOR

        if v1.minor != v2.minor:
            return VERSION_DIFF_MINOR

        if v1.patch != v2.patch:
            return VERSION_DIFF_PATCH

        if v1.prerelease != v2.prerelease:
            return VERSION_DIFF_PRERELEASE

        if v1.build != v2.build:
            return VERSION_DIFF_BUILD

        return VERSION_NO_DIFF

    @staticmethod
    def difference_versions(v1_str: str | None, v2_str: str | None) -> VersionsDifference:
        """
        Calculate version difference using Semantic Versioning (semver) semantics.

        NPM packages follow strict semver, so we parse and compare major, minor,
        patch, prerelease, and build components.

        Args:
            v1_str: First version string (e.g., installed version)
            v2_str: Second version string (e.g., latest version)

        Returns:
            VersionsDifference with categorized diff index
        """
        # Handle None/empty versions
        if not v1_str or not v2_str:
            return create_version_difference_no_diff(v1_str, v2_str)

        # Optimize: check string equality before parsing
        if v1_str == v2_str:
            return VersionsDifference(
                v1_str, v2_str, VERSION_LATEST, diff_name=VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_LATEST]
            )

        # Parse versions
        try:
            v1 = parse_semver(v1_str)
            v2 = parse_semver(v2_str)
        except ValueError:
            return VersionsDifference(
                v1_str,
                v2_str,
                VERSION_NO_DIFF,
                diff_name=VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_NO_DIFF],
            )

        # Calculate the difference
        diff_index = PackageRegistryApiNpm._calculate_semver_diff_index(v1, v2)

        return VersionsDifference(str(v1), str(v2), diff_index, diff_name=VERSION_INVERSED_DIFF_TYPES_MAP[diff_index])

    def __init__(self, settings: Settings, credentials: Mapping[str, RegistryCredential] | None = None):
        """Build the registry client.

        Args:
            settings: Run settings, with the registry URL to ask.
            credentials: What the package manager's config sends to a registry, by URL prefix. Attached
                to a request only when its URL sits under a prefix, so `api.npmjs.org` never sees a
                private registry's token.
        """
        self.settings = settings
        self.session = make_session(settings.http_pool_size)
        self.credentials = credentials or {}
        # Only with something to send: a session's `auth` turns `.netrc` off for it.
        if self.credentials:
            self.session.auth = PrefixAuth(self.credentials)
        self.packages = {}
        self.releases = {}
        self.signatures: dict[str, dict[str, tuple[tuple[str, str], ...]]] = {}
        self.unavailable = {}
        self.registry_url = settings.npm_registry_url
        self._strategy = NpmBatchStrategy(self.session, self.registry_url, settings.npm_scoped_registries)
        self._batch_client = BatchClient(self._strategy)

    def __repr__(self):
        return "<PackageRegistryApiNpm instance>"

    def registry_url_for(self, name: str) -> str:
        return self._strategy.registry_for(name)

    def registry_credential_for(self, url: str) -> RegistryCredential | None:
        return credential_for(url, self.credentials)

    @staticmethod
    def extract_repo_url(data: dict) -> str | None:
        """Extract repository URL from npm metadata. The 'repository' field can be a dict or a plain string."""
        repository = data.get("repository")
        if isinstance(repository, dict):
            return repository.get("url")
        return repository

    @staticmethod
    def map_raw_to_package(name: str, data: dict) -> Package:
        distribution_tags = data.get("dist-tags", {"latest": None, "next": None})
        latest_version = distribution_tags.get("latest", None)
        latest_details = data.get("versions", {}).get(latest_version or "", {})
        latest_version_license = normalize_npm_license(latest_details.get("license"))
        maintainers = data.get("maintainers", [])
        deprecated = latest_details.get("deprecated")
        # npm deprecates releases, never packages: the registry's own package page calls a package
        # deprecated exactly when its `latest` release is. No `latest` (an unpublished package) means
        # there is nothing to judge, which is not the same as active.
        registry_status = None
        if latest_version:
            registry_status = RegistryStatus.DEPRECATED if deprecated else RegistryStatus.ACTIVE
        return Package(
            registry=ProjectPackagesRegistry.NPM,
            name=data.get("name", name),
            latest_version=latest_version,
            next_version=distribution_tags.get("next", None),
            repo_url=PackageRegistryApiNpm.extract_repo_url(data),
            author=data.get("author"),
            homepage_url=data.get("homepage"),
            description=data.get("description"),
            package_url=f"{NPM_REGISTRY_FRONT}/package/{name}/",
            license=latest_version_license,
            registry_status=registry_status,
            deprecation_message=npm_deprecation_message(latest_details),
            is_unpublished="unpublished" in data.get("time", {}),
            maintainers_count=len(maintainers) or None,
        )

    def fetch_downloads_recent(self, package_name: str) -> int | None:
        """Fetch last-month download count from api.npmjs.org."""
        try:
            resp = self.session.get(
                f"{self.settings.npm_downloads_api_url}/point/last-month/{package_name}",
                timeout=5,
            )
            if resp.ok:
                return resp.json().get("downloads")
        except (requests.RequestException, ValueError):
            pass
        return None

    def packages_info_batch(self, names: list[str]) -> SourceFetch[dict[str, Package]]:
        """
        Fetch NPM info for a list of packages in parallel.
        Packages already stored, or already known to be unavailable, cost no network request.
        """
        to_fetch = [n for n in names if n not in self.packages and n not in self.unavailable]
        for chunk_data in self._batch_client.run_batch(to_fetch):
            for name, data in chunk_data.items():
                self.store_packument(name, data)
        return self.fetch_result(names, self._batch_client.last_summary)

    def store_packument(self, name: str, data: dict) -> None:
        """Turn one registry document into its Package and releases, then let the document go."""
        self.packages[name] = self.map_raw_to_package(name, data)
        self.releases[name] = {pv.version: pv for pv in self.build_package_versions(name, data)}
        # Only a routed scope's packages are ever checked against npm's signatures, so only theirs are kept.
        if self.registry_url_for(name) != self.registry_url:
            self.signatures[name] = {
                version: npm_signatures(details) for version, details in (data.get("versions") or {}).items()
            }

    def is_public_release(self, name: str, version: str, integrity: str) -> bool:
        # npm signs the release's `dist.integrity`, which is the hash the lockfile records for its tarball.
        release = self.releases.get(name, {}).get(version)
        published = parse_iso_datetime(release.published_date_iso) if release else None
        signatures = self.signatures.get(name, {}).get(version, ())
        return npm_signed(f"{name}@{version}:{integrity}", signatures, published)

    META_KEYS = frozenset({"created", "modified"})

    def versions_for_unpublished(self, package_name: str, unpublished_response: dict) -> list[PackageVersion]:
        """Build PackageVersion list for an entirely unpublished package."""
        unpublished_date_iso = unpublished_response.get("time", None)
        return [
            PackageVersion(
                version=version,
                license=None,
                declared_dependencies={},
                package_url=f"{NPM_REGISTRY_FRONT}/package/{package_name}/v/{version}",
                unpublished_date_iso=unpublished_date_iso,
                is_unpublished=True,
            )
            for version in unpublished_response.get("versions", [])
            if semver.Version.is_valid(version)
        ]

    def versions_for_deleted(
        self, package_name: str, published_set: set[str], timestamp_map: dict
    ) -> list[PackageVersion]:
        """Build PackageVersion list for individually deleted versions (in time map but absent from versions)."""
        result = []
        for ver, timestamp in timestamp_map.items():
            if ver in self.META_KEYS or ver in published_set:
                continue
            try:
                semver.Version.parse(ver)
            except ValueError:
                continue
            result.append(
                PackageVersion(
                    version=ver,
                    license=None,
                    declared_dependencies={},
                    package_url=f"{NPM_REGISTRY_FRONT}/package/{package_name}/v/{ver}",
                    published_date_iso=timestamp,
                    is_unpublished=True,
                )
            )
        return result

    def build_package_versions(self, package_name: str, data: dict) -> list[PackageVersion]:
        # FIXME: raise custom exception if not found
        versions = data.get("versions", {})
        timestamp_map = dict(data.get("time", {}))
        unpublished_response = timestamp_map.pop("unpublished", {})

        if unpublished_response:
            return self.versions_for_unpublished(package_name, unpublished_response)

        result = []
        for version, details in versions.items():
            # A version no semver parser reads can't be ordered, and one such entry would stop the scan.
            if not semver.Version.is_valid(version):
                logger.debug("%s: skipped release %r, not a semver version npm accepts", package_name, version)
                continue
            runs_code_at_install, install_exec_reason = detect_npm_install_execution(details)
            result.append(
                PackageVersion(
                    version=version,
                    published_date_iso=timestamp_map.get(version, None),
                    declared_dependencies=details.get("dependencies", {}),
                    license=normalize_npm_license(details.get("license")),
                    runtime_requirements=normalize_npm_engines(details.get("engines")),
                    declared_optional_dependencies=details.get("optionalDependencies") or None,
                    package_url=f"{NPM_REGISTRY_FRONT}/package/{package_name}/v/{version}",
                    is_prerelease=is_npm_prerelease(version),
                    is_deprecated=bool(details.get("deprecated")),
                    deprecation_message=npm_deprecation_message(details),
                    runs_code_at_install=runs_code_at_install,
                    install_execution_reason=install_exec_reason,
                    module_system=detect_npm_module_system(details),
                    declared_peer_dependencies=npm_peer_dependencies(details),
                    trust_tier=npm_trust_tier(details),
                )
            )

        result.extend(self.versions_for_deleted(package_name, set(versions), timestamp_map))
        return result

    def package_versions(self, package_name: str) -> list[PackageVersion]:
        """
        Fetch npm versions for a given package, in the order the registry lists them.
        Served from what `packages_info_batch` stored; fetches if not stored yet.
        """
        return list(self.release_map(package_name).values())

    def release_map(self, package_name: str) -> dict[str, PackageVersion]:
        """The releases of a package by version, fetching the package first if it is not stored."""
        if package_name not in self.releases and package_name not in self.unavailable:
            self.packages_info_batch([package_name])
        return self.releases.get(package_name, {})

    @staticmethod
    def rewrite_specifier(
        specifier: str | None,
        new_version: str,
        constraint_type: ConstraintType | None = None,
    ) -> str:
        """Rewrite an npm version specifier for an updated package version.

        Returns the rewritten specifier. When the return value equals the input specifier,
        callers should skip package.json edits (the current range already satisfies the
        new version).

        ^ (caret): compatible within major — same major returns unchanged, new major → ^M.0.0.
        ~ (tilde): compatible within minor — always rewrites to ~M.N.0 of new_version.
        bare semver: exact pin — returns new_version bare.
        Complex / wildcard / file: / git+: falls back to exact new_version.
        """

        if not specifier:
            return new_version

        s = specifier.strip()

        if s.startswith("^"):
            old_major = s[1:].split(".")[0]
            new_parts = new_version.split(".")
            new_major = new_parts[0]
            if new_major == old_major:
                return specifier  # already within range — caller skips package.json edit
            return f"^{new_major}.0.0"

        if s.startswith("~"):
            new_parts = new_version.split(".")
            new_major = new_parts[0]
            new_minor = new_parts[1] if len(new_parts) > 1 else "0"
            return f"~{new_major}.{new_minor}.0"

        if NPM_BARE_SEMVER.fullmatch(s):
            return new_version  # PINNED bare semver

        return new_version  # complex specifier — range, file:, git+, workspace:, etc.

    def package_version_requires(self, package_name: str, version: str) -> dict[str, str]:
        """Return {dep_name: version_range} for a specific published version.

        Returns empty dict if the version is not found or has no runtime dependencies.
        """
        release = self.release_map(package_name).get(version)
        return dict(release.declared_dependencies) if release else {}

    def package_version_published(self, package_name: str, version: str) -> datetime | None:
        """Return when a specific version was published, from what packages_info_batch already fetched.

        Never fetches, unlike its siblings: a caller dating many releases batches first, and a package
        that batch could not load must not cost a request of its own per version.

        Returns:
            The publish time, or None when the registry gave none or the package was not fetched.
        """
        release = self.releases.get(package_name, {}).get(version)
        return parse_iso_datetime(release.published_date_iso) if release else None

    def package_version_optional_requires(self, package_name: str, version: str) -> dict[str, str]:
        """Return {dep_name: version_range} of the `optionalDependencies` of a published version.

        The registry lists these apart from `dependencies`, so `package_version_requires` leaves them out.
        """
        release = self.release_map(package_name).get(version)
        return dict(release.declared_optional_dependencies or {}) if release else {}

    def package_version_peers(self, package_name: str, version: str) -> dict[str, PeerDependency]:
        """Return {dep_name: PeerDependency} for a specific published version.

        Read from what the package's document was turned into, so it costs no further request. Empty
        when the version is not found or declares no peers.
        """
        release = self.release_map(package_name).get(version)
        return dict(release.declared_peer_dependencies) if release else {}
