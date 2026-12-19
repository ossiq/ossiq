"""
Support of UV package manager
"""

from __future__ import annotations

import dataclasses
import logging
import os
import re
import subprocess
import tomllib
from collections import defaultdict, namedtuple
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import tomlkit
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from tomlkit import TOMLDocument
from tomlkit.items import Table

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.adapters.package_managers.api_pypi import enrich_registry_constraints, pypi_credentials
from ossiq.adapters.package_managers.pypi_logins import uv_keyring_lookup, uv_stored_credential
from ossiq.adapters.package_managers.utils import (
    extract_min_python_version,
    find_lockfile_parser,
    parse_exclude_newer,
)
from ossiq.clients.client_pypi import PYPI_SIMPLE
from ossiq.domain.common import ConstraintType, PypiIndex, RegistryCredential, normalize_dist_name
from ossiq.domain.exceptions import PackageManagerExecutionError, PackageManagerLockfileParsingError
from ossiq.domain.packages_manager import UV, PackageManagerType
from ossiq.domain.project import ConstraintSource, Dependency, Project
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import UpdateEntry, UpdatePlan
from ossiq.domain.version import classify_pypi_specifier
from ossiq.settings import Settings
from ossiq.tree.builder import LockfileTreeBuilder

logger = logging.getLogger(__name__)

UvProject = namedtuple("UvProject", ["manifest", "lockfile"])

UV_EXCLUDE_NEWER_ENV = "UV_EXCLUDE_NEWER"
UV_CONFIG_FILE_ENV = "UV_CONFIG_FILE"
UV_NO_CONFIG_ENV = "UV_NO_CONFIG"
UV_DEFAULT_INDEX_ENV = "UV_DEFAULT_INDEX"
UV_INDEX_URL_ENV = "UV_INDEX_URL"
UV_DEFAULT_INDEX_VARS = (UV_DEFAULT_INDEX_ENV, UV_INDEX_URL_ENV)
# Space-separated lists of extra indexes, each `url` or `name=url`.
UV_INDEX_LIST_VARS = ("UV_INDEX", "UV_EXTRA_INDEX_URL")
UV_EXCLUDE_NEWER_SOURCE = "uv exclude-newer"
UV_EXCLUDE_NEWER_EXCEPTION_SETTING = "[tool.uv] exclude-newer-package"
# uv tags an extra's entries in [package.metadata].requires-dist with this marker.
UV_EXTRA_MARKER = re.compile(r"extra == '([^']+)'")


def constraint_ranges(pyproject_data: dict) -> dict[str, list[str]]:
    """Return {normalised name: [specifier, ...]} for `[tool.uv] constraint-dependencies`.

    A bare name maps to an empty list: it is constrained, but by nothing a version can fail.
    shortcut: markers are ignored, so a range binds on every platform; honour them if one over-blocks.
    """
    ranges: dict[str, list[str]] = {}
    for spec in pyproject_data.get("tool", {}).get("uv", {}).get("constraint-dependencies", []):
        try:
            req = Requirement(spec)
        except InvalidRequirement:
            continue
        found = ranges.setdefault(normalize_dist_name(req.name), [])
        if req.specifier:
            found.append(str(req.specifier))
    return ranges


def parse_pyproject_direct_specifiers(pyproject_data: dict) -> dict[str, str | None]:
    """Return {canonical_name: specifier} for all direct deps declared in pyproject.toml.

    Covers every section direct_dependency_strings reads. Used to authoritative-override stale
    lockfile metadata.requires-dist specifiers.
    """
    # shortcut: a name declared in several places keeps its production range only, so a non-widening
    # pick outside a group's range is refused by uv lock and rolled back; intersect (marker-aware) if that bites.
    result: dict[str, str | None] = {}
    for dep_str in direct_dependency_strings(pyproject_data):
        try:
            req = Requirement(dep_str)
            result[normalize_dist_name(req.name)] = str(req.specifier) or None
        except (InvalidRequirement, ValueError):
            pass
    return result


def apply_pyproject_constraints(root: Dependency, pyproject_specs: dict[str, str | None]) -> list[str]:
    """Reassert version_constraint_declared on root's direct deps from pyproject.toml.

    LockfileTreeBuilder.build_graph already sets version_constraint_declared from
    the lockfile's own recorded specifier (uv.lock's [package.metadata].requires-dist), but
    that can be stale if pyproject.toml was hand-edited since the last `uv lock`. pyproject.toml
    is the actual manifest, so its value always wins for the user-facing declared constraint.

    Returns names of packages whose lockfile specifier allows other versions than pyproject.toml's
    (i.e. the lockfile is stale and needs `uv lock` to regenerate).
    """
    divergent: list[str] = []
    for dep in {**root.dependencies, **root.optional_dependencies}.values():
        canonical = normalize_dist_name(dep.canonical_name)
        if canonical not in pyproject_specs:
            continue
        pyproject_spec = pyproject_specs[canonical]
        # Compared as clause sets: uv.lock keeps the manifest's clause order, packaging sorts it.
        if SpecifierSet(dep.version_constraint_declared or "") != SpecifierSet(pyproject_spec or ""):
            divergent.append(dep.name)
        dep.version_constraint_declared = pyproject_spec
    return divergent


def direct_dependency_strings(pyproject_data: dict) -> list[str]:
    """Every exact, verbatim dependency string the project declares in an already-parsed pyproject.toml.

    Covers [project.optional-dependencies], [dependency-groups], the legacy
    [tool.uv].dev-dependencies and [project.dependencies]. Split out of
    find_pyproject_direct_specifiers so a caller that needs every package's strings
    (execute_update) can parse the document once instead of once per package.
    """
    project_section = pyproject_data.get("project", {})
    dep_strings: list[str] = []
    for extra_deps in project_section.get("optional-dependencies", {}).values():
        dep_strings.extend(extra_deps)
    for group_deps in pyproject_data.get("dependency-groups", {}).values():
        # `{include-group = ...}` tables carry no requirement; uv.lock already flattens them.
        dep_strings.extend(entry for entry in group_deps if isinstance(entry, str))
    dep_strings.extend(pyproject_data.get("tool", {}).get("uv", {}).get("dev-dependencies", []))
    # Production last, so it wins for a name declared in several places, as the lockfile's root edges do.
    dep_strings.extend(project_section.get("dependencies", []))
    return dep_strings


def find_pyproject_direct_specifiers(content: str, package_name: str) -> list[str]:
    """Every exact, verbatim dependency string in a section direct_dependency_strings reads whose
    name normalises to `package_name`.

    Matching on the normalised name - not a string prefix of package_name - is what
    execute_update needs to safely target a rewrite. The previous approach matched any quoted
    string starting with the package name via regex (`"{package_name}[^"]*"`), which also
    matches "pydantic-settings==2.15.0" when updating "pydantic": re.sub then replaces every
    match with pydantic's new spec, silently destroying the pydantic-settings entry and leaving
    a duplicate pydantic line in its place. Confirmed by direct reproduction against
    execute_update - see the writer-corruption investigation.

    Returns a list, not one string: the same package can be declared in more than one place (the
    main list and an optional-dependencies group) with different specifiers, and every occurrence
    needs rewriting, exactly as the old code intended before its matching was fixed.

    Single-package convenience wrapper around direct_dependency_strings, parsing `content` on
    every call - fine for one-off lookups (and what the tests exercise), but execute_update
    parses once itself and buckets by name rather than calling this per package.
    """
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return []

    target = normalize_dist_name(package_name)
    matches: list[str] = []
    for dep_str in direct_dependency_strings(data):
        try:
            req = Requirement(dep_str)
        except InvalidRequirement:
            continue
        if normalize_dist_name(req.name) == target:
            matches.append(dep_str)
    return matches


def replace_specifier(dep_str: str, specifier: str) -> str:
    """Return a pyproject.toml requirement string with its version specifier replaced.

    The name as written, the extras and the environment marker are kept, so
    `celery[redis]~=5.6 ; python_version >= '3.12'` still installs celery's redis extra under the
    same marker.

    Args:
        dep_str: A valid PEP 508 requirement as pyproject.toml spells it.
        specifier: The specifier to put in place of the current one, e.g. "==5.7.0".

    Returns:
        The rewritten requirement string.
    """
    req = Requirement(dep_str)
    extras = f"[{','.join(sorted(req.extras))}]" if req.extras else ""
    # Copied as written: packaging prints a marker in double quotes, which would close the TOML string.
    marker = dep_str[len(dep_str.partition(";")[0].rstrip()) :] if req.marker else ""
    return f"{req.name}{extras}{specifier}{marker}"


def _parse_toml_array_specs(data: dict, table_path: tuple[str, ...], key: str) -> dict[str, str]:
    """Read a `key = ["pkg==version", ...]` array under `[table_path]`, keyed by normalised name."""
    table_data: dict = data
    for part in table_path:
        table_data = table_data.get(part, {})
    specs: dict[str, str] = {}
    for spec in table_data.get(key, []):
        try:
            specs[normalize_dist_name(Requirement(spec).name)] = spec
        except InvalidRequirement:
            specs[spec] = spec
    return specs


def toml_table(doc: TOMLDocument, path: Sequence[str]) -> TOMLDocument | Table:
    """Return the table at `path` in `doc`, adding the missing ones so that only the last gets a `[header]`."""
    node: Any = doc
    for depth, part in enumerate(path):
        if part not in node:
            node[part] = tomlkit.table(is_super_table=depth < len(path) - 1)
        node = node[part]
    return node


def toml_setdefault(doc: TOMLDocument, path: Sequence[str], default: Any) -> Any:
    """Return the value at `path` in `doc`, setting it to `default` first when it is missing."""
    *parents, key = path
    owner = toml_table(doc, parents)
    if key not in owner:
        fresh = not owner
        owner[key] = default
        if fresh:
            # tomlkit may slot a new table between two others; without this it runs into the next header.
            owner.add(tomlkit.nl())
    return owner[key]


def dump_toml(doc: TOMLDocument, content: str) -> str:
    """Return `doc` as text ending in one newline, or `content` itself when the edits changed nothing."""
    text = doc.as_string()
    # A blank line belongs to the table above it, so adding or removing the last table leaves one at the end.
    return content if text == content else text.rstrip("\n") + "\n"


def upsert_toml_array(content: str, table_path: tuple[str, ...], key: str, overrides: dict[str, str]) -> str:
    """Merge forced pkg==version entries into a `key = [...]` array under `[table_path]` in pyproject.toml.

    An entry for a forced package is replaced in place and the others are kept; the table and the array
    are created when missing. The rest of the file stays as written.
    """
    if not overrides:
        return content

    doc = tomlkit.parse(content)
    existing = _parse_toml_array_specs(doc, table_path, key)
    specs = toml_setdefault(doc, (*table_path, key), tomlkit.array().multiline(True))
    for name, version in overrides.items():
        norm, spec = normalize_dist_name(name), f"{name}=={version}"
        if norm in existing:
            specs[specs.index(existing[norm])] = spec
        else:
            specs.append(spec)
        existing[norm] = spec
    return dump_toml(doc, content)


def upsert_uv_override_dependencies(content: str, overrides: dict[str, str]) -> str:
    """Merge forced pkg==version entries into [tool.uv] override-dependencies in pyproject.toml."""
    return upsert_toml_array(content, ("tool", "uv"), "override-dependencies", overrides)


def exemption_instant(published_at: datetime) -> str:
    """The `exclude-newer-package` value that admits a release published at `published_at`, RFC 3339 in UTC.

    shortcut: the next UTC midnight covers wheels uploaded hours after the sdist; a release whose
    files trickle in past midnight still loses those, so widen it if users hit a missing wheel.
    """
    day = published_at.astimezone(UTC).date() + timedelta(days=1)
    return f"{day.isoformat()}T00:00:00Z"


def edit_toml_table_entries(
    doc: TOMLDocument, path: Sequence[str], set_entries: Mapping[str, object], drop: Collection[str] = ()
) -> None:
    """Set and drop entries of the table at `path` in `doc`, writing it inline (`key = { ... }`) when missing.

    A table the edit leaves empty is removed, and so is each parent table it leaves empty.

    Args:
        doc: pyproject.toml, parsed by tomlkit; edited in place.
        path: The table's dotted path, e.g. ("tool", "uv", "exclude-newer-package").
        set_entries: {name: value} to write; a value is a string or False.
        drop: Names to remove.
    """
    if not set_entries and not drop:
        return
    entries = toml_setdefault(doc, path, tomlkit.inline_table())
    entries.update(set_entries)
    for name in drop:
        entries.pop(name, None)
    for depth in range(len(path), 0, -1):
        parent = toml_table(doc, path[: depth - 1])
        if parent[path[depth - 1]]:
            break
        del parent[path[depth - 1]]


def stale_exemptions(content: str, global_cutoff: datetime | None, *, now: datetime) -> set[str]:
    """The exemptions OSS IQ recorded that the global cutoff now covers, by name as written.

    Only an entry still holding the value OSS IQ wrote counts: one the user edited or deleted is theirs.
    No global cutoff at all makes every recorded exemption redundant.
    """
    key = "exclude-newer-package"
    tool = tomllib.loads(content).get("tool", {})
    current: dict[str, Any] = tool.get("uv", {}).get(key, {})
    recorded: dict[str, Any] = tool.get("ossiq", {}).get("metadata", {}).get(key, {})
    stale: set[str] = set()
    for name, value in recorded.items():
        if current.get(name) != value:
            continue
        instant = resolve_exclude_newer(value, now=now)
        if global_cutoff is None or (instant is not None and global_cutoff >= instant):
            stale.add(name)
    return stale


def update_exclude_newer_package(
    content: str,
    exemptions: Mapping[str, datetime],
    *,
    global_cutoff: datetime | None,
    now: datetime,
    prune: bool = True,
) -> str:
    """Exempt each release from the uv cutoff, and remove the exemptions OSS IQ wrote that the global cutoff now covers.

    What OSS IQ writes to `[tool.uv] exclude-newer-package` is recorded in `[tool.ossiq.metadata]`, the way its
    override-dependencies are. Only a recorded entry still holding the value OSS IQ wrote is ever removed: one the
    user edited or deleted is theirs, so only its record goes. An entry that already admits a release (`false`, or a
    later instant) is kept as written; one that does not is moved forward to it.

    Args:
        content: pyproject.toml as text.
        exemptions: {package: publish instant of the release to admit}.
        global_cutoff: The cutoff `exclude-newer` applies to every other package; None when there is none, which
            makes every recorded exemption redundant.
        now: The instant a relative span ("7 days") counts back from.
        prune: Whether to remove the exemptions `global_cutoff` covers. False when `global_cutoff` is
            not what the files set, so it cannot say what they need.

    Returns:
        The edited text, unchanged when there is nothing to add or remove.
    """
    key = "exclude-newer-package"
    data = tomllib.loads(content).get("tool", {})
    current: dict[str, Any] = data.get("uv", {}).get(key, {})
    recorded: dict[str, Any] = data.get("ossiq", {}).get("metadata", {}).get(key, {})
    by_norm = {normalize_dist_name(name): name for name in current}

    wanted: dict[str, str] = {}
    for package, published_at in exemptions.items():
        name = by_norm.get(normalize_dist_name(package), package)
        raw = current.get(name)
        admitted = raw is False or (
            raw is not None and (cutoff := resolve_exclude_newer(raw, now=now)) is not None and cutoff >= published_at
        )
        if not admitted:
            wanted[name] = exemption_instant(published_at)

    stale = (stale_exemptions(content, global_cutoff, now=now) if prune else set()) - set(wanted)
    forgotten = {name for name, value in recorded.items() if name not in wanted and current.get(name) != value}

    doc = tomlkit.parse(content)
    edit_toml_table_entries(doc, ("tool", "uv", key), wanted, stale)
    edit_toml_table_entries(doc, ("tool", "ossiq", "metadata", key), wanted, stale | forgotten)
    return dump_toml(doc, content)


def upsert_ossiq_metadata_overrides(content: str, overrides: dict[str, str]) -> str:
    """Merge pkg==version entries into [tool.ossiq.metadata] overrides in pyproject.toml.

    Records what OSS IQ itself last wrote to [tool.uv] override-dependencies, so a later run can
    tell its own writes apart from a user-authored override (see constraint_dependencies_setting's
    is_ossiq_authored).
    """
    return upsert_toml_array(content, ("tool", "ossiq", "metadata"), "overrides", overrides)


class UVTreeBuilderV1R3(LockfileTreeBuilder):
    """
    Concrete tree builder for uv.lock files.
    """

    def classify_constraint(self, spec: str | None) -> ConstraintType:
        return classify_pypi_specifier(spec)

    def build_initial_dependency(
        self,
        name: str,
        canonical_name: str,
        version_installed: str,
        source: str | None,
        required_engine: str | None,
        version_defined: str | None,
    ):
        return Dependency(
            name=name,
            canonical_name=canonical_name,
            version_installed=version_installed,
            source=source,
            required_engine=required_engine,
            version_defined=version_defined,
            constraint_info=ConstraintSource(
                type=classify_pypi_specifier(version_defined),
                source_file="pyproject.toml",
            ),
        )

    def get_all_packages(self) -> Iterable[dict]:
        # UV stores packages in a top-level list [[package]]
        return self.raw_data.get("package", [])

    def extract_package_identity(self, pkg_data: dict) -> tuple[str, str]:
        return pkg_data["name"], pkg_data["version"]

    def extract_package_metadata(self, pkg_data: dict) -> tuple[str | None, str | None, str | None]:
        # UV sources are usually objects: source = { registry = "..." }
        source_data = pkg_data.get("source", {})
        source = source_data.get("registry") if isinstance(source_data, dict) else str(source_data)

        marker = pkg_data.get("marker")

        return source, marker, None

    def get_raw_dependencies(self, pkg_data: dict) -> Iterable[tuple[str | None, Iterable[dict]]]:
        # requires-dist holds every range the package declares: plain dependencies untagged, an
        # extra's tagged `extra == '<name>'`. requires-dev holds a dependency group's, by group.
        metadata = pkg_data.get("metadata", {})
        specifiers: dict[str | None, dict[str, str | None]] = defaultdict(dict)
        for entry in metadata.get("requires-dist", []):
            extra = UV_EXTRA_MARKER.search(entry.get("marker", ""))
            specifiers[extra[1] if extra else None][entry["name"]] = entry.get("specifier")
        group_specifiers = {
            group: {entry["name"]: entry.get("specifier") for entry in entries}
            for group, entries in metadata.get("requires-dev", {}).items()
        }

        def enrich(deps: list[dict], spec_map: dict[str, str | None]) -> list[dict]:
            if not spec_map:
                return deps
            return [
                {**dep, "specifier": spec_map[dep["name"]]}
                if dep["name"] in spec_map and dep.get("specifier") is None
                else dep
                for dep in deps
            ]

        for category, deps in pkg_data.get("optional-dependencies", {}).items():
            yield category, enrich(list(deps), specifiers.get(category, {}))

        for group, deps in pkg_data.get("dev-dependencies", {}).items():
            yield group, enrich(list(deps), group_specifiers.get(group, {}))

        # Production last: the root's last edge sets a name's declared range, so production wins it.
        yield None, enrich(pkg_data.get("dependencies", []), specifiers.get(None, {}))

    def extract_dependency_identity(self, dep_data: dict) -> tuple[str, str | None]:
        # UV dependency entries: {name = "requests", specifier = ">=2.31.0"}
        # The 'specifier' key carries the version constraint; not all entries have it.
        return dep_data["name"], dep_data.get("specifier")

    def extract_dependency_extras(self, dep_data: dict) -> list[str]:
        # UV records the extras an edge enables: {name = "django-allauth", extra = ["socialaccount"]}
        return list(dep_data.get("extra", []))


def read_toml_settings(path: Path) -> dict[str, Any]:
    """Read one TOML config file uv would read, failing the way uv does on a malformed one."""
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise PackageManagerLockfileParsingError(f"Failed to read uv settings from {path}") from e


def project_uv_settings(project_path: Path) -> dict[str, Any] | None:
    """Return the project-level uv settings for `project_path`, or None when no directory sets any.

    uv takes the nearest directory, walking up from the project, holding a `uv.toml` or a
    `pyproject.toml` with a `[tool.uv]` table. A `uv.toml` beats `[tool.uv]` in the same
    directory, and a `pyproject.toml` without `[tool.uv]` does not stop the walk.
    """
    for directory in (project_path, *project_path.parents):
        uv_toml = directory / "uv.toml"
        if uv_toml.is_file():
            return read_toml_settings(uv_toml)
        pyproject = directory / "pyproject.toml"
        if pyproject.is_file() and (tool_uv := read_toml_settings(pyproject).get("tool", {}).get("uv")) is not None:
            return tool_uv
    return None


def user_uv_config_path(environ: Mapping[str, str]) -> Path:
    """Return where uv looks for the user-level `uv.toml`."""
    if os.name == "nt":
        return Path(environ.get("APPDATA") or Path.home() / "AppData" / "Roaming") / "uv" / "uv.toml"
    return Path(environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "uv" / "uv.toml"


def system_uv_config_paths(environ: Mapping[str, str]) -> list[Path]:
    """Return where uv looks for the system-level `uv.toml`, in order; the first that exists wins."""
    if os.name == "nt":
        return [Path(environ.get("PROGRAMDATA") or r"C:\ProgramData") / "uv" / "uv.toml"]
    xdg_dirs = [d for d in (environ.get("XDG_CONFIG_DIRS") or "/etc/xdg").split(":") if d]
    return [Path(d) / "uv" / "uv.toml" for d in xdg_dirs] + [Path("/etc/uv/uv.toml")]


def is_env_flag_set(value: str | None) -> bool:
    """Read a boolean environment variable the way uv does."""
    return value is not None and value.strip().lower() in {"1", "true", "t", "yes", "y", "on"}


def uv_settings_layers(project_path: Path, environ: Mapping[str, str]) -> list[dict[str, Any]]:
    """Return the settings tables `uv lock` reads for this project, highest precedence first.

    Mirrors uv's discovery: `UV_CONFIG_FILE` replaces it outright and `UV_NO_CONFIG` switches it
    off. Otherwise uv reads the project-level settings, then the user's `uv.toml`, then the
    system's.
    """
    if config_file := environ.get(UV_CONFIG_FILE_ENV):
        return [read_toml_settings(Path(config_file))]
    if is_env_flag_set(environ.get(UV_NO_CONFIG_ENV)):
        return []
    layers: list[dict[str, Any]] = []
    if (project := project_uv_settings(project_path)) is not None:
        layers.append(project)
    if (user := user_uv_config_path(environ)).is_file():
        layers.append(read_toml_settings(user))
    if (system := next((p for p in system_uv_config_paths(environ) if p.is_file()), None)) is not None:
        layers.append(read_toml_settings(system))
    return layers


def project_owns_uv_settings(project_path: Path, environ: Mapping[str, str]) -> bool:
    """Whether uv reads `[tool.uv]` from this project's own pyproject.toml, so an entry written there applies.

    It does not when `UV_CONFIG_FILE` or `UV_NO_CONFIG` take project settings away, when a `uv.toml` beside
    it wins, or when the nearest settings sit in a parent directory: a `[tool.uv]` added then hides them.
    """
    if environ.get(UV_CONFIG_FILE_ENV) or is_env_flag_set(environ.get(UV_NO_CONFIG_ENV)):
        return False
    if (project_path / "uv.toml").is_file():
        return False
    pyproject = project_path / "pyproject.toml"
    if pyproject.is_file() and "uv" in read_toml_settings(pyproject).get("tool", {}):
        return True
    return project_uv_settings(project_path) is None


def merge_uv_settings(layers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Combine uv settings layers, highest precedence first, as uv does for the `exclude-newer` keys.

    `exclude-newer` comes from the first layer that sets it, `false` included, so a project can
    switch off a user-level cutoff. `exclude-newer-package` tables merge package by package, the
    higher layer winning a clash.
    """
    merged: dict[str, Any] = {}
    if (owner := next((layer for layer in layers if "exclude-newer" in layer), None)) is not None:
        merged["exclude-newer"] = owner["exclude-newer"]
    per_package: dict[str, Any] = {}
    for layer in reversed(layers):
        per_package.update({normalize_dist_name(k): v for k, v in layer.get("exclude-newer-package", {}).items()})
    if per_package:
        merged["exclude-newer-package"] = per_package
    return merged


def uv_default_index(layers: Sequence[Mapping[str, Any]], environ: Mapping[str, str]) -> str | None:
    """Return the index uv resolves from by default, or None when nothing names one (uv then uses PyPI).

    The order is uv's: `UV_DEFAULT_INDEX`, then the deprecated `UV_INDEX_URL`, then each settings
    layer's `[[tool.uv.index]]` entry with `default = true`, then its legacy `index-url`.

    Args:
        layers: The settings tables, highest precedence first (see `uv_settings_layers`).
        environ: The environment uv will run with.
    """
    for variable in (UV_DEFAULT_INDEX_ENV, UV_INDEX_URL_ENV):
        if environ.get(variable):
            return environ[variable]
    for layer in layers:
        for index in layer.get("index", []):
            if index.get("default") is True and index.get("url"):
                return index["url"]
        if layer.get("index-url"):
            return layer["index-url"]
    return None


def uv_indexes(layers: Sequence[Mapping[str, Any]], environ: Mapping[str, str]) -> list[PypiIndex]:
    """Return every index uv is told about: the environment's first, then each settings layer's.

    Each carries the setting that names it, its uv name if it has one (uv finds a login by it), and
    whether it can be the default or is asked only for the packages pinned to it.

    Args:
        layers: The settings tables, highest precedence first (see `uv_settings_layers`).
        environ: The environment uv will run with.
    """
    found = [
        PypiIndex(environ[variable], f"`{variable}`", default=True)
        for variable in UV_DEFAULT_INDEX_VARS
        if environ.get(variable)
    ]
    for variable in UV_INDEX_LIST_VARS:
        for entry in environ.get(variable, "").split():
            name, equals, url = entry.partition("=")
            named = bool(equals) and re.fullmatch(r"[\w-]+", name) is not None
            found.append(PypiIndex(url if named else entry, f"`{variable}`", name if named else None))
    for layer in layers:
        for index in layer.get("index", []):
            if not index.get("url"):
                continue
            name = index.get("name")
            source = f"the `{name}` index in your uv settings" if name else "`[[tool.uv.index]]` in your uv settings"
            default, explicit = index.get("default") is True, index.get("explicit") is True
            found.append(PypiIndex(index["url"], source, name, default=default, explicit=explicit))
        if layer.get("index-url"):
            found.append(PypiIndex(layer["index-url"], "`index-url` in your uv settings", default=True))
        found += [PypiIndex(url, "`extra-index-url` in your uv settings") for url in layer.get("extra-index-url", [])]
    return found


def uv_lock_registries(lockfile: Path) -> dict[str, str]:
    """Return the index uv.lock records for each package that comes from one, by canonical name.

    Empty when the lockfile cannot be read.
    """
    try:
        packages = tomllib.loads(lockfile.read_text(encoding="utf-8")).get("package", [])
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    return {
        normalize_dist_name(package["name"]): source["registry"]
        for package in packages
        if isinstance(source := package.get("source"), dict) and isinstance(source.get("registry"), str)
    }


def uv_index_sources(pyproject: Mapping[str, Any]) -> dict[str, str]:
    """Return the index name each `[tool.uv.sources]` entry pins a package to, by canonical name.

    shortcut: a source given as a list (one per environment marker) is read through its first entry
    that names an index; pins that differ by marker are not told apart.
    """
    pins: dict[str, str] = {}
    for name, source in (pyproject.get("tool", {}).get("uv", {}).get("sources", {}) or {}).items():
        entries = source if isinstance(source, list) else [source]
        named = (entry["index"] for entry in entries if isinstance(entry, dict) and isinstance(entry.get("index"), str))
        if index := next(named, None):
            pins[normalize_dist_name(name)] = index
    return pins


def locked_uv_settings(lock_options: Mapping[str, Any]) -> dict[str, Any]:
    """Read the `exclude-newer` settings uv recorded in `uv.lock`, in the shape uv settings take.

    For a span, uv writes a placeholder `exclude-newer = "0001-01-01T00:00:00Z"` beside the span
    itself (and a `{ timestamp, span }` table per package), so the span is what carries meaning.
    """
    locked: dict[str, Any] = {}
    if "exclude-newer-span" in lock_options:
        locked["exclude-newer"] = lock_options["exclude-newer-span"]
    elif "exclude-newer" in lock_options:
        locked["exclude-newer"] = lock_options["exclude-newer"]
    per_package = {
        name: value.get("span", value.get("timestamp")) if isinstance(value, dict) else value
        for name, value in lock_options.get("exclude-newer-package", {}).items()
    }
    if per_package:
        locked["exclude-newer-package"] = per_package
    return locked


def resolve_exclude_newer(raw: object, *, now: datetime) -> datetime | None:
    """Resolve one `exclude-newer` value, logging a value uv would reject rather than failing."""
    cutoff = parse_exclude_newer(raw, now=now)
    if cutoff is None and raw is not False:
        logger.debug("Ignoring uv exclude-newer value %r: not an instant, date or span uv accepts", raw)
    return cutoff


def release_cutoff_from_uv_settings(
    uv_settings: Mapping[str, Any],
    lock_options: Mapping[str, Any],
    *,
    env_exclude_newer: str | None,
    now: datetime,
    exception_setting: str | None = UV_EXCLUDE_NEWER_EXCEPTION_SETTING,
) -> ReleaseCutoff | None:
    """Build the cutoff `uv lock` will apply from the project's merged uv settings.

    A key the settings never mention falls back to the lockfile's `[options]`. Those record what
    uv applied last time, wherever it read it from, including config OSS IQ cannot see, such as a
    `--config-file` flag. A stale cutoff there only holds back a release `uv lock` would now
    accept, never the reverse.

    Args:
        uv_settings: The merged settings layers (see `merge_uv_settings`).
        lock_options: The `[options]` table of `uv.lock`.
        env_exclude_newer: `UV_EXCLUDE_NEWER`, which overrides every settings layer.
        now: The instant relative spans count back from.
        exception_setting: Where an exception for one release goes; None when OSS IQ cannot write one
            that uv would read (see `project_owns_uv_settings`).

    Returns:
        The cutoff, or None when uv applies none.
    """
    locked = locked_uv_settings(lock_options)
    if env_exclude_newer is not None:
        raw_default: object = env_exclude_newer
    else:
        raw_default = uv_settings["exclude-newer"] if "exclude-newer" in uv_settings else locked.get("exclude-newer")
    default = resolve_exclude_newer(raw_default, now=now) if raw_default is not None else None

    raw_per_package = (
        uv_settings["exclude-newer-package"]
        if "exclude-newer-package" in uv_settings
        else locked.get("exclude-newer-package", {})
    )
    per_package: dict[str, datetime | None] = {}
    for name, raw in raw_per_package.items():
        key = normalize_dist_name(name)
        if raw is False:
            per_package[key] = None
        elif (cutoff := resolve_exclude_newer(raw, now=now)) is not None:
            per_package[key] = cutoff

    if default is None and not any(per_package.values()):
        return None
    return ReleaseCutoff(
        source=UV_EXCLUDE_NEWER_SOURCE,
        default=default,
        per_package=per_package,
        exception_setting=exception_setting,
        # uv drops a file whose index sends no upload time, however old the release is.
        admits_undated=False,
    )


class PackageManagerPythonUv(AbstractPackageManagerApi):
    """
    Abstract Package Manager to extract installed versions
    of packages from different package managers.
    """

    settings: Settings
    package_manager_type: PackageManagerType = UV
    project_path: str
    supports_upgrade_session = True

    # Dynamic mapping between UV lockfile versions
    supported_versions = {"version == 1 && revision >= 3": "parse_lockfile_v1_r3"}

    @staticmethod
    def project_files(project_path: str) -> UvProject:
        return UvProject(
            os.path.join(project_path, UV.primary_manifest.name),
            # NOTE: we know for sure that for UV lockfile is never None,
            # hence [possibly-missing-attribute] warning is False Positive here
            os.path.join(project_path, UV.lockfile.name),  # type: ignore
        )

    @staticmethod
    def has_package_manager(project_path: str) -> bool:
        """
        Detect that UV package manager is used in a project_path.
        """
        project_files = PackageManagerPythonUv.project_files(project_path)

        if os.path.exists(project_files.manifest) and os.path.exists(project_files.lockfile):
            return True

        return False

    @staticmethod
    def registry_url(project_path: str) -> str | None:
        return uv_default_index(uv_settings_layers(Path(project_path), os.environ), os.environ)

    @staticmethod
    def registry_scopes(project_path: str) -> Mapping[str, str]:
        """Return each package the project pins to an index: by `[tool.uv.sources]`, else by what uv.lock records.

        A lock entry pins a package only to a configured index other than the default.
        """
        files = PackageManagerPythonUv.project_files(project_path)
        layers = uv_settings_layers(Path(project_path), os.environ)
        indexes = uv_indexes(layers, os.environ)
        default = (uv_default_index(layers, os.environ) or PYPI_SIMPLE).rstrip("/")
        configured = {index.url.rstrip("/") for index in indexes}
        pins = {
            name: registry
            for name, registry in uv_lock_registries(Path(files.lockfile)).items()
            if registry.rstrip("/") in configured and registry.rstrip("/") != default
        }
        named = {index.name: index.url for index in indexes if index.name}
        try:
            pyproject = tomllib.loads(Path(files.manifest).read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return pins
        return {**pins, **{pkg: named[index] for pkg, index in uv_index_sources(pyproject).items() if index in named}}

    @staticmethod
    def extra_index_urls(project_path: str) -> list[str]:
        indexes = uv_indexes(uv_settings_layers(Path(project_path), os.environ), os.environ)
        return [index.url for index in indexes if not index.default and not index.explicit]

    def registry_credentials(self) -> Mapping[str, RegistryCredential]:
        layers = uv_settings_layers(Path(self.project_path), os.environ)
        return pypi_credentials(
            uv_indexes(layers, os.environ),
            os.environ,
            stored=uv_stored_credential,
            keyring=uv_keyring_lookup(layers, os.environ),
        )

    def __init__(self, project_path: str, settings: Settings):
        super().__init__()
        self.settings = settings
        self.project_path = project_path

        # Validate that there's handler for UV version
        for version_condition, version_handler in self.supported_versions.items():
            if not getattr(self, version_handler, None):
                raise TypeError(
                    f"There's no handler for {version_handler} for the version condition: {version_condition}"
                )

    def parse_lockfile_v1_r3(self, project_package_name: str, uv_lock_data: dict) -> tuple[Dependency, dict]:
        """
        Lockfile parser for UV version `1` and revision `3`
        """
        builder = UVTreeBuilderV1R3(uv_lock_data)
        root_node = builder.build_graph(project_package_name)
        if not root_node:
            raise PackageManagerLockfileParsingError("Cannot parse UV lockfile")

        return root_node, builder.registry

    def get_lockfile_parser(
        self, version: int | str | None, revision: int | str | None
    ) -> Callable[..., tuple[Dependency, dict]]:
        """
        Find and return lockfile parser instance
        """

        context = {"version": version, "revision": revision}

        handler_name = find_lockfile_parser(self.supported_versions, context)
        if not handler_name or not hasattr(self, handler_name):
            raise PackageManagerLockfileParsingError(
                f"There's no parser for UV version `{version}` and revision `{revision}`"
            )

        return getattr(self, handler_name)

    @staticmethod
    def constraint_dependencies_setting(
        dep_tree: Dependency,
        constraint_ranges: dict[str, list[str]],
        override_specs: dict[str, str],
        ossiq_overrides: dict[str, str] | None = None,
        source_file: str = "pyproject.toml",
    ) -> None:
        """Set constraint_info on every node under dep_tree that [tool.uv] constrains or overrides.

        constraint_ranges maps normalised package name to the specifiers [tool.uv]
        constraint-dependencies puts on it. uv intersects them with every requirement on the
        package, so each is added to the node's parent_constraints for the solver and recorded as
        `ConstraintSource.constraint_range` for the direct pick. A transitive package becomes
        ADDITIVE; a direct one keeps its manifest's classification, since that range is still the
        user's to rewrite.

        override_specs and ossiq_overrides map normalised package name to the raw "pkg==version"
        specifier currently in [tool.uv] override-dependencies / [tool.ossiq.metadata] overrides
        respectively. is_ossiq_authored is only True when the two specifiers match exactly - if
        the user hand-edits the override's version, the values diverge and it correctly flips to
        False, even though the package name is still present in our last-written record.
        """
        ossiq_overrides = ossiq_overrides or {}
        direct = {id(dep) for dep in {**dep_tree.dependencies, **dep_tree.optional_dependencies}.values()}
        # Nodes are shared between parents, so each is visited once rather than once per path.
        seen: set[int] = set()
        pending = [dep_tree]
        while pending:
            node = pending.pop()
            for dep in {**node.dependencies, **node.optional_dependencies}.values():
                if id(dep) in seen:
                    continue
                seen.add(id(dep))
                pending.append(dep)
                norm = normalize_dist_name(dep.canonical_name)
                if norm in override_specs:
                    dep.constraint_info = ConstraintSource(
                        type=ConstraintType.OVERRIDE,
                        source_file=source_file,
                        is_ossiq_authored=ossiq_overrides.get(norm) == override_specs[norm],
                    )
                elif norm in constraint_ranges:
                    ranges = constraint_ranges[norm]
                    dep.parent_constraints.extend(ranges)
                    cap = ",".join(ranges) or None
                    if id(dep) in direct:
                        dep.constraint_info = dataclasses.replace(dep.constraint_info, constraint_range=cap)
                    else:
                        dep.constraint_info = ConstraintSource(
                            type=ConstraintType.ADDITIVE, source_file=source_file, constraint_range=cap
                        )

    def load_pyproject_data(self):
        """
        Read and parse project-related data
        """
        project_files = PackageManagerPythonUv.project_files(self.project_path)

        try:
            with open(project_files.manifest, "rb") as f:
                pyproject_data = tomllib.load(f)
            with open(project_files.lockfile, "rb") as f:
                uv_lock_data = tomllib.load(f)
        except (FileNotFoundError, tomllib.TOMLDecodeError) as e:
            raise PackageManagerLockfileParsingError("Failed to read UV project files") from e

        return pyproject_data, uv_lock_data

    def release_cutoff(self) -> ReleaseCutoff | None:
        """Return the `exclude-newer` cutoff `uv lock` will resolve against for this project.

        Reads what uv reads — `UV_EXCLUDE_NEWER`, then the project's, the user's and the system's
        settings — since `apply` runs uv with this process's environment.
        """
        lockfile = Path(PackageManagerPythonUv.project_files(self.project_path).lockfile)
        # The lock's options are only a fallback: a project not locked yet, or a lock uv cannot read
        # either, leaves the settings alone to decide the cutoff.
        try:
            lock_options = tomllib.loads(lockfile.read_text(encoding="utf-8")).get("options", {})
        except (FileNotFoundError, tomllib.TOMLDecodeError):
            lock_options = {}
        project_path = Path(self.project_path)
        owned = project_owns_uv_settings(project_path, os.environ)
        return release_cutoff_from_uv_settings(
            merge_uv_settings(uv_settings_layers(project_path, os.environ)),
            lock_options,
            env_exclude_newer=os.environ.get(UV_EXCLUDE_NEWER_ENV) or None,
            now=datetime.now(UTC),
            exception_setting=UV_EXCLUDE_NEWER_EXCEPTION_SETTING if owned else None,
        )

    def installer_caps(self) -> dict[str, str]:
        """Return `[tool.uv] constraint-dependencies` as {normalised name: range}, read from pyproject.toml alone.

        Needs no lockfile, so `add` can honour a cap in a project that has never been locked.
        """
        manifest = Path(PackageManagerPythonUv.project_files(self.project_path).manifest)
        ranges = constraint_ranges(tomllib.loads(manifest.read_text(encoding="utf-8")))
        return {name: ",".join(specs) for name, specs in ranges.items() if specs}

    def project_info(self) -> Project:
        """
        Extract project dependencies using file format from a specific
        package manager.
        """

        pyproject_data, uv_lock_data = self.load_pyproject_data()
        project_package_name = pyproject_data.get("project", {}).get("name", os.path.basename(self.project_path))

        # NOTE: each lockfile could have different parser.
        # Which parser to use determined by version and revision
        # attributes from within lockfile itself.
        lockfile_parser = self.get_lockfile_parser(
            uv_lock_data.get("version", None), uv_lock_data.get("revision", None)
        )

        dependency_tree, registry = lockfile_parser(project_package_name, uv_lock_data)

        pyproject_specs = parse_pyproject_direct_specifiers(pyproject_data)
        divergent = apply_pyproject_constraints(dependency_tree, pyproject_specs)

        requires_python = pyproject_data.get("project", {}).get("requires-python")
        engine_constraints = None
        if requires_python:
            min_py = extract_min_python_version(requires_python)
            if min_py:
                engine_constraints = {"python": min_py}

        if not self.settings.skip_pypi_enrichment:
            enrich_registry_constraints(
                registry,
                PackageRegistryApiPypi(self.settings, self.registry_credentials()).fetch_requires_dist,
                python_floor=engine_constraints["python"] if engine_constraints else None,
                root=dependency_tree,
            )

        # Constraint/Override settings from [tool.uv] section
        uv_section = pyproject_data.get("tool", {}).get("uv", {})
        override_specs: list[str] = uv_section.get("override-dependencies", [])
        ranges_by_name = constraint_ranges(pyproject_data)
        if ranges_by_name or override_specs:
            override_specs_by_name = {normalize_dist_name(s): s for s in override_specs}
            ossiq_metadata = pyproject_data.get("tool", {}).get("ossiq", {}).get("metadata", {})
            ossiq_overrides_by_name = {normalize_dist_name(s): s for s in ossiq_metadata.get("overrides", [])}
            self.constraint_dependencies_setting(
                dependency_tree, ranges_by_name, override_specs_by_name, ossiq_overrides_by_name
            )

        return Project(
            package_manager_type=self.package_manager_type,
            name=project_package_name,
            project_path=self.project_path,
            dependency_tree=dependency_tree,
            engine_constraints=engine_constraints,
            manifest_lock_divergent=divergent,
        )

    @staticmethod
    def resolve_direct_specifier(entry: UpdateEntry, pin_all: bool) -> str | None:
        """Return the new specifier string to write into pyproject.toml, or the original when lockfile-only.

        When the return value equals entry.version_defined, no pyproject.toml edit is needed —
        the caller should add the package to --upgrade-package on uv lock instead.
        Forced (--override) entries always pin exact, regardless of mode.
        """
        if entry.is_forced or pin_all:
            return f"=={entry.recommended_version}"
        return PackageRegistryApiPypi.rewrite_specifier(
            entry.version_defined, entry.recommended_version, entry.constraint_type
        )

    def execute_update(
        self, plan: UpdatePlan, on_pass: Callable[[int, int], None] | None = None, lock_only: bool = False
    ) -> None:
        """Apply specifier rewrites, run uv lock + uv sync in-process. Restores pyproject.toml on failure.
        With `lock_only`, only `uv lock` runs and the virtualenv is left alone.

        Parses pyproject.toml once and buckets every direct dependency string by normalised
        name, rather than calling find_pyproject_direct_specifiers (a full re-parse) once per
        changed package: that was both an O(n) redundant re-parse of an unchanging document for
        n changed packages, and fragile - a parse failure there silently returns [], which would
        make every *remaining* package in the loop receive no rewrite with no warning raised.
        Parsing content once, up front, before any specifier is rewritten, means an unparseable
        manifest fails loudly for the whole update instead of degrading package-by-package.
        """
        manifest_path = Path(plan.project_path) / "pyproject.toml"
        original_content = manifest_path.read_text(encoding="utf-8")

        try:
            parsed = tomllib.loads(original_content)
        except tomllib.TOMLDecodeError as exc:
            raise PackageManagerExecutionError(f"pyproject.toml is not valid TOML: {exc}") from exc

        dependency_strings_by_name: dict[str, list[str]] = defaultdict(list)
        for dep_str in direct_dependency_strings(parsed):
            try:
                req = Requirement(dep_str)
            except InvalidRequirement:
                continue
            dependency_strings_by_name[normalize_dist_name(req.name)].append(dep_str)

        content = original_content
        for entry in plan.direct_entries:
            new_spec = self.resolve_direct_specifier(entry, plan.pin_all)
            if new_spec != entry.version_defined:
                spec_to_write = new_spec or f"=={entry.recommended_version}"
                for original_dep_str in dependency_strings_by_name.get(normalize_dist_name(entry.package_name), []):
                    content = content.replace(
                        f'"{original_dep_str}"', f'"{replace_specifier(original_dep_str, spec_to_write)}"', 1
                    )

        forced_transitive = {
            entry.package_name: entry.recommended_version for entry in plan.transitive_entries if entry.is_forced
        }
        if forced_transitive:
            existing_overrides = _parse_toml_array_specs(parsed, ("tool", "uv"), "override-dependencies")
            existing_metadata = _parse_toml_array_specs(parsed, ("tool", "ossiq", "metadata"), "overrides")

            to_write: dict[str, str] = {}
            for name, version in forced_transitive.items():
                norm = normalize_dist_name(name)
                existing_spec = existing_overrides.get(norm)
                # Skip a package whose current override value isn't the one we last wrote — the
                # user has taken ownership of it (or it was always theirs). Never overwrite silently.
                if existing_spec is not None and existing_metadata.get(norm) != existing_spec:
                    continue
                to_write[name] = version

            if to_write:
                content = upsert_uv_override_dependencies(content, to_write)
                content = upsert_ossiq_metadata_overrides(content, to_write)

        # The user forced these past the cutoff (`--override`, or yes to a CVE-fix prompt): admit exactly them,
        # and drop the earlier ones the global cutoff has caught up with. A cutoff with no exception setting is
        # read from somewhere else, where a `[tool.uv]` entry written here is ignored or hides what uv reads.
        cutoff = self.release_cutoff()
        if cutoff is None or cutoff.exception_setting is not None:
            exemptions = {
                entry.package_name: entry.published_past_cutoff
                for entry in plan.all_entries
                if entry.is_forced and entry.published_past_cutoff is not None
            }
            global_cutoff = cutoff.default if cutoff else None
            content = update_exclude_newer_package(
                content,
                exemptions,
                global_cutoff=global_cutoff,
                now=datetime.now(UTC),
                # UV_EXCLUDE_NEWER replaces the files' cutoff for this run only, and runs without it still need
                # every exemption that the files' own cutoff does not cover.
                prune=not os.environ.get(UV_EXCLUDE_NEWER_ENV),
            )

        if content != original_content:
            manifest_path.write_text(content, encoding="utf-8")

        upgrade_args = [
            arg
            for entry in plan.all_entries
            for arg in ("--upgrade-package", f"{entry.package_name}=={entry.recommended_version}")
        ]
        lock_path = Path(plan.project_path) / UV.lockfile.name  # ty: ignore
        original_lock = lock_path.read_bytes() if lock_path.exists() else None
        try:
            # uv's refusal is captured: the caller may redraw the screen and bury it, and an agent only reads the error.
            subprocess.run(
                ["uv", "lock"] + upgrade_args, cwd=plan.project_path, check=True, stderr=subprocess.PIPE, text=True
            )
            if not lock_only:
                subprocess.run(["uv", "sync"], cwd=plan.project_path, check=True)
        except subprocess.CalledProcessError as exc:
            manifest_path.write_text(original_content, encoding="utf-8")
            # `uv lock` may have succeeded before `uv sync` failed; the lock must not outlive the manifest.
            if original_lock is None:
                lock_path.unlink(missing_ok=True)
            else:
                lock_path.write_bytes(original_lock)
            detail = (exc.stderr or "").strip()
            message = f"uv command failed (exit {exc.returncode})"
            raise PackageManagerExecutionError(f"{message}:\n{detail}" if detail else message) from exc

    def sync_environment(self) -> None:
        """Run `uv sync` so the virtualenv matches uv.lock as it is on disk."""
        try:
            subprocess.run(["uv", "sync"], cwd=self.project_path, check=True)
        except subprocess.CalledProcessError as exc:
            raise PackageManagerExecutionError(f"uv command failed (exit {exc.returncode})") from exc

    def install_package(self, package_name: str, version: str | None = None) -> int:
        """Run uv add to install a package into the project. Restores pyproject.toml on failure.

        `uv add <spec>` edits pyproject.toml itself, so there's no ossiq-side write to validate
        first - only the subprocess outcome to guard, the same way execute_update does.
        """
        spec = f"{package_name}=={version}" if version else package_name
        manifest_path = Path(self.project_path) / "pyproject.toml"
        original_content = manifest_path.read_text(encoding="utf-8")

        try:
            subprocess.run(["uv", "add", spec], cwd=self.project_path, check=True)
        except subprocess.CalledProcessError as exc:
            manifest_path.write_text(original_content, encoding="utf-8")
            raise PackageManagerExecutionError(f"uv add failed (exit {exc.returncode})") from exc
        return 0

    def __repr__(self):
        return f"{self.package_manager_type.name} Package Manager"
