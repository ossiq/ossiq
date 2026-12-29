"""Reading the dependency specifiers and constraints a uv project's pyproject.toml declares."""

from __future__ import annotations

import dataclasses
import tomllib

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet

from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.project import Dependency
from ossiq.domain.version import classify_pypi_specifier
from ossiq.solver.version_matchers import combine_declared_ranges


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


def override_value(spec: str) -> str:
    """Return what an `[tool.uv] override-dependencies` entry forces its package to: a specifier, or a direct URL.

    The URL itself is left out, since it can carry a login and this value is printed.
    """
    try:
        req = Requirement(spec)
    except InvalidRequirement:
        return spec
    return "a direct URL" if req.url else str(req.specifier)


def parse_pyproject_direct_specifiers(pyproject_data: dict) -> dict[str, list[str | None]]:
    """Return {canonical_name: [specifier, ...]} for all direct deps declared in pyproject.toml.

    Covers every section direct_dependency_strings reads, in its order, so a production
    specifier is the last one. None stands for a declaration without a specifier.
    """
    result: dict[str, list[str | None]] = {}
    for dep_str in direct_dependency_strings(pyproject_data):
        try:
            req = Requirement(dep_str)
            result.setdefault(normalize_dist_name(req.name), []).append(str(req.specifier) or None)
        except (InvalidRequirement, ValueError):
            pass
    return result


def apply_pyproject_constraints(root: Dependency, pyproject_specs: dict[str, list[str | None]]) -> list[str]:
    """Reassert version_constraint_declared on root's direct deps from pyproject.toml.

    LockfileTreeBuilder.build_graph already sets version_constraint_declared from
    the lockfile's own recorded specifier (uv.lock's [package.metadata].requires-dist), but
    that can be stale if pyproject.toml was hand-edited since the last `uv lock`. pyproject.toml
    is the actual manifest, so its value always wins for the user-facing declared constraint.

    A package declared in several sections is held to all of them, since uv locks them together.

    Returns names of packages whose lockfile specifier allows other versions than pyproject.toml's
    (i.e. the lockfile is stale and needs `uv lock` to regenerate).
    """
    divergent: list[str] = []
    for dep in {**root.dependencies, **root.optional_dependencies}.values():
        canonical = normalize_dist_name(dep.canonical_name)
        if canonical not in pyproject_specs:
            continue
        specs = pyproject_specs[canonical]
        # The lockfile records one of them, the last. Compared as clause sets: uv.lock keeps the
        # manifest's clause order, packaging sorts it.
        if SpecifierSet(dep.version_constraint_declared or "") != SpecifierSet(specs[-1] or ""):
            divergent.append(dep.name)
        declared = combine_declared_ranges(
            [spec for spec in specs if spec], dep.version_installed, ProjectPackagesRegistry.PYPI
        )
        dep.version_constraint_declared = declared
        if len(specs) > 1:
            dep.constraint_info = dataclasses.replace(dep.constraint_info, type=classify_pypi_specifier(declared))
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
