"""
Constraint resolution for library projects that ship without a lockfile.

Libraries declare version ranges (e.g. ^4.18.0) rather than pinned versions.
`resolve_library_constraints` enriches a no-lockfile Project by replacing each
dep's version_installed (currently the normalised lower bound of the range) with
the latest published version that still satisfies the declared constraint. This
prevents the solver from producing within-range noise recommendations and ensures
only cross-major updates that require a constraint edit are surfaced.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import requests
import semver
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion as PackagingInvalidVersion
from packaging.version import Version as PackagingVersion

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.common import CapReach, ConstraintType, ProjectPackagesRegistry
from ossiq.domain.exceptions import ApplicationError
from ossiq.domain.project import Dependency, Project
from ossiq.domain.version import normalize_version, pad_npm_version, split_npm_alias
from ossiq.solver.range_widening import widen_npm_range
from ossiq.solver.version_matchers import (
    is_version_range,
    npm_version_satisfies_range,
    strip_npm_alias,
    version_satisfies_constraint,
)
from ossiq.tree.builder import CATEGORY_PEER

# The suffix is one optional group: its class holds [.-] too, so repeating it backtracks exponentially.
_BARE_SEMVER = re.compile(r"^v?\d+(\.\d+){2}([.-][a-zA-Z0-9._-]+)?$")


def parse_npm_version(v: str) -> semver.Version:
    """Parse an npm version, tolerating missing minor/patch segments."""
    return semver.Version.parse(pad_npm_version(v))


def _max_stable(versions: list[str]) -> str:
    stable = [v for v in versions if parse_npm_version(v).prerelease is None]
    candidates = stable or versions
    return str(max(candidates, key=parse_npm_version))


def _max_pep440(versions: list[str]) -> str | None:
    """Return the highest PEP 440 version string from *versions*, or None if none parse."""
    parsed: list[tuple[PackagingVersion, str]] = []
    for v in versions:
        try:
            parsed.append((PackagingVersion(v), v))
        except PackagingInvalidVersion:
            pass
    return max(parsed, key=lambda pair: pair[0])[1] if parsed else None


def latest_version_for_constraint(versions: list[str], constraint: str) -> str:
    """Return the latest version from *versions* that satisfies *constraint*.

    Reads PEP 440 specifiers and every npm range. Falls back to normalize_version(constraint) for an
    exact version, for a range no version satisfies, and for what is no range at all.
    """
    if not versions:
        return normalize_version(constraint)

    s = constraint.strip()

    if not s or s in ("*", "latest"):
        return _max_stable(versions)

    if _BARE_SEMVER.fullmatch(s):
        return s.removeprefix("v")

    try:
        spec = SpecifierSet(s)
        filtered = list(spec.filter(versions, prereleases=False))
        if filtered:
            result = _max_pep440(filtered)
            if result:
                return result
    except InvalidSpecifier:
        if is_version_range(s, ProjectPackagesRegistry.NPM):
            admitted = [v for v in versions if npm_version_satisfies_range(v, s)]
            if admitted:
                return _max_stable(admitted)

    return normalize_version(constraint)


@dataclass(frozen=True)
class UpgradePath:
    """A cross-constraint upgrade opportunity for a direct dependency in a library project."""

    package_name: str
    current_constraint: str
    latest_in_range: str
    latest_available: str
    suggested_constraint: str


def compute_upgrade_paths(
    project: Project,
    registry: AbstractPackageRegistryApi,
    reach: CapReach = CapReach.LINE,
) -> list[UpgradePath]:
    """Return constraint widening opportunities for a no-lockfile project.

    For each direct dependency (production and optional), compares the latest version
    satisfying the declared constraint (version_installed, enriched by
    resolve_library_constraints) against the registry's absolute latest stable release.
    Where the latest available is outside the current range, emits an UpgradePath with
    a suggested updated constraint, whose cap rises as far as *reach* says.

    Returns an empty list if the project has a lockfile or no widening is needed.
    Must be called after resolve_library_constraints so version_installed reflects
    the true latest-in-range, not the lower-bound fallback.
    """
    if project.has_lockfile:
        return []

    all_deps: dict[str, Dependency] = {
        **project.dependency_tree.dependencies,
        **project.dependency_tree.optional_dependencies,
    }
    deps_with_constraint = [dep for dep in all_deps.values() if dep.version_defined and not dep.is_unresolved]
    if not deps_with_constraint:
        return []

    try:
        packages = registry.packages_info_batch([dep.canonical_name for dep in deps_with_constraint]).data
    except (ApplicationError, requests.RequestException):
        return []

    paths: list[UpgradePath] = []
    for dep in deps_with_constraint:
        try:
            version_defined = dep.version_defined
            if not version_defined:
                continue
            pkg = packages.get(dep.canonical_name)
            if not pkg or not pkg.latest_version:
                continue
            latest_available = pkg.latest_version
            # Rewriting a range that admits the latest release would narrow it. A tag names no range to widen.
            if version_satisfies_constraint(
                latest_available, version_defined, project.package_manager_type.package_registry
            ):
                continue
            if dep.categories == [CATEGORY_PEER]:
                # A peer range is a promise to the project's users: `upgrade` adds to it, so suggest that.
                alias, declared = split_npm_alias(version_defined)
                widened = widen_npm_range(declared, latest_available, add=True, reach=reach)
                suggested = widened and f"{alias}{widened}"
            else:
                suggested = registry.rewrite_specifier(version_defined, latest_available, reach=reach)
            if not suggested or suggested == version_defined:
                continue
            paths.append(
                UpgradePath(
                    package_name=dep.canonical_name,
                    current_constraint=version_defined,
                    latest_in_range=dep.version_installed,
                    latest_available=latest_available,
                    suggested_constraint=suggested,
                )
            )
        except (ApplicationError, ValueError):
            continue

    return paths


def resolve_library_constraints(project: Project, registry: AbstractPackageRegistryApi) -> Project:
    """Enrich a no-lockfile Project with registry-resolved version_installed values.

    For each direct dependency, replaces the normalised lower-bound version
    (e.g. "4.18.0" from "^4.18.0") with the latest published version that still
    satisfies the declared constraint (e.g. "4.21.2"). This prevents the solver
    from recommending updates that would not require any change to package.json.
    An npm alias is resolved under its registry name, and a dist-tag by what it points at.

    A dependency no published release answers is marked `is_unresolved`: `workspace:` and
    `catalog:`, an unknown tag, a range nothing meets. The registry is not asked about a
    `workspace:` one, whose name may be private.

    Returns the project unchanged when:
    - the project has a lockfile (enrichment is not needed)
    - the registry call fails (graceful degradation)
    - a dep has no version_defined to resolve against
    """
    if project.has_lockfile:
        return project

    all_deps: dict[str, Dependency] = {
        **project.dependency_tree.dependencies,
        **project.dependency_tree.optional_dependencies,
    }
    deps: list[Dependency] = []
    for dep in all_deps.values():
        if dep.version_defined is None:
            continue
        # A range or a tag has no colon; `workspace:`, `catalog:` and a URL do.
        dep.is_unresolved = ":" in strip_npm_alias(dep.version_defined)
        if not dep.is_unresolved:
            deps.append(dep)
    if not deps:
        return project

    try:
        packages = registry.packages_info_batch([dep.canonical_name for dep in deps]).data
    except (ApplicationError, requests.RequestException):
        return project

    for dep in deps:
        try:
            releases = list(registry.package_versions(dep.canonical_name))
        except (ApplicationError, requests.RequestException):
            continue
        if not releases:
            continue
        declared = strip_npm_alias(dep.version_defined or "")
        package = packages.get(dep.canonical_name)
        if package and (tagged := package.dist_tags.get(declared.strip())):
            dep.version_installed = tagged
            continue
        versions = [str(pv.version) for pv in releases if not pv.is_prerelease] or [str(pv.version) for pv in releases]
        # The installer takes the newest release both the declared range and its own cap admit.
        spec = ",".join(filter(None, (declared, dep.constraint_info.constraint_range)))
        dep.version_installed = latest_version_for_constraint(versions, spec)
        # An exact version stays even when the registry no longer lists it: it may be installed all the same.
        dep.is_unresolved = dep.constraint_info.type != ConstraintType.PINNED and not any(
            dep.version_installed == str(pv.version) for pv in releases
        )

    return project
