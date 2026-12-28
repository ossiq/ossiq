"""
Module to operate with package versions
"""

import re
from dataclasses import dataclass, field

from ossiq.domain.common import ConstraintType
from ossiq.domain.provenance import TrustTier
from ossiq.domain.runtime import ModuleSystem

# Version is unpublished from the Package Registry or Unknown
VERSION_NO_DIFF = 10
# Version installed and the latest in the Registry are the same
VERSION_LATEST = 0
# Installed version is a major version behind
VERSION_DIFF_MAJOR = 5
# Installd version is a minor version behind
VERSION_DIFF_MINOR = 4
# Installed version is patch version behind
VERSION_DIFF_PATCH = 3
# Installed version is pre-release version behind (same meaning as VERSION_LATEST)
VERSION_DIFF_PRERELEASE = 2
# Installed version is build version behind (same meaning as VERSION_LATEST)
VERSION_DIFF_BUILD = 1

VERSION_DIFF_TYPES_MAP = {
    "DIFF_MAJOR": VERSION_DIFF_MAJOR,
    "DIFF_MINOR": VERSION_DIFF_MINOR,
    "DIFF_PATCH": VERSION_DIFF_PATCH,
    "DIFF_PRERELEASE": VERSION_DIFF_PRERELEASE,
    "DIFF_BUILD": VERSION_DIFF_BUILD,
    "NO_DIFF": VERSION_NO_DIFF,
    "LATEST": VERSION_LATEST,
}

VERSION_INVERSED_DIFF_TYPES_MAP = {val: key for key, val in VERSION_DIFF_TYPES_MAP.items()}


@dataclass
class VersionsDifference:
    version1: str
    version2: str
    diff_index: int
    diff_name: str


@dataclass(frozen=True)
class PeerDependency:
    """A peer requirement a published version declares on another package (npm only)."""

    spec: str
    optional: bool = False
    """npm's `peerDependenciesMeta.<name>.optional`: the requirement binds only when the package is installed."""


@dataclass(frozen=True)
class PackageVersion:
    """
    Partial version information typically pulled from package registry.
    """

    version: str
    license: str | None
    package_url: str
    declared_dependencies: dict[str, str]
    declared_optional_dependencies: dict[str, str] | None = None
    """This release's `optionalDependencies` (npm only); None when it declares none."""
    runtime_requirements: dict[str, str] | None = None
    description: str | None = None
    published_date_iso: str | None = None
    unpublished_date_iso: str | None = None
    is_yanked: bool = False
    is_unpublished: bool = False
    is_deprecated: bool = False
    deprecation_message: str | None = None
    """The maintainer's note on a deprecated release (npm only; PyPI has no per-release deprecation)."""
    is_prerelease: bool = False
    # Version constraint as declared in the project manifest (e.g. "^1.2.3", ">=1.0,<2.0").
    # Not populated by registry adapters — set at scan time from Dependency.version_defined.
    version_constraint: str | None = None
    runs_code_at_install: bool | None = None
    install_execution_reason: str | None = None
    module_system: ModuleSystem | None = None
    """This release's own module format (npm only, from `type`/`exports`). Always None on PyPI."""
    declared_peer_dependencies: dict[str, PeerDependency] = field(default_factory=dict)
    """This release's peer requirements (npm only). Always empty on PyPI."""
    trust_tier: TrustTier | None = None
    """Build evidence the registry holds for this release. None when it could not be determined
    (the lookup failed, or the release is only known as unpublished/deleted); never a stand-in for NONE."""


def create_version_difference_no_diff(v1: str | None, v2: str | None) -> VersionsDifference:
    """
    Create a VersionsDifference for versions that cannot be compared.

    Used when versions are None, empty, or invalid. Marks them as incomparable
    with VERSION_NO_DIFF status.

    Args:
        v1: First version string (or None)
        v2: Second version string (or None)

    Returns:
        VersionsDifference with NO_DIFF status
    """
    return VersionsDifference(
        v1 if v1 else "N/A",
        v2 if v2 else "N/A",
        VERSION_NO_DIFF,
        diff_name=VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_NO_DIFF],
    )


def normalize_version(version: str) -> str:
    """
    Normalize version string by stripping version modifiers.

    Removes common version modifiers from package.json and pyproject.toml:
    - npm and pnpm: ^, ~, >, <, >=, <=, =, *, x, latest, etc.
    - Python: ==, >=, <=, >, <, ~=, !=, ===, etc.

    Examples:
        "^1.2.3" -> "1.2.3"
        "~1.2.3" -> "1.2.3"
        ">=1.2.3" -> "1.2.3"
        "==1.2.3" -> "1.2.3"
        "1.2.x" -> "1.2.x"

    Args:
        version: Version string with optional modifiers

    Returns:
        Clean version string without modifiers
    """
    if not version:
        return version

    # Strip whitespace
    version = version.strip()

    # Remove common version modifiers (^, ~, >=, <=, ==, >, <, =, !=, ~=, ===)
    # Pattern matches these operators at the start of the string
    pattern = r"^(~=|===|==|!=|>=|<=|>|<|=|\^|~|\*)\s*"
    version = re.sub(pattern, "", version)

    # Handle version ranges by taking the first version
    # e.g., "1.2.3 - 2.0.0" -> "1.2.3"
    if " - " in version:
        version = version.split(" - ")[0].strip()

    # Handle OR conditions by taking the first version
    # e.g., "1.2.3 || 2.0.0" -> "1.2.3"
    if "||" in version:
        version = version.split("||")[0].strip()

    # Handle spaces (some formats might have "1.2.3 <2.0.0")
    if " " in version:
        version = version.split()[0].strip()

    return version


def pad_npm_version(version: str) -> str:
    """Pad an npm version to exactly three segments so semver can parse it.

    npm accepts partial versions ("14", "14.2") where strict semver does not. Shared by every
    npm-side parser — `solver.version_matchers.major_key`,
    `service.project.breaking_changes.npm_sort_key` and `service.library_scan` — so a version one
    of them considers parseable is never rejected by another.

    Args:
        version: A version string, possibly with fewer or more than three dotted segments.

    Returns:
        The first three dot-separated segments, zero-filled on the right. The split is on "."
        alone, so a dotted prerelease ("1.2.3-rc.1") loses its tail — harmless for every current
        caller, but this is not a general-purpose semver normalizer.
    """
    parts = version.split(".")
    while len(parts) < 3:
        parts.append("0")
    return ".".join(parts[:3])


# ---------------------------------------------------------------------------
# Version-specifier classification
# ---------------------------------------------------------------------------

# npm: bare semver — optional leading "v", 1-3 dot-separated integers, optional pre-release/build.
# The suffix is one optional group: its class holds [.-] too, so repeating it backtracks exponentially.
_NPM_BARE_SEMVER = re.compile(r"^v?\d+(\.\d+){0,2}([.-][a-zA-Z0-9._-]+)?$")

# PyPI: exact pin — ==x.y.z with no wildcard "*" suffix
_PYPI_EXACT_PIN = re.compile(r"^==\d[^*]*$")

# PyPI: single lower-bound only — >=x.y.z with nothing else
_PYPI_LOWER_BOUND_ONLY = re.compile(r"^>=\s*\d[^\s,]*$")


def split_npm_alias(constraint: str) -> tuple[str, str]:
    """Split an npm alias specifier into its prefix and the range inside it.

    ``npm:wrap-ansi@^7.0.0`` -> ``("npm:wrap-ansi@", "^7.0.0")``;  ``npm:@scope/pkg`` ->
    ``("npm:@scope/pkg@", "")``, any version. Anything else has no prefix: ``("", constraint)``.
    """
    s = constraint.strip()
    if not s.startswith("npm:"):
        return "", constraint
    name, _, declared = s.removeprefix("npm:").rpartition("@")
    # Without a range, the last `@` is the scope's own, or there is none.
    return (f"npm:{name}@", declared) if name else (f"{s}@", "")


def classify_npm_specifier(spec: str | None) -> ConstraintType:
    """Classify an npm version specifier as DECLARED, NARROWED, or PINNED.

    Rules:
    - None / "" / "*" / "latest"  -> DECLARED
    - Starts with "^" or "~"      -> DECLARED  (npm conventions)
    - Bare semver "x.y.z"         -> PINNED
    - Anything else               -> NARROWED  (explicit range, OR, comparisons)
    - An npm alias                -> whatever the range inside it is
    """
    if not spec:
        return ConstraintType.DECLARED
    s = split_npm_alias(spec)[1].strip()
    if not s or s in ("*", "latest"):
        return ConstraintType.DECLARED
    if s.startswith("^") or s.startswith("~"):
        return ConstraintType.DECLARED
    if _NPM_BARE_SEMVER.fullmatch(s):
        return ConstraintType.PINNED
    return ConstraintType.NARROWED


def classify_pypi_specifier(spec: str | None) -> ConstraintType:
    """Classify a PEP 440 version specifier as DECLARED, NARROWED, or PINNED.

    Rules:
    - None / ""            -> DECLARED
    - Single ">=x.y.z"    -> DECLARED  (standard lower-bound practice)
    - "==x.y.z" (no "*")  -> PINNED
    - Everything else      -> NARROWED  (~=, ==x.*, !=, compound ",", any "<"/"<=")
    """
    if not spec:
        return ConstraintType.DECLARED
    s = spec.strip()
    if not s:
        return ConstraintType.DECLARED
    if _PYPI_LOWER_BOUND_ONLY.fullmatch(s):
        return ConstraintType.DECLARED
    if _PYPI_EXACT_PIN.fullmatch(s):
        return ConstraintType.PINNED
    return ConstraintType.NARROWED
