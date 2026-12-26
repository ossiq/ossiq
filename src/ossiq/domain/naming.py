"""Package names: display, normalisation, `name=value` specs and purls."""

import re
from collections.abc import Callable, Iterable
from urllib.parse import quote

from ossiq.domain.common import ProjectPackagesRegistry


def display_package_name(package_name: str, dependency_name: str | None) -> str:
    """How to name a dependency to a human: the manifest key, plus the registry name when aliased.

    npm aliases let one package be installed several times under different keys
    (`uuid-v7: "npm:uuid@^7.0.0"`), and every one of them carries `uuid` as its registry name.
    Printing only that name renders them as indistinguishable duplicate rows.

    One function rather than a property on each of ScanRecord and UpdateEntry, so the scan and the
    update plan can never name the same dependency two different ways.

    Args:
        package_name: The canonical registry name.
        dependency_name: The manifest key, when known and possibly different.

    Returns:
        "key (registry-name)" for an alias, the plain name otherwise.
    """
    if dependency_name and dependency_name != package_name:
        return f"{dependency_name} ({package_name})"
    return package_name


PURL_TYPE: dict[str, str] = {
    "NPM": "npm",
    "PYPI": "pypi",
}


# Leading distribution name in a dependency specifier (stops at version operators, the extras
# bracket, environment markers, whitespace).
DIST_NAME_RE = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)")


def normalize_dist_name(spec: str) -> str:
    """Extract and normalise a distribution name from a dependency specifier.

    Strips version operators, extras, environment markers and whitespace, then applies PyPA name
    normalization (lowercase; collapse runs of [-_.] to a single '-'). Scoped npm names survive
    intact apart from case, since the pattern doesn't match a leading '@'.

    Examples:
        "urllib3<2.0"             -> "urllib3"
        "requests[security]>=2.0" -> "requests"
        "My_Package"              -> "my-package"
        "@Scope/Pkg"              -> "@scope/pkg"
    """
    spec = spec.strip()
    m = DIST_NAME_RE.match(spec)
    name = m.group(1) if m else spec
    return re.sub(r"[-_.]+", "-", name).lower()


class NameValueSpecError(ValueError):
    """A malformed or conflicting `name=value` CLI spec.

    Carries the offending spec and package so a front door can render its own wording without
    parsing the message back out of the string.
    """

    def __init__(self, message: str, *, value: str | None = None, package: str | None = None):
        super().__init__(message)
        self.value = value
        self.package = package


def parse_name_value_specs[T](
    raw: Iterable[str] | None,
    *,
    separator: str,
    flag: str,
    value_parser: Callable[[str], T],
) -> tuple[tuple[str, T], ...]:
    """Parse repeatable `name<separator>value` CLI specs into normalised (name, value) pairs.

    One parser for `--override pkg==version` and `--strategy-override pkg=tier`, which had
    diverged: only the latter normalised names, so the same spelling resolved to different
    packages depending on which flag you used.

    Args:
        raw: The raw option values, or None when the option was never given.
        separator: What splits the name from the value ("==" or "=").
        flag: The option name, used in error messages.
        value_parser: Turns the value half into its final type; may raise ValueError.

    Returns:
        (canonical_name, parsed_value) pairs, deduplicated, in first-seen order.

    Raises:
        NameValueSpecError: On a malformed spec, or the same package given two conflicting values.
        ValueError: Whatever `value_parser` raises for a value it rejects.
    """
    parsed: dict[str, T] = {}
    for entry in raw or []:
        name, found, value_raw = entry.partition(separator)
        name = name.strip()
        value_raw = value_raw.strip()
        if not found or not name or not value_raw:
            raise NameValueSpecError(f"Invalid {flag} value '{entry}'; expected package{separator}value", value=entry)
        canonical = normalize_dist_name(name)
        value = value_parser(value_raw)
        if canonical in parsed and parsed[canonical] != value:
            raise NameValueSpecError(f"Conflicting {flag} values for '{canonical}'", package=canonical)
        parsed[canonical] = value
    return tuple(parsed.items())


def build_purl(registry: "ProjectPackagesRegistry", name: str, version: str) -> str:
    """
    Build a Package URL (PURL) string per the PURL specification (ECMA-386).

    Examples:
        build_purl(ProjectPackagesRegistry.PYPI, "requests", "2.25.1")
        -> "pkg:pypi/requests@2.25.1"

        build_purl(ProjectPackagesRegistry.NPM, "@babel/core", "7.0.0")
        -> "pkg:npm/%40babel%2Fcore@7.0.0"

    Args:
        registry: The package registry enum value.
        name: The canonical package name (may include npm scope like "@scope/pkg").
        version: The resolved package version string.

    Returns:
        A PURL string in the form "pkg:{type}/{encoded_name}@{version}".
    """
    purl_type = PURL_TYPE[registry.value]
    # Per PURL spec the name component must be percent-encoded.
    # quote() with safe="" encodes "@" and "/" which appear in npm scoped packages.
    encoded_name = quote(name, safe="")
    return f"pkg:{purl_type}/{encoded_name}@{version}"
