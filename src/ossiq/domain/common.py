"""
Put all the important constants in one place to avoid
mutual dependencies.
"""

import importlib.metadata
import re
from dataclasses import dataclass, field
from enum import Enum, StrEnum


class ProjectPackagesRegistry(StrEnum):
    NPM = "NPM"
    PYPI = "PYPI"


class RegistryStatus(StrEnum):
    """A registry's own verdict on a whole package, in PEP 792's vocabulary.

    npm maps onto it too: a deprecated `latest` release is `DEPRECATED`, anything else is
    `ACTIVE`. Absence of a verdict (failed fetch, unrecognised value) is `None` on the carrier,
    never a member here, so "the registry did not say" cannot be mistaken for "active".
    """

    ACTIVE = "active"
    DEPRECATED = "deprecated"
    ARCHIVED = "archived"
    QUARANTINED = "quarantined"


END_OF_LIFE_STATUSES: frozenset[RegistryStatus] = frozenset({RegistryStatus.DEPRECATED, RegistryStatus.ARCHIVED})
"""The maintainers are done with the package. These drive `Package.is_deprecated`."""

INACTIVE_STATUSES: frozenset[RegistryStatus] = END_OF_LIFE_STATUSES | {RegistryStatus.QUARANTINED}
"""The registry says stop using the package. Quarantine is an administrator's safety verdict, not a
maintainer's decision, so it is here but not in `END_OF_LIFE_STATUSES`: counting it as deprecated
would push the maintenance model and the end-of-life update motive onto a malware suspect."""


class CveDatabase(StrEnum):
    OSV = "OSV"
    GHSA = "GHSA"
    NVD = "NVD"
    SNYK = "SNYK"
    OTHER = "OTHER"


class UserInterfaceType(Enum):
    """
    What kind of presentation methods available. Default likely should be Console,
    potentailly could be HTML and JSON/YAML.
    """

    CONSOLE = "console"
    HTML = "html"
    JSON = "json"
    AGENT = "agent"


class Command(Enum):
    """
    List of available commands, used by presentation layer to map
    command with respective presentation layer.
    """

    STATUS = "status"
    EXPORT = "export"
    HTML = "html"
    INFO = "info"
    ADD = "add"
    CHECK = "check"
    UPDATE_CONTEXT = "update-context"
    UPGRADE = "upgrade"


class ExportUnknownSchemaVersion(StrEnum):
    """Supported export schema versions."""

    UNKNOWN = "UNKNOWN"


class ExportJsonSchemaVersion(StrEnum):
    """Supported export schema versions."""

    V1_5 = "1.5"
    V1_6 = "1.6"
    V1_7 = "1.7"
    V1_8 = "1.8"

    @property
    def numbers(self) -> tuple[int, ...]:
        """The version as integers, so "1.10" orders after "1.6" where the strings would not."""
        return tuple(int(part) for part in self.value.split("."))

    def at_least(self, other: "ExportJsonSchemaVersion") -> bool:
        """Whether this version is *other* or newer."""
        return self.numbers >= other.numbers


class ExportProfile(StrEnum):
    """How much of the scan an export carries; each profile has its own JSON schema.

    `standard` is a projection of `full` - same field names and meanings, fewer fields and fewer
    transitive entries - so a consumer written for `full` still reads it.
    """

    STANDARD = "standard"
    """Every direct dependency and the transitives that need attention, decision fields only."""

    FULL = "full"
    """Everything the scan produced: every transitive, the dependency tree, provenance URLs and the
    raw upstream signals behind each verdict. What the HTML report embeds."""


DEFAULT_EXPORT_PROFILE = ExportProfile.STANDARD


class ConstraintType(StrEnum):
    """How a version constraint was applied for a dependency.

    Priority ordering (highest wins for display): OVERRIDE > ADDITIVE > PINNED > NARROWED > DECLARED
    """

    DECLARED = "DECLARED"  # loose/default — any, ^x, ~x, >=x (lower-bound only)
    NARROWED = "NARROWED"  # explicit range with bounds — >=x <y, ~=x, ==x.*, compound
    PINNED = "PINNED"  # exactly one version — ==x.y.z (PyPI) or bare x.y.z (npm)
    ADDITIVE = "ADDITIVE"  # narrows range without adding a direct dep (uv constraint-dependencies)
    OVERRIDE = "OVERRIDE"  # completely replaces resolution (npm overrides, uv override-dependencies)


class CapReach(StrEnum):
    """How far a declared cap rises when a range is widened: `--raise-caps-to`, or `upgrade.raise-caps-to`.

    The examples widen `>=1.10,<1.17` to admit 1.17.0.
    """

    VERSION = "version"  # to the version picked - >=1.10,<=1.17.0; a range that names one line gets that cap added
    LINE = "line"  # to the next line, at the cap's own precision - >=1.10,<1.18
    MAJOR = "major"  # to the next major - >=1.10,<2


@dataclass(frozen=True)
class RegistryCredential:
    """What a package manager's config sends to one registry prefix, and the line that says so.

    The header is kept out of `repr`, so a credential in a log line or a traceback cannot leak it.
    """

    source: str
    """Where the credential comes from, as a reader finds it: "`//npm.corp/:_authToken` in the project .npmrc"."""

    authorization: str | None = field(default=None, repr=False)
    """The `Authorization` header value; None when the line names a variable that is not set."""

    missing_variable: str | None = None
    """The unset `${VAR}` the line reads its secret from. The registry is then asked without a credential."""


@dataclass(frozen=True)
class PypiIndex:
    """One package index a Python project's config names, and the setting that names it."""

    url: str
    """As written, so it can carry userinfo (`https://__token__:secret@host/simple`)."""

    source: str
    """The setting it comes from, as a reader finds it: "`PIP_INDEX_URL`" or "`index-url` in your pip config"."""

    name: str | None = None
    """uv's name for the index, which names the `UV_INDEX_<NAME>_USERNAME` and `_PASSWORD` it logs in with."""

    default: bool = False
    """The index packages come from unless something says otherwise; every other one is an extra index."""

    explicit: bool = False
    """uv asks it only for a package pinned to it."""


# Domain-specific Exceptions


class UnsupportedProjectType(Exception):
    pass


class UnsupportedPackageRegistry(Exception):
    pass


class UnknownCommandException(Exception):
    pass


class UnknownUserInterfaceType(Exception):
    pass


class PackageNotInstalled(Exception):
    pass


def parse_spdx_expression(expr: str | None) -> list[str] | None:
    """
    Parse an SPDX license expression into individual license identifiers.

    Splits on AND/OR boolean operators. Preserves WITH clauses (license exceptions)
    as a single token. Filters out NOASSERTION tokens.

    Examples:
        parse_spdx_expression("Apache-2.0")
        -> ["Apache-2.0"]

        parse_spdx_expression("Apache-2.0 AND BSD-2-Clause")
        -> ["Apache-2.0", "BSD-2-Clause"]

        parse_spdx_expression("MIT OR Apache-2.0")
        -> ["MIT", "Apache-2.0"]

        parse_spdx_expression("GPL-2.0-only WITH Classpath-exception-2.0")
        -> ["GPL-2.0-only WITH Classpath-exception-2.0"]

        parse_spdx_expression("Apache-2.0 AND NOASSERTION")
        -> ["Apache-2.0"]
    """
    if not expr:
        return None

    tokens = re.split(r"\s+(?:AND|OR)\s+", expr)
    licenses = [token.strip().strip("()") for token in tokens]
    licenses = [lic for lic in licenses if lic and lic != "NOASSERTION"]

    return licenses if licenses else None


def get_version():
    """
    Get OSS IQ version
    """
    try:
        return importlib.metadata.version("ossiq")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"
