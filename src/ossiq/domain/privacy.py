"""Which package names stay off public services, and which services a project lets them reach."""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from fnmatch import fnmatchcase


class EgressService(StrEnum):
    """A public service that a package name can be sent to, spelled as `.ossiq.yaml` spells it."""

    OSV = "osv"
    CHANGELOG_IQ = "changelog-iq"
    GITHUB = "github"
    DOWNLOADS = "downloads"


@dataclass(frozen=True)
class PrivateNames:
    """The packages whose names OSS IQ keeps from public services, unless the project shares them."""

    patterns: tuple[str, ...] = ()
    """Globs over the names the project declares private, compared in lower case with the names a registry reports."""

    routed: tuple[str, ...] = ()
    """Globs over the packages the project's config sends to a registry or index of its own: an npm scope, a PyPI
    package pinned to an index, or one an extra index served. Private by inference, so a registry that only
    mirrors the public one can still clear them (`mirrored`), and so can the project (`public`)."""

    public: tuple[str, ...] = ()
    """Globs over names the project says are public although they are routed. Never clears `patterns`."""

    mirrored: frozenset[str] = frozenset()
    """Names under `routed` whose installed tarballs the public registry serves too. Never clears `patterns`."""

    shared_with: frozenset[EgressService] = frozenset()
    """Services that may still receive the names of private packages."""

    def matches(self, patterns: Iterable[str], name: str) -> bool:
        """Say whether *name* fits any of the globs *patterns*."""
        return any(fnmatchcase(name.lower(), pattern.lower()) for pattern in patterns)

    def inferred(self, name: str) -> bool:
        """Say whether *name* is private only because it is routed, so a public copy could clear it."""
        return (
            name not in self.mirrored
            and not self.matches(self.patterns, name)
            and not self.matches(self.public, name)
            and self.matches(self.routed, name)
        )

    def covers(self, name: str) -> bool:
        """Say whether *name* is private. This is the only place that is decided."""
        return self.matches(self.patterns, name) or self.inferred(name)

    def holds_back(self, service: EgressService, name: str) -> bool:
        """Say whether *name* must not be sent to *service*."""
        return service not in self.shared_with and self.covers(name)

    def withheld(self, service: EgressService, names: Iterable[str]) -> frozenset[str]:
        """Return the members of *names* that must not be sent to *service*."""
        return frozenset(name for name in names if self.holds_back(service, name))
