"""What a project lets the install gate block, warn about and wave through."""

from dataclasses import dataclass
from fnmatch import fnmatchcase


@dataclass(frozen=True)
class GateConfig:
    """The `gate:` block of `.ossiq.yaml`; the empty default keeps each rule's own severity."""

    block: frozenset[str] = frozenset()
    """Signals that stop an install."""

    warn: frozenset[str] = frozenset()
    """Signals that only warn."""

    allow: tuple[str, ...] = ()
    """Globs over package names whose health signals are ignored."""

    deny: tuple[str, ...] = ()
    """Globs over package names that are always blocked."""

    def allows(self, name: str) -> bool:
        return matches_any(self.allow, name)

    def denies(self, name: str) -> bool:
        return matches_any(self.deny, name)


def matches_any(patterns: tuple[str, ...], name: str) -> bool:
    return any(fnmatchcase(name.lower(), pattern.lower()) for pattern in patterns)
