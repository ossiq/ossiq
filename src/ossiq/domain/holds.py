"""Why a release or a package was rejected or held back."""

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class RejectionDetail:
    """The specs behind a rejection headline, unjoined so a table can elide them.

    Kept apart from the headline because the two want different treatment: the headline is one
    short clause every surface prints, while `items` can run to a dozen specs that would widen a
    console table's first column for every other row in it.
    """

    label: str
    """What `items` are, e.g. "no version satisfies" or "3.5.43 violates"."""

    items: tuple[str, ...]

    def render(self) -> str:
        """The whole list, for the surfaces that print one line and can afford it."""
        return f"{self.label}: {', '.join(self.items)}"


@dataclass(frozen=True)
class OverrideHold:
    """An override the user wrote that kept an update from happening.

    Named so a surface can point at the line of the manifest to look at: OSS IQ never rewrites an
    override it did not write, so only the user can release one.
    """

    package: str
    """The package the override forces."""

    value: str
    """What it forces it to (a version, a range, a `$name` reference, or "a direct URL")."""

    key: str | None = None
    """The range the override is keyed to (`foo@^1`); None when it applies to every version."""

    source_file: str | None = None

    blocked: tuple[str, ...] = ()
    """What it kept from moving, as `name@version`."""


@dataclass(frozen=True)
class PeerHold:
    """A peer range an installed package places on another, which kept a newer release of it out.

    Named so a surface can say whose range to look at: a peer range is its requirer's to widen,
    which OSS IQ can neither rewrite nor move past.
    """

    package: str
    """The package whose newer release was refused."""

    blocked_version: str
    """The release that was refused."""

    requirer: str
    """An installed package that peer-requires `package` outside that release."""

    spec: str
    """The range `requirer` asks of it."""

    others: int = 0
    """How many further requirers rule the same release out."""


@dataclass(frozen=True)
class PassOrdering:
    """Why one update has to land in an earlier install pass than another (npm only).

    The requirer's installed release still peer-requires a range the peer's target falls outside of,
    so the requirer moves first. Installing both at once makes npm refuse the tree.
    """

    requirer_key: str
    """`UpdateEntry.move_key` of the package that has to land first."""

    requirer: str
    """The requirer, named for a human."""

    requirer_version: str
    """Its installed version, whose peer range is the obstacle."""

    peer: str
    """The package that has to wait, named for a human."""

    peer_version: str
    """The version it is waiting to move to."""

    spec: str
    """The range the requirer's installed release asks of the peer."""

    honoured: bool = True
    """False when the requirer and the peer could not be separated: both share a pass and npm decides."""

    peer_key: str = ""
    """`UpdateEntry.move_key` of the package that has to wait; what a step groups lockstep pairs by."""


@dataclass(frozen=True)
class RejectedCandidate:
    """A release that would otherwise have been a candidate, held back by a transitive conflict."""

    version: str

    reason: str
    """The headline: the one thing holding this release back, e.g. "@vue/shared requires 3.5.43"."""

    detail: RejectionDetail | None = None
    """The specs behind `reason`, when the producer had them. None from producers that don't."""

    held_by_override: OverrideHold | None = None
    """The user's own override that rules this release out; None when nothing of theirs is involved."""

    held_by_peer: PeerHold | None = None
    """The peer range that rules this release out; None when no installed package peer-requires around it."""

    held_by_policy: bool = False
    """True when a configured supply-chain policy rules this release out; `reason` says which rule."""

    @property
    def full_reason(self) -> str:
        """Headline and detail as one line - what every non-tabular surface prints."""
        return f"{self.reason} ({self.detail.render()})" if self.detail else self.reason


@dataclass(frozen=True)
class CooldownHold:
    """The newest reachable release, withheld because it is too young to move to yet.

    Carries the version rather than a rendered sentence so every surface can word it its own way;
    `age_days` is None when the registry gave no publish date, which is also the only case where a
    release is treated as aged rather than fresh (never hold on missing data).

    Two rules produce a hold: OSS IQ's own cooldown, which an exploitable CVE or end-of-life can
    override, and the package manager's release cutoff, which nothing OSS IQ decides can override
    because the installer refuses the release outright. `enforced_by` tells them apart.
    """

    version: str
    age_days: int | None
    cooldown_period: int
    enforced_by: str | None = None
    """The package-manager setting that refuses the release (e.g. "uv exclude-newer"); None when
    OSS IQ's own cooldown is what holds it."""
    cutoff: datetime | None = None
    """The newest publish instant `enforced_by` admits. Set exactly when `enforced_by` is."""


@dataclass(frozen=True)
class CutoffHeldFix:
    """The nearest release that clears a package's CVEs, refused only by the package manager's release cutoff.

    Nothing OSS IQ picks lifts that cutoff, so this stays a fact beside the recommendation rather than
    becoming one: the user decides whether to exempt the release.
    """

    package_name: str
    installed_version: str
    version: str
    published_at: datetime
    enforced_by: str
    """The setting that refuses the release (e.g. "uv exclude-newer")."""
    exception_setting: str
    """Where an exception for the release is written (e.g. "[tool.uv] exclude-newer-package")."""
    cutoff: datetime | None
    """The newest publish instant `enforced_by` admits for this package."""
    fixes: tuple[str, ...]
    """IDs of the qualifying CVEs this release clears."""
