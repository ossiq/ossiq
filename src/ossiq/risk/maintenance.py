"""
Maintenance state: the value types of changelog IQ's verdict, and the deprecation markers read here.

The model that turns observations into a verdict runs in the changelog IQ server. This module keeps what
a verdict is read back into, and collects the deprecation markers for packages that got none.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum


class MaintenanceState(StrEnum):
    """The four states changelog IQ's model discriminates, ordered from healthiest to least."""

    MAINTAINED = "maintained"
    WINDING_DOWN = "winding_down"
    ABANDONED = "abandoned"
    DEPRECATED = "deprecated"


STATES: tuple[str, ...] = tuple(state.value for state in MaintenanceState)

NOT_MAINTAINED: frozenset[str] = frozenset({MaintenanceState.ABANDONED, MaintenanceState.DEPRECATED})
"""States whose combined probability is the "not maintained" risk that feeds triage."""


# --- deprecation evidence --------------------------------------------------------------------


class DeprecationSignal(StrEnum):
    """One reason to believe a package's maintainers have declared it end-of-life."""

    ARCHIVED = "archived"
    """GitHub repository archived flag."""
    REGISTRY_DEPRECATED = "registry_deprecated"
    """The registry retired the package: npm deprecated its `latest` release, PyPI marked the project
    deprecated or archived (PEP 792), or every PyPI release is yanked."""
    INACTIVE_CLASSIFIER = "inactive_classifier"
    """PyPI trove classifier `Development Status :: 7 - Inactive`."""
    TOPIC_TAGGED = "topic_tagged"
    """GitHub repository topic in DEPRECATION_TOPICS."""
    DESCRIPTION_MARKED = "description_marked"
    """Repository description or registry summary carries a deprecation phrase."""
    README_MARKED = "readme_marked"
    """The top of the README carries a deprecation banner."""
    PINNED_NOTICE = "pinned_notice"
    """A pinned issue titled like a deprecation / migration notice."""
    SUCCESSOR_NAMED = "successor_named"
    """A replacement package is named in the metadata, deprecation message, or README."""


STRONG_SIGNALS: frozenset[DeprecationSignal] = frozenset(
    {
        DeprecationSignal.ARCHIVED,
        DeprecationSignal.REGISTRY_DEPRECATED,
        DeprecationSignal.INACTIVE_CLASSIFIER,
    }
)
"""Near-deterministic markers - any one of these on its own makes the evidence `strong`."""

DEPRECATION_NONE = "none"
DEPRECATION_WEAK = "weak"
DEPRECATION_STRONG = "strong"

INACTIVE_CLASSIFIER = "Development Status :: 7 - Inactive"

DEPRECATION_TOPICS: frozenset[str] = frozenset({"deprecated", "unmaintained", "abandoned", "obsolete", "eol"})

DEPRECATION_PHRASE_RE = re.compile(
    r"deprecat"
    r"|\bno longer (maintained|supported|developed)\b"
    r"|\b(un|not )maintained\b"
    r"|\bthis (project|repo|repository|package|library|module) is (dead|archived|abandoned|unmaintained)\b"
    r"|\bin maintenance mode\b"
    r"|\bend[ -]of[ -]life\b",
    re.IGNORECASE,
)

PINNED_NOTICE_RE = re.compile(
    r"deprecat|\bmigrat|end[ -]of[ -]life|\bsunset|\bno longer\b|\bis dead\b|\bunmaintained\b"
    r"|\bmoved to\b|\bsuccessor\b|use .{0,25} instead",
    re.IGNORECASE,
)

# The closing dot must end the sentence (`\.(?!\w)`): a bare `.` also matched the middle of an
# identifier, so left-pad's "use String.prototype.padStart()" named a successor "String.prototype".
SUCCESSOR_RE = re.compile(
    r"\b(?:use|switch to|migrate to|move to|moved to|replaced by|superseded by|successor is)\s+"
    r"[`'\"]?(@?[A-Za-z][A-Za-z0-9._/-]*[A-Za-z0-9])[`'\"]?"
    r"(?=\s+(?:instead|rather than|going forward|for new|from now)|[`'\",)]|\.(?!\w)|$)",
    re.IGNORECASE,
)

SUCCESSOR_STOPWORDS = frozenset(
    {"it", "this", "that", "the", "them", "these", "those", "our", "your", "any", "one", "a", "an"}
)


@dataclass(frozen=True)
class DeprecationEvidence:
    """What the collector found, plus a coarse strength tier for the model."""

    signals: frozenset[DeprecationSignal]
    successor: str | None

    @property
    def strength(self) -> str:
        """`none`, `weak` (one soft signal), or `strong` (a STRONG_SIGNAL or two-plus soft ones)."""
        if not self.signals:
            return DEPRECATION_NONE
        if self.signals & STRONG_SIGNALS or len(self.signals) >= 2:
            return DEPRECATION_STRONG
        return DEPRECATION_WEAK


NO_DEPRECATION = DeprecationEvidence(frozenset(), None)


def named_successor(text: str | None) -> str | None:
    """First "use X instead" style replacement package named in `text`, or None.

    Deliberately conservative: the replacement has to be followed by "instead" / "rather than"
    / punctuation, and a bare common English word ("use it instead") is rejected.
    """
    if not text:
        return None
    match = SUCCESSOR_RE.search(text)
    if not match:
        return None
    candidate = match.group(1).rstrip(".,;:)")
    if candidate.lower() in SUCCESSOR_STOPWORDS:
        return None
    return candidate


def deprecation_evidence(
    *,
    archived: bool | None,
    classifiers: Sequence[str],
    all_releases_yanked: bool,
    registry_deprecated: bool,
    deprecation_message: str | None,
    repo_description: str | None,
    summary: str | None,
    topics: Sequence[str],
    readme_head: str | None,
    pinned_titles: Sequence[str],
) -> DeprecationEvidence:
    """Reduce every available deprecation marker to a `DeprecationEvidence`.

    Every argument is optional at the call site (pass the empty / falsy default when a source
    was not fetched). `readme_head` should already be truncated to the first few KB.
    """

    signals: set[DeprecationSignal] = set()
    if archived:
        signals.add(DeprecationSignal.ARCHIVED)
    if registry_deprecated or all_releases_yanked:
        signals.add(DeprecationSignal.REGISTRY_DEPRECATED)
    if any(classifier.strip() == INACTIVE_CLASSIFIER for classifier in classifiers):
        signals.add(DeprecationSignal.INACTIVE_CLASSIFIER)
    if {topic.lower() for topic in topics} & DEPRECATION_TOPICS:
        signals.add(DeprecationSignal.TOPIC_TAGGED)
    if any(text and DEPRECATION_PHRASE_RE.search(text) for text in (repo_description, summary)):
        signals.add(DeprecationSignal.DESCRIPTION_MARKED)
    if readme_head and DEPRECATION_PHRASE_RE.search(readme_head):
        signals.add(DeprecationSignal.README_MARKED)
    if any(PINNED_NOTICE_RE.search(title) for title in pinned_titles):
        signals.add(DeprecationSignal.PINNED_NOTICE)

    # A named successor is only trusted from an npm deprecation message (inherently a
    # deprecation context) or from prose that *also* carries a deprecation phrase - a bare
    # "migrate to X" in a README is usually a tutorial, not an end-of-life notice.
    successor = named_successor(deprecation_message)
    for text in (readme_head, repo_description, summary):
        if text and DEPRECATION_PHRASE_RE.search(text):
            successor = successor or named_successor(text)
    if successor:
        signals.add(DeprecationSignal.SUCCESSOR_NAMED)

    return DeprecationEvidence(frozenset(signals), successor)


# --- changelog IQ's verdict ------------------------------------------------------------------


MAINTENANCE_THRESHOLD = 0.5
"""P(abandoned) + P(deprecated) at or above this marks the package unstable for triage."""

# shortcut: a copy of the number of observation kinds in changelog IQ's model; have the verdict carry its
# coverage if the model gains one.
OBSERVATION_COUNT = 5
"""How many observation types the model can consume - the denominator for `coverage`."""


@dataclass(frozen=True)
class MaintenanceAssessment:
    """The model's verdict for one package's upstream repository."""

    posterior: dict[str, float]
    """State -> probability, sums to 1."""

    state: str
    """The most probable state (argmax of `posterior`)."""

    p_not_maintained: float
    """posterior[abandoned] + posterior[deprecated] - the risk that feeds triage."""

    observations: dict[str, object]
    """The non-None observations that fed the posterior, for surfacing and calibration."""

    @property
    def p_maintained(self) -> float:
        return 1.0 - self.p_not_maintained
