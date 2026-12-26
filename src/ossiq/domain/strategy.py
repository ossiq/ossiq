"""The update strategy tiers and the recommendation ladder rungs they reach."""

from collections.abc import Mapping
from enum import StrEnum


class RecommendationRung(StrEnum):
    """Which rung of the version ladder a ScanRecord.recommended_version came from.

    SOLVER and IN_RANGE sit inside the declared version_constraint and are safe for the writers
    to apply directly. IN_MAJOR and LATEST are only reachable by widening the constraint first —
    build_update_plan holds those back into UpdatePlan.held_for_widening instead of writing them,
    unless the run's tier or an escalating CVE/end-of-life motive authorizes the widening.
    """

    SOLVER = "solver"  # the SAT solver's own pick (post apply_recommendations/clamp_recommendations)
    IN_RANGE = "in_range"  # ladder fallback: newest version satisfying the declared constraint
    IN_MAJOR = "in_major"  # ladder fallback: newest version within the installed major line
    LATEST = "latest"  # ladder fallback: newest version overall


WIDENING_RUNGS: frozenset[RecommendationRung] = frozenset({RecommendationRung.IN_MAJOR, RecommendationRung.LATEST})
"""Rungs only reachable by widening the declared constraint first. The single definition — it
decides whether an entry lands in UpdatePlan.held_for_widening (unless the tier or
`widening_authorized` lifts the hold), whether an agent entry carries requires_constraint_widening,
and, unless the tier or `widening_authorized` lifts the hold, whether "Constrained" is the right next
action. Anything not in here is writable as-is."""


class UpdateStrategy(StrEnum):
    """A tier of the update pyramid, from the smallest diff to the newest possible version."""

    SECURITY = "security"
    DEPRECATION = "deprecation"
    STANDARD = "standard"
    LATEST = "latest"
    CUTTING_EDGE = "cutting-edge"


DEFAULT_STRATEGY = UpdateStrategy.STANDARD


RUNG_ORDER: Mapping[RecommendationRung, int] = {
    RecommendationRung.IN_RANGE: 0,
    RecommendationRung.IN_MAJOR: 1,
    RecommendationRung.LATEST: 2,
}
"""Total order over the three ladder rungs a strategy can reach. SOLVER sits outside the ladder
and is never compared here, so indexing this with it is a KeyError by design."""


def rung_scope_label(rung: RecommendationRung | None) -> str:
    """How far a widening rung reaches, in the wording the plan table and info block both use.

    Args:
        rung: The rung a recommendation came from.

    Returns:
        "new major" for LATEST, "same major" for anything else.
    """
    return "new major" if rung == RecommendationRung.LATEST else "same major"
