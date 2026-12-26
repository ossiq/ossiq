"""Rejection wording: why a candidate release was held back, and who holds it."""

from ossiq.domain.common import ConstraintType
from ossiq.domain.holds import OverrideHold, PeerHold, RejectionDetail
from ossiq.domain.update_plan import ImpactKind
from ossiq.service.project.models import ScanRecord
from ossiq.service.update_impact.simulate import DirectUpdateImpact


def describe_rejection(
    impact: DirectUpdateImpact, transitive_by_name: dict[str, ScanRecord]
) -> tuple[str, RejectionDetail | None]:
    """Explain why a candidate release was rejected, naming the blocking transitive dependency.
    A block is called OSS IQ-authored only when `ConstraintSource.is_ossiq_authored` says so, and the override the
    impact itself names wins over the record's, since the record stands for just one of several installed copies.
    The headline and the spec list come back separately, because a table elides a list that a log line prints in full.

    Returns:
        The headline, and the detail listing the specs, or None when the impact names no conflict.
    """
    blockers = [ti for ti in impact.transitive_impacts if ti.has_conflict]
    if not blockers:
        return "blocked by a transitive dependency conflict", None
    ti = blockers[0]
    blocking = transitive_by_name.get(ti.package_name)
    held = ti.held_by_override
    if held is None and blocking and blocking.constraint_info.type == ConstraintType.OVERRIDE:
        held = blocking.constraint_info
    if held is not None:
        if held.is_ossiq_authored:
            prefix = f"{ti.package_name} is held by an OSS IQ-authored override"
        else:
            prefix = f"{ti.package_name} is held by an override in {held.source_file}"
    elif ti.kind == ImpactKind.PEER:
        prefix = f"{ti.package_name} peer-requires {ti.driven_by}"
    else:
        prefix = f"{ti.package_name} requires {ti.new_constraint}"
    return prefix, ti.conflict


def user_override_hold(impact: DirectUpdateImpact) -> OverrideHold | None:
    """The user's own override behind a rejected candidate, or None when the block is anything else.
    An override OSS IQ wrote is not a hold: OSS IQ can move it, so a candidate it blocks is rejected for what that
    override would need.
    """
    for ti in impact.transitive_impacts:
        held = ti.held_by_override
        if ti.has_conflict and held is not None and not held.is_ossiq_authored and held.override_value is not None:
            return OverrideHold(
                package=ti.package_name,
                value=held.override_value,
                key=held.override_key,
                source_file=held.source_file,
                blocked=(f"{impact.package_name}@{impact.recommended_version}",),
            )
    return None


def peer_hold(impact: DirectUpdateImpact) -> PeerHold | None:
    """The peer range behind a rejected candidate, or None when the block is anything else."""
    blockers = [ti for ti in impact.transitive_impacts if ti.has_conflict and ti.kind == ImpactKind.PEER]
    if not blockers:
        return None
    first = blockers[0]
    return PeerHold(
        package=impact.package_name,
        blocked_version=impact.recommended_version,
        requirer=first.package_name,
        spec=first.new_constraint,
        others=len(blockers) - 1,
    )
