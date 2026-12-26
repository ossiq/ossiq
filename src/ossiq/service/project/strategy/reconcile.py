"""The joint pass over every direct pick: send back any whose peers or requirements clash with another's."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache

from ossiq.domain.holds import PeerHold, RejectedCandidate, RejectionDetail
from ossiq.domain.strategy import RUNG_ORDER
from ossiq.domain.update_plan import ImpactKind
from ossiq.domain.version import PackageVersion
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.strategy.candidates import BuiltCandidates, classify_rung
from ossiq.service.project.strategy.conflicts import PeerConflict, RequirementCheck, find_peer_conflict
from ossiq.service.update_impact.incoming_peers import moves_with_candidate
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import major_key
from ossiq.strategy.motive import PackageFacts
from ossiq.strategy.pyramid import UpdateStrategy, withholds_widening
from ossiq.strategy.targeting import Candidate, StrategySelection


@dataclass(frozen=True)
class TargetDecision:
    """One direct record's verdict, kept so a peer conflict can send it back for a lower pick."""

    record: ScanRecord
    facts: PackageFacts
    strategy: UpdateStrategy
    built: BuiltCandidates
    releases: list[PackageVersion]
    refused: dict[str, PeerConflict] = field(default_factory=dict)
    """Versions this record may not take, with the conflict that ruled each out."""


def record_peer_refusal(record: ScanRecord, version: str, conflict: PeerConflict, registry: RegistryReader) -> None:
    """Add a release the joint pass refused to *record*'s rejected candidates, one per rung as elsewhere."""
    verb = "peer-requires" if conflict.is_peer else "requires"
    if conflict.requirer == record.package_name:
        refused = RejectedCandidate(
            version=version,
            reason=f"{record.package_name} {version} {verb} {conflict.package}",
            detail=RejectionDetail(f"held at {conflict.held_at}, wanted", (conflict.spec,)),
        )
    else:
        refused = RejectedCandidate(
            version=version,
            reason=f"{conflict.requirer} {verb} {record.package_name}",
            detail=RejectionDetail(f"{version} violates", (conflict.spec,)),
            # The plan lists these under "Held by peer dependencies", which a plain requirement is not.
            held_by_peer=PeerHold(
                package=record.package_name,
                blocked_version=version,
                requirer=conflict.requirer,
                spec=conflict.spec,
            )
            if conflict.is_peer
            else None,
        )
    installed_major = major_key(record.installed_version, registry.package_registry)
    by_rung = {classify_rung(rc.version, record, installed_major, registry): rc for rc in record.rejected_candidates}
    rung = classify_rung(version, record, installed_major, registry)
    kept = by_rung.get(rung)
    if kept is None or registry.compare_versions(version, kept.version) > 0:
        by_rung[rung] = refused
    record.rejected_candidates = [by_rung[r] for r in sorted(by_rung, key=RUNG_ORDER.__getitem__)]


def landing_version(decision: TargetDecision) -> str:
    """The version the decision's package ends at once the plan applies.
    That is its pick, unless the plan holds the pick back for a widening the tier does not reach
    (`holds.is_held_for_widening`), and then it stays as installed.
    """
    record = decision.record
    selection = record.strategy_selection
    authorized = selection is not None and selection.widening_authorized
    if record.recommended_version is None or withholds_widening(
        decision.strategy, record.recommended_from_rung, authorized
    ):
        return record.installed_version
    return record.recommended_version


def dragged_copies(record: ScanRecord, transitive_by_name: Mapping[str, ScanRecord]) -> dict[str, tuple[str, str]]:
    """The installed copies *record*'s pick replaces, as {name: (copy version, version it moves to)}.
    The rule is `assess_incoming_peers`'s: an override bump moves its copy in place, and any other copy moves only
    when nothing but the pick and what it pulls along asks for it. vue pins its renderer to its own version, so the
    renderer's old copy is gone once vue lands and cannot hold vue back.
    """
    moving = [
        i for i in record.update_transitive_impacts if not i.has_conflict and i.projected_version != i.current_version
    ]
    movers = {record.package_name, *(i.package_name for i in moving)}
    dragged: dict[str, tuple[str, str]] = {}
    for impact in moving:
        if impact.current_version is None or impact.projected_version is None:
            continue
        dep = transitive_by_name.get(impact.package_name)
        if impact.kind == ImpactKind.OVERRIDE_BUMP or (
            dep and moves_with_candidate(dep, impact.current_version, movers)
        ):
            dragged[impact.package_name] = (impact.current_version, impact.projected_version)
    return dragged


def reconcile_peer_targets(
    decisions: Sequence[TargetDecision],
    registry: RegistryReader,
    fixed_versions: Mapping[str, str],
    reselect: Callable[[TargetDecision, tuple[Candidate, ...]], StrategySelection],
    write: Callable[[TargetDecision, StrategySelection, str], None],
    fixed_installed: Mapping[str, str] | None = None,
    requirement_conflict: RequirementCheck | None = None,
    transitive_by_name: Mapping[str, ScanRecord] | None = None,
) -> None:
    """Send back every direct pick whose peers or requirements clash with another package's final version.
    Each pick is chosen alone, so two can rule each other out (vue moves while its lockstep partner stays), and the
    transitive picks were made before this pass ran. The mover is re-selected from the candidates it still has until
    no pick clashes, and keeps its installed version when none remain. Only direct picks are checked, so a package
    this pass does not decide never gives way.

    Args:
        decisions: One per direct record the strategy pass decided on.
        registry: Registry, for each release's declared peers.
        fixed_versions: The final version of every package this pass does not move.
        reselect: Runs the selector again over a reduced candidate list.
        write: Writes a new verdict onto its record; the third argument is the pick it replaces.
        fixed_installed: The installed version of each package in `fixed_versions`, to tell drift from new breakage;
            `fixed_versions` itself when omitted.
        requirement_conflict: The check for ordinary requirements on other direct packages, where one copy is
            installed per name; None elsewhere.
        transitive_by_name: The scan's transitive records. A copy only a landing pick owns moves with it
            (`dragged_copies`), so it does not hold that pick back.
    """
    installed = {
        **(fixed_installed if fixed_installed is not None else fixed_versions),
        **{d.record.package_name: d.record.installed_version for d in decisions},
    }
    peers_of = cache(registry.package_version_peers)

    def landed() -> dict[str, str]:
        # shortcut: two picks dragging the same copy to different versions - the later one wins; upgrade
        # when a package family is ever pulled two ways at once.
        dragged = {
            name: new
            for d in decisions
            if d.record.recommended_version is not None and landing_version(d) == d.record.recommended_version
            for name, (old, new) in dragged_copies(d.record, transitive_by_name or {}).items()
            if installed.get(name) == old
        }
        return {**fixed_versions, **dragged, **{d.record.package_name: landing_version(d) for d in decisions}}

    finals = landed()

    def clash(name: str, version: str) -> PeerConflict | None:
        conflict = find_peer_conflict(name, version, finals, installed, registry, peers_of)
        if conflict is None and requirement_conflict is not None:
            conflict = requirement_conflict(name, version, finals, installed)
        return conflict

    # Each demotion refuses a version not refused before, so the pass always settles within this many rounds.
    for _ in range(1 + sum(len(d.built.candidates) + 1 for d in decisions)):
        demoted = False
        for decision in decisions:
            record = decision.record
            pick = record.recommended_version
            # A pick the plan holds back never lands, so nothing it requires can break.
            if pick is None or landing_version(decision) != pick:
                continue
            conflict = clash(record.package_name, pick)
            if conflict is None:
                continue
            decision.refused[pick] = conflict
            if conflict.requirer != record.package_name:
                # A sibling that stays put rules out every release past its range at once, not one per round.
                for candidate in decision.built.candidates:
                    other = clash(record.package_name, candidate.version)
                    if other is not None and other.requirer != record.package_name:
                        decision.refused[candidate.version] = other
            remaining = tuple(c for c in decision.built.candidates if c.version not in decision.refused)
            selection = reselect(decision, remaining)
            record_peer_refusal(record, pick, conflict, registry)
            write(decision, selection, pick)
            finals = landed()
            demoted = True
        if not demoted:
            return
