"""apply_update_strategy: the one writer of a direct record's recommendation."""

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from functools import partial

from ossiq.domain.common import EngineContext
from ossiq.domain.policy import Policy
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.provenance import VersionBlocks
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import RecommendationReason
from ossiq.service.common.package_versions import PackageVersion
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.strategy.candidates import (
    BuiltCandidates,
    build_candidates,
    clears_motive,
    facts_from_record,
)
from ossiq.service.project.strategy.conflicts import requirement_check
from ossiq.service.project.strategy.gates import StructuralGate, gates_for
from ossiq.service.project.strategy.reconcile import TargetDecision, reconcile_peer_targets
from ossiq.service.project.target_facts import annotate_target_facts, clear_target_facts
from ossiq.service.update_impact.incoming_peers import incoming_peer_edges
from ossiq.service.update_impact.simulate import DirectUpdateImpact, simulate_single
from ossiq.solver.ports import RegistryReader
from ossiq.strategy.motive import PackageFacts
from ossiq.strategy.overrides import StrategyPlan
from ossiq.strategy.pyramid import ESCALATING_MOTIVES, UpdateStrategy
from ossiq.strategy.targeting import Candidate, StrategySelection, select_target
from ossiq.timeutil import age_days_from_iso

__all__ = ["apply_update_strategy"]


def select_with_waiver(
    facts: PackageFacts,
    strategy: UpdateStrategy,
    build: Callable[..., BuiltCandidates],
    select: Callable[[PackageFacts, UpdateStrategy, Sequence[Candidate]], StrategySelection],
    strict_gates: Sequence[StructuralGate],
) -> tuple[BuiltCandidates, StrategySelection]:
    """Select a target with *strict_gates* in force, dropping them only when a CVE or end-of-life motive needs it.
    Security outranks build convenience, so a motive that has no clean answer left on the module line gets the gated
    releases back. Drift alone never does, which keeps a CommonJS project on its CommonJS line.

    Returns:
        The candidates the verdict was drawn from, and the verdict.
    """
    built = build(strict_gates=strict_gates)
    selection = select(facts, strategy, built.candidates)
    if built.strictly_gated and selection.motives & ESCALATING_MOTIVES and not clears_motive(selection, built):
        waived = build(strict_gates=())
        waived_selection = select(facts, strategy, waived.candidates)
        if clears_motive(waived_selection, waived):
            return waived, waived_selection
    return built, selection


def write_verdict(
    decision: TargetDecision,
    selection: StrategySelection,
    previous_target: str | None,
    *,
    annotate: Callable[[ScanRecord, str, list[PackageVersion]], None],
    simulate: Callable[..., DirectUpdateImpact],
    now: datetime | None,
) -> None:
    """Write *selection* onto *decision*'s record, or clear its target fields when nothing was picked.
    A target that changed, or that arrives without a reason, gets a fresh `RecommendationReason` and re-simulated
    transitive impacts, because the old ones describe another version. `clamp_recommendations` blanks the reason of
    the pick it re-fitted, and the cooldown hold and the plan's Age column read `age_days` from that reason.

    Args:
        previous_target: The pick this verdict replaces, to tell a changed target from an unchanged one.
        annotate: Writes the target-compatibility facts for the pick (`annotate_target_facts`).
        simulate: Simulates the pick's transitive impact (`simulate_single`) for the keyword arguments given.
    """
    record = decision.record
    record.strategy_selection = selection
    target = selection.target_version
    if target is None:
        record.recommended_version = None
        record.recommended_from_rung = None
        record.recommended_version_reason = None
        record.update_transitive_impacts = []
        clear_target_facts(record)
        return

    record.recommended_version = target
    record.recommended_from_rung = selection.rung
    annotate(record, target, decision.releases)
    if target == previous_target and record.recommended_version_reason is not None:
        return
    picked = next((pv for pv in decision.releases if pv.version == target), None)
    record.recommended_version_reason = RecommendationReason(
        selected_version=target,
        constraint=record.version_constraint,
        hard_rejections=[],
        soft_rejections=[],
        lower_semver_alternatives=[],
        age_days=age_days_from_iso(picked.published_date_iso, now=now) if picked else None,
        is_latest=target == record.latest_version,
    )
    impact = simulate(
        record.package_name,
        target,
        installed_version=record.installed_version,
        incoming_peers=incoming_peer_edges(record.installed_copies, record.installed_version),
    )
    record.update_transitive_impacts = impact.transitive_impacts if impact.is_actionable else []


def apply_update_strategy(
    records: list[ScanRecord],
    registry: RegistryReader,
    plan: StrategyPlan,
    *,
    versions_since: dict[tuple[str, str], list[PackageVersion]],
    transitive_by_name: dict[str, ScanRecord],
    installed_names: set[str],
    prereleases: Prereleases,
    now: datetime | None = None,
    validator: Callable[[str, str], DirectUpdateImpact] | None = None,
    project_declares_esm: bool = False,
    engine_context: EngineContext | None = None,
    cooldown_period: int = 0,
    release_cutoff: ReleaseCutoff | None = None,
    fixed_versions: Mapping[str, str] | None = None,
    fixed_installed: Mapping[str, str] | None = None,
    version_blocks: VersionBlocks | None = None,
    policy: Policy | None = None,
    declared_ranges: Mapping[str, str | None] | None = None,
) -> None:
    """Pick an update target for each direct record, write it onto the record, then send back picks that clash.
    This is the only writer of `recommended_version` and `rejected_candidates` for direct records, so the cooldown,
    the release cutoff and the supply-chain policy all bind here, after the solver and `clamp_recommendations`. It
    runs after `populate_stability`, whose maintenance and triage verdicts decide each package's motives.

    Args:
        validator: Returns the transitive impact of moving a package to a release; see `build_candidates`.
        fixed_versions: The final version of every package this pass does not move (ignored direct ones, transitive
            ones), which the joint pass holds in place.
        fixed_installed: The installed versions of those packages; `fixed_versions` itself when omitted.
        version_blocks: The supply-chain policy's verdicts; a blocked release is never a candidate.
        declared_ranges: The range each direct package declares, for the joint pass's requirement check where one
            copy is installed per name.
    """
    engine_context = engine_context or EngineContext()
    decisions: list[TargetDecision] = []
    direct_versions = {**(fixed_versions or {}), **{r.package_name: r.installed_version for r in records}}
    select = partial(select_target, cooldown_period=cooldown_period, release_cutoff=release_cutoff)
    write = partial(
        write_verdict,
        annotate=partial(
            annotate_target_facts,
            registry=registry.package_registry,
            engine_context=engine_context,
            project_declares_esm=project_declares_esm,
        ),
        simulate=partial(
            simulate_single,
            transitive_by_name=transitive_by_name,
            registry=registry,
            prereleases=prereleases,
            installed_names=installed_names,
            now=now,
            release_cutoff=release_cutoff,
            direct_versions=direct_versions,
        ),
        now=now,
    )

    def reselect(decision: TargetDecision, candidates: tuple[Candidate, ...]) -> StrategySelection:
        return select(decision.facts, decision.strategy, candidates)

    for record in records:
        strategy = plan.for_package(record.package_name)
        facts = facts_from_record(record)
        releases = versions_since.get((record.package_name, record.installed_version), [])
        gates = gates_for(record, strategy, releases, registry, engine_context, project_declares_esm)
        build = partial(
            build_candidates,
            record,
            releases,
            registry,
            now=now,
            validator=validator,
            transitive_by_name=transitive_by_name,
            structural_gates=gates.structural,
            binding_gates=gates.binding,
            policy_blocks=(version_blocks or {}).get(record.package_name),
            policy=policy,
        )
        built, selection = select_with_waiver(facts, strategy, build, select, gates.strict)
        record.rejected_candidates = list(built.rejected)
        decision = TargetDecision(record, facts, strategy, built, releases)
        decisions.append(decision)
        write(decision, selection, record.recommended_version)

    reconcile_peer_targets(
        decisions,
        registry,
        fixed_versions or {},
        reselect,
        write,
        fixed_installed,
        requirement_check(registry, declared_ranges, prereleases=prereleases, now=now, release_cutoff=release_cutoff),
        transitive_by_name,
    )
