"""HPDR solver adapter: chains SolvablePool -> ConstraintEncoder -> HPDRKernel."""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from functools import cache
from typing import Protocol

from ossiq.domain.cve import CVE
from ossiq.domain.holds import RejectedCandidate, RejectionDetail
from ossiq.domain.prereleases import NO_PRERELEASES, Prereleases
from ossiq.domain.project import ConstraintSource
from ossiq.domain.provenance import VersionBlocks
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import RecommendationReason
from ossiq.risk.triage import is_exploitable
from ossiq.solver.driver import ConflictSet
from ossiq.solver.driver_glucose import GlucoseDriver
from ossiq.solver.encoder import ConstraintEncoder
from ossiq.solver.kernel import HPDRKernel
from ossiq.solver.ports import RegistryReader
from ossiq.solver.problem import SolverProblem
from ossiq.solver.reason import build_reason
from ossiq.solver.universe import DepLike, SolvablePool
from ossiq.solver.version_matchers import satisfies_all_constraints, version_satisfies_constraint
from ossiq.solver.weights import VERY_FRESH_THRESHOLD_DAYS

logger = logging.getLogger(__name__)


class TransitiveRecord(Protocol):
    """Structural interface for transitive ScanRecord objects passed to solve_transitive."""

    package_name: str
    installed_version: str
    version_constraint: str | None
    constraint_info: ConstraintSource
    cve: list[CVE]
    package_advisories: list[CVE]
    version_age_days: int | None
    all_constraints: list[str]


@dataclass(frozen=True)
class ConstraintConflict:
    """A package for which no valid version satisfies all collected constraints."""

    package_name: str
    conflicting_constraints: list[str]


@dataclass(frozen=True)
class SolverOutput:
    """Combined result of the HPDR solver: recommendations and their rationales."""

    recommendations: dict[str, str]
    reasons: dict[str, RecommendationReason]
    conflicts: list[ConstraintConflict] = field(default_factory=list)
    rejected: dict[str, RejectedCandidate] = field(default_factory=dict)
    """Packages left without a pick, keyed by package name, with the reason: the recommendation
    apply_requires_consistency's sweep dropped (naming the conflicting dependency), or, from
    solve_transitive, a vulnerable package whose every admitted release has a CVE (`cve_holds`)."""


EMPTY_OUTPUT = SolverOutput(recommendations={}, reasons={})

MAX_CONSISTENCY_ROUNDS = 3


def apply_fallback(
    output: SolverOutput,
    problem: SolverProblem,
    validator: Callable[[str, str], bool],
    *,
    cooldown_period: int = VERY_FRESH_THRESHOLD_DAYS,
) -> SolverOutput:
    """Replace solver picks that fail validation with the next-best acceptable candidate.

    Iterates problem.candidates in descending preference order (newest-first as produced
    by SolvablePool.build). Skips L1-violating and CVE versions — mirroring the hard
    rejections the encoder would have applied. Drops a package entirely when no candidate
    passes the validator.
    """
    constraints_by_name = {c.package_name: c for c in problem.constraints}
    new_recs: dict[str, str] = {}
    new_reasons: dict[str, RecommendationReason] = {}

    for pkg, version in output.recommendations.items():
        if validator(pkg, version):
            new_recs[pkg] = version
            new_reasons[pkg] = output.reasons[pkg]
            continue

        constraint = constraints_by_name.get(pkg)
        all_specs = list(constraint.all_constraints) if constraint else []
        declared = constraint.version_constraint if constraint else None

        fallback = next(
            (
                cv.version
                for cv in problem.candidates.get(pkg, ())
                if cv.version != version
                and not cv.has_cve
                and version_satisfies_constraint(cv.version, declared, problem.registry)
                and satisfies_all_constraints(cv.version, all_specs, problem.registry)
                and validator(pkg, cv.version)
            ),
            None,
        )

        if fallback is not None:
            logger.debug("apply_fallback: %s demoted %s -> %s", pkg, version, fallback)
            new_recs[pkg] = fallback
            new_reasons[pkg] = build_reason(pkg, fallback, problem, penalize_fresh_days=cooldown_period)
        else:
            logger.debug("apply_fallback: %s==%s dropped — no acceptable fallback candidate", pkg, version)

    return SolverOutput(recommendations=new_recs, reasons=new_reasons, conflicts=output.conflicts)


def build_requires_reason(
    problem: SolverProblem,
    registry: RegistryReader,
    recommendations: dict[str, str],
    external_targets: dict[str, str],
    *,
    keyed_overrides: bool = False,
) -> Callable[[str, str], str | None]:
    """Build the requires-consistency check, as a function returning why a candidate fails.

    The single definition of the check: `build_requires_validator` is this function's result
    reduced to a bool, so the reason a candidate is reported with always names the actual cause
    of the rejection it explains. (The explain-side copy of this loop used to be its own
    function, marked "Mirrors build_requires_validator's own check".)

    A recommended version is acceptable only when every dependency it declares is satisfied by
    the version that dependency will end up at: its own recommendation within this solve, or an
    external target (e.g. direct-dep versions when solving transitives). Dependencies outside
    the solution are skipped — the package manager resolves them freely.

    The check also runs the other way, against every other package at the version it ends up at
    (its pick, an external target, or the installed one): a candidate must satisfy what each of
    them requires of it, so a cap on a package that stays put is not missed. A range the installed
    release already misses is no obstacle, unless an external target requires it.

    Where the package manager nests copies (npm) a requirement binds far less: a dependent whose
    range the target cannot satisfy gets a copy of its own. The one thing that still binds it is a
    version-keyed override, which rewrites every edge whose range the installed copy satisfies and
    so would force the target onto that edge. That is what `keyed_overrides` says the picks are
    written as, and only requirements the installed copy satisfies are checked then.

    Args:
        problem: The solve in progress, for its registry's version semantics.
        registry: Registry client, for each candidate's declared requirements.
        recommendations: Versions picked so far in this solve.
        external_targets: Versions fixed outside this solve.
        keyed_overrides: Whether the picks are persisted as version-keyed overrides, as a
            transitive solve on npm does; irrelevant where one copy per name is installed.

    Returns:
        A (package, version) -> reason function; None means the candidate is consistent.
    """
    nests = not registry.one_copy_per_name
    installed = {constraint.package_name: constraint.installed_version for constraint in problem.constraints}

    def binds(dep: str, spec: str) -> bool:
        """Whether *spec* can constrain *dep*'s target at all under this package manager."""
        if not nests:
            return True
        current = installed.get(dep) if keyed_overrides else None
        return current is not None and version_satisfies_constraint(current, spec, problem.registry)

    def reason_for(pkg: str, version: str) -> str | None:
        for dep, spec in requires_of(pkg, version).items():
            if not spec or dep == pkg:
                continue
            target = recommendations.get(dep) or external_targets.get(dep)
            if target is None or not binds(dep, spec):
                continue
            # TODO: strict check is conservative — a dep whose recommendation equals its installed
            #       version is not pinned in the plan, so the resolver may still move it in-range.
            if not version_satisfies_constraint(target, spec, problem.registry):
                logger.debug("requires check: %s==%s needs %s%s, held at %s", pkg, version, dep, spec, target)
                return f"{dep} needs {spec}, held at {target}"
        current = installed.get(pkg)
        for parent in names:
            parent_version = held(parent)
            if parent == pkg or parent_version is None:
                continue
            spec = requires_of(parent, parent_version).get(pkg)
            if not spec or not binds(pkg, spec) or satisfies(version, spec):
                continue
            # An external target may have raised its floor, and no check of its own pick will catch that here.
            if current is not None and parent not in external_targets and not satisfies(current, spec):
                continue
            logger.debug("requires check: %s==%s needed by %s==%s as %s", pkg, version, parent, parent_version, spec)
            return f"{parent} {parent_version} needs {pkg}{spec}"
        return peer_reason(pkg, version)

    peers_of = cache(registry.package_version_peers)
    requires_of = cache(registry.package_version_requires)
    names = sorted(installed.keys() | external_targets.keys() | recommendations.keys())

    def satisfies(version: str, spec: str) -> bool:
        return version_satisfies_constraint(version, spec, problem.registry)

    def held(name: str) -> str | None:
        """The version *name* ends up at: its pick, an external target, or the one it already has."""
        return recommendations.get(name) or external_targets.get(name) or installed.get(name)

    def peer_reason(pkg: str, version: str) -> str | None:
        """Why *version* of *pkg* breaks a peer range, in either direction.

        Never nestable, so unlike `binds` there is no copy to escape to: a peer is held by the one
        instance the requirer sees. A package left where it is and a range the installed release
        already missed are how the project stands today, not something this plan breaks.
        """
        current = installed.get(pkg)
        if version == current:
            return None
        for dep, peer in peers_of(pkg, version).items():
            target = held(dep)
            if dep == pkg or target is None or not peer.spec:
                continue
            if satisfies(target, peer.spec):
                continue
            earlier = peers_of(pkg, current).get(dep) if current else None
            if earlier is not None and dep in installed and not satisfies(installed[dep], earlier.spec):
                continue
            logger.debug("peer check: %s==%s peer-requires %s%s, held at %s", pkg, version, dep, peer.spec, target)
            return f"{pkg} {version} peer-requires {dep} {peer.spec}, held at {target}"
        for other in names:
            other_version = held(other)
            if other == pkg or other_version is None:
                continue
            peer = peers_of(other, other_version).get(pkg)
            if peer is None or not peer.spec or satisfies(version, peer.spec):
                continue
            if current is not None and not satisfies(current, peer.spec):
                continue
            logger.debug("peer check: %s==%s needed by %s==%s as %s", pkg, version, other, other_version, peer.spec)
            return f"{other} {other_version} peer-requires {pkg} {peer.spec}"
        return None

    return reason_for


def build_requires_validator(
    problem: SolverProblem,
    registry: RegistryReader,
    recommendations: dict[str, str],
    external_targets: dict[str, str],
    *,
    keyed_overrides: bool = False,
) -> Callable[[str, str], bool]:
    """Reject candidates whose requirements conflict with other pinned or held versions.

    Derived from `build_requires_reason` — see there for what makes a candidate acceptable.
    """
    reason_for = build_requires_reason(
        problem, registry, recommendations, external_targets, keyed_overrides=keyed_overrides
    )
    return lambda pkg, version: reason_for(pkg, version) is None


def apply_requires_consistency(
    output: SolverOutput,
    problem: SolverProblem,
    registry: RegistryReader,
    *,
    extra_validator: Callable[[str, str], bool] | None = None,
    external_targets: dict[str, str] | None = None,
    cooldown_period: int = VERY_FRESH_THRESHOLD_DAYS,
    keyed_overrides: bool = False,
) -> SolverOutput:
    """Demote or drop recommendations until the joint set is requires-consistent.

    Runs apply_fallback in a bounded fixpoint loop: each round rebuilds the requires validator
    from the previous round's recommendations, because a demotion can invalidate picks that were
    validated against the pre-demotion version. A final drop-only sweep guarantees the returned
    set is consistent even if the loop stops at its round cap.

    Every package that disappears from recommendations — whether during a loop round or the
    final sweep — is recorded on the returned SolverOutput.rejected, so a caller never has to
    guess why a pick vanished (previously apply_fallback logged this at DEBUG and discarded it).
    """
    targets = external_targets or {}
    rejected: dict[str, RejectedCandidate] = {}

    def combine(requires_validator: Callable[[str, str], bool]) -> Callable[[str, str], bool]:
        if extra_validator is None:
            return requires_validator
        return lambda pkg, version: extra_validator(pkg, version) and requires_validator(pkg, version)

    def record_drops(before: dict[str, str], after: dict[str, str]) -> None:
        reason_for = build_requires_reason(problem, registry, before, targets, keyed_overrides=keyed_overrides)
        for pkg, version in before.items():
            if pkg not in after:
                rejected[pkg] = RejectedCandidate(
                    version=version,
                    reason=reason_for(pkg, version) or "blocked by a requires-consistency conflict",
                )

    for _ in range(MAX_CONSISTENCY_ROUNDS):
        requires_validator = build_requires_validator(
            problem, registry, output.recommendations, targets, keyed_overrides=keyed_overrides
        )
        new_output = apply_fallback(output, problem, combine(requires_validator), cooldown_period=cooldown_period)
        record_drops(output.recommendations, new_output.recommendations)
        if new_output.recommendations == output.recommendations:
            return SolverOutput(
                recommendations=new_output.recommendations,
                reasons=new_output.reasons,
                conflicts=new_output.conflicts,
                rejected=rejected,
            )
        output = new_output

    requires_validator = build_requires_validator(
        problem, registry, output.recommendations, targets, keyed_overrides=keyed_overrides
    )
    consistent = {pkg: ver for pkg, ver in output.recommendations.items() if requires_validator(pkg, ver)}
    record_drops(output.recommendations, consistent)
    return SolverOutput(
        recommendations=consistent,
        reasons={pkg: output.reasons[pkg] for pkg in consistent},
        conflicts=output.conflicts,
        rejected=rejected,
    )


def detect_conflicts(problem: SolverProblem) -> list[ConstraintConflict]:
    """Return one ConstraintConflict per package that has no viable candidate under its full constraint set."""
    result = []
    for constraint in problem.constraints:
        all_specs = [s for s in constraint.all_constraints if s]
        if constraint.version_constraint:
            all_specs = [constraint.version_constraint, *all_specs]
        if not all_specs:
            continue
        candidates = problem.candidates.get(constraint.package_name, ())
        viable = [
            cv
            for cv in candidates
            if not cv.has_cve
            and not cv.is_yanked
            and satisfies_all_constraints(cv.version, all_specs, problem.registry)
        ]
        if not viable:
            result.append(ConstraintConflict(constraint.package_name, all_specs))
    return result


def cve_holds(
    problem: SolverProblem, recommendations: Mapping[str, str], vulnerable: Collection[str]
) -> dict[str, RejectedCandidate]:
    """Explain each vulnerable package left as installed because every release its constraints admit has a CVE.

    The encoder hard-forbids CVE-affected releases, so such a package simply gets no pick and would
    otherwise come back blank with no reason on any surface.

    Args:
        problem: The solved problem; its candidates are newest-first.
        recommendations: What the solve picked; a package in it is not held.
        vulnerable: Packages whose installed version carries a CVE. Passed in rather than read off
            the candidates, which are capped to the newest few and may no longer hold the installed one.

    Returns:
        {package: RejectedCandidate} naming the newest release the constraints admit and, when one
        exists, the nearest CVE-free release and the constraint that keeps it out.
    """
    holds: dict[str, RejectedCandidate] = {}
    for constraint in problem.constraints:
        name = constraint.package_name
        if name in recommendations or name not in vulnerable:
            continue
        # The encoder's L1 specs, so "admitted" here means what it admits.
        specs = tuple(dict.fromkeys(constraint.hard_specs))
        newer = [cv for cv in problem.candidates.get(name, ()) if cv.version != constraint.installed_version]
        admitted = [cv for cv in newer if satisfies_all_constraints(cv.version, list(specs), problem.registry)]
        if not admitted or not all(cv.has_cve for cv in admitted):
            continue
        reason = "every release under its constraints still carries a CVE"
        if fix := next((cv for cv in reversed(newer) if not cv.has_cve), None):
            # Not admitted, since every admitted release has a CVE, so some spec rules it out.
            outside = next(s for s in specs if not version_satisfies_constraint(fix.version, s, problem.registry))
            reason += f"; {fix.version} clears it, outside {outside}"
        holds[name] = RejectedCandidate(
            version=admitted[0].version, reason=reason, detail=RejectionDetail("constraints", specs)
        )
    return holds


def _run_solve(
    label: str,
    deps: Sequence[DepLike],
    registry: RegistryReader,
    engine_context: dict[str, str],
    *,
    prereleases: Prereleases = NO_PRERELEASES,
    allow_deprecated: bool = True,
    cves_by_package: dict[str, tuple[CVE, ...]] | None = None,
    now: datetime | None = None,
    cooldown_period: int = VERY_FRESH_THRESHOLD_DAYS,
    rewrite_pinned: bool = False,
    release_cutoff: ReleaseCutoff | None = None,
    version_blocks: VersionBlocks | None = None,
    cooldown_waivers: Mapping[str, Collection[str]] | None = None,
) -> tuple[SolverOutput, SolverProblem]:
    """Run the SolvablePool → ConstraintEncoder → HPDRKernel pipeline.

    Returns (SolverOutput, SolverProblem) so callers can apply post-processing
    (e.g. fallback validation). Returns (EMPTY_OUTPUT, empty problem) on conflict.
    """
    logger.debug("%s: building pool for %d deps", label, len(deps))
    problem = SolvablePool.build(
        deps,
        registry,
        engine_context,
        cves_by_package=cves_by_package or {},
        prereleases=prereleases,
        allow_deprecated=allow_deprecated,
        _now=now,
        rewrite_pinned=rewrite_pinned,
        release_cutoff=release_cutoff,
        version_blocks=version_blocks,
        cooldown_waivers=cooldown_waivers,
    )
    logger.debug("%s: pool built — packages=%d", label, len(problem.constraints))
    encoded = ConstraintEncoder(penalize_fresh_days=cooldown_period).encode(problem)
    logger.debug("%s: encoded — hard=%d soft=%d", label, len(encoded.hard_clauses), len(encoded.soft_clauses))
    result = HPDRKernel(GlucoseDriver()).solve(encoded)

    if isinstance(result, ConflictSet):
        logger.debug("%s: solver returned ConflictSet: %s", label, result.unsatisfied_clauses)
        conflicts = detect_conflicts(problem)
        return SolverOutput(recommendations={}, reasons={}, conflicts=conflicts), problem

    recommendations = dict(result.selected)
    logger.debug("%s: selected %d recommendations", label, len(recommendations))
    reasons = {
        pkg: build_reason(pkg, ver, problem, penalize_fresh_days=cooldown_period)
        for pkg, ver in recommendations.items()
    }
    return SolverOutput(recommendations=recommendations, reasons=reasons), problem


def solve_direct(
    deps: Sequence[DepLike],
    registry: RegistryReader,
    engine_context: dict[str, str],
    *,
    prereleases: Prereleases = NO_PRERELEASES,
    allow_deprecated: bool = True,
    post_solve_validator: Callable[[str, str], bool] | None = None,
    _now: datetime | None = None,
    cooldown_period: int = VERY_FRESH_THRESHOLD_DAYS,
    rewrite_pinned: bool = False,
    release_cutoff: ReleaseCutoff | None = None,
    version_blocks: VersionBlocks | None = None,
    cooldown_waivers: Mapping[str, Collection[str]] | None = None,
    cves_by_package: dict[str, tuple[CVE, ...]] | None = None,
) -> SolverOutput:
    """Run HPDR solver over direct dependencies.

    Args:
        deps: Direct dependency descriptors satisfying the DepLike Protocol
              (canonical_name, version, version_constraint, constraint_info).
        registry: Registry instance with warm cache from the preceding scan pass.
        engine_context: Project engine versions for L2 clause generation.
                        Pass {} in Phase 4 — populating from project metadata is Phase 5+.
        prereleases: Which packages may take a pre-release candidate.
        allow_deprecated: When False, deprecated releases are not candidates. Only for choosing a
                          package from scratch: a deprecated release already in a tree is better
                          penalised than made unresolvable.
        rewrite_pinned: When True, PINNED (==x.y.z) deps become solver-eligible
                        so their pinned version can be rewritten.
        release_cutoff: The package manager's own limit on release age; nothing past it is
                        recommended.
        version_blocks: Releases a supply-chain policy rules out; none is recommended.
        cooldown_waivers: Package -> releases the policy exempts from the cooldown.

    Returns:
        SolverOutput with recommendations and per-package rationales.
        Returns empty SolverOutput when solver cannot select any version or deps is empty.
        Recommendations are post-validated for joint requires-consistency: a pick whose
        declared requirements conflict with another pick is demoted or dropped.
    """
    if not deps:
        return EMPTY_OUTPUT

    output, problem = _run_solve(
        "solve_direct",
        deps,
        registry,
        engine_context,
        cves_by_package=cves_by_package,
        prereleases=prereleases,
        allow_deprecated=allow_deprecated,
        now=_now,
        cooldown_period=cooldown_period,
        rewrite_pinned=rewrite_pinned,
        release_cutoff=release_cutoff,
        version_blocks=version_blocks,
        cooldown_waivers=cooldown_waivers,
    )
    if not output.recommendations:
        return output
    return apply_requires_consistency(
        output,
        problem,
        registry,
        extra_validator=post_solve_validator,
        cooldown_period=cooldown_period,
    )


@dataclass(frozen=True)
class TransitiveDependency:
    """Minimal DepLike adapter built from a transitive ScanRecord."""

    canonical_name: str
    version: str
    version_constraint: str | None
    constraint_info: ConstraintSource
    all_constraints: list[str] = field(default_factory=list)


def solve_transitive(
    transitive_records: Sequence[TransitiveRecord],
    registry: RegistryReader,
    engine_context: dict[str, str],
    *,
    prereleases: Prereleases = NO_PRERELEASES,
    now: datetime | None = None,
    cooldown_period: int = VERY_FRESH_THRESHOLD_DAYS,
    external_targets: dict[str, str] | None = None,
    release_cutoff: ReleaseCutoff | None = None,
    version_blocks: VersionBlocks | None = None,
) -> SolverOutput:
    """Run HPDR solver over transitive dependencies.

    Caller is responsible for pre-filtering (e.g. CVE-only or all-transitive).
    CVE-affected candidate versions receive L5 hard-forbidden clauses.
    Candidate versions < VERY_FRESH_THRESHOLD_DAYS old receive L6 (1M) soft penalty.

    Args:
        transitive_records: Sequence satisfying TransitiveRecord (i.e. ScanRecord objects).
        registry: Registry instance with warm cache from the preceding scan pass.
        engine_context: Project engine versions. Pass {} — populating deferred to Phase 6+.
        prereleases: Which packages may take a pre-release candidate.
        external_targets: {package: version} pins outside this solve (direct-dep installed
                          versions and recommendations). A transitive pick whose requirements
                          conflict with these is demoted or dropped.
        release_cutoff: The package manager's own limit on release age; nothing past it is
                        recommended.
        version_blocks: Releases a supply-chain policy rules out; none is recommended.

    Returns:
        SolverOutput with recommendations and per-package rationales.
        Returns empty SolverOutput when deps is empty or solver conflicts.
    """
    logger.debug("solve_transitive: received %d records", len(transitive_records))
    if not transitive_records:
        return EMPTY_OUTPUT

    # 1. Deduplicate by package_name — keep first occurrence (same as direct pass).
    unique_records = list({r.package_name: r for r in transitive_records}.values())

    # 2. Each package's advisories; SolvablePool judges every candidate against them.
    # shortcut: a transitive pick ignores advisories under the noise floor; the plan's open_cves names them.
    cves_by_package: dict[str, tuple[CVE, ...]] = {
        r.package_name: judged
        for r in unique_records
        if (judged := (*r.cve, *(cve for cve in r.package_advisories if is_exploitable(cve))))
    }

    # 3. Convert to DepLike-compatible adapters.
    deps: list[TransitiveDependency] = [
        TransitiveDependency(
            canonical_name=r.package_name,
            version=r.installed_version,
            version_constraint=r.version_constraint,
            constraint_info=r.constraint_info,
            all_constraints=list(r.all_constraints),
        )
        for r in unique_records
    ]

    # 4. Build -> encode -> solve.
    output, problem = _run_solve(
        "solve_transitive",
        deps,
        registry,
        engine_context,
        prereleases=prereleases,
        cves_by_package=cves_by_package,
        now=now,
        cooldown_period=cooldown_period,
        release_cutoff=release_cutoff,
        version_blocks=version_blocks,
    )
    if output.recommendations:
        output = apply_requires_consistency(
            output,
            problem,
            registry,
            external_targets=external_targets,
            cooldown_period=cooldown_period,
            # Where copies nest, a transitive pick is written as a version-keyed override.
            keyed_overrides=True,
        )
    # Held packages never had a pick, so they cannot collide with requires-consistency drops.
    holds = cve_holds(problem, output.recommendations, vulnerable={r.package_name for r in unique_records if r.cve})
    return dataclasses.replace(output, rejected={**holds, **output.rejected})
