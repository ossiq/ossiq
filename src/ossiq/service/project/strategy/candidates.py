"""The candidate ladder: every release a record could move to, and the ones held back."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import cmp_to_key

from ossiq.domain.holds import RejectedCandidate
from ossiq.domain.policy import Policy, PolicyRule
from ossiq.domain.strategy import RUNG_ORDER, RecommendationRung
from ossiq.domain.version import PackageVersion
from ossiq.risk.maintenance import DEPRECATION_NONE
from ossiq.risk.triage import is_exploitable
from ossiq.service.project.ladder import classify_rung as ladder_classify_rung
from ossiq.service.project.ladder import installable_releases
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.strategy.gates import StructuralGate, gate_reasons
from ossiq.service.project.strategy.rejections import describe_rejection, peer_hold, user_override_hold
from ossiq.service.update_impact.simulate import DirectUpdateImpact
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import cve_affects_version, major_key
from ossiq.strategy.motive import PackageFacts
from ossiq.strategy.targeting import Candidate, StrategySelection
from ossiq.timeutil import age_days_from_iso, parse_iso_datetime


def facts_from_record(record: ScanRecord) -> PackageFacts:
    """Reduce a ScanRecord's evidence to the flags the pure selector needs."""
    return PackageFacts(
        package_name=record.package_name,
        installed_version=record.installed_version,
        # Malware counts as unscored, so a low score cannot hide it.
        cve_epss_scores=tuple(None if cve.is_malware else cve.epss for cve in record.cve),
        maintenance_state=record.maintenance.state if record.maintenance else None,
        is_registry_deprecated=record.is_installed_deprecated,
        deprecation_strength=record.deprecation.strength if record.deprecation else DEPRECATION_NONE,
    )


@dataclass(frozen=True)
class BuiltCandidates:
    """build_candidates's result: the admissible ladder plus what was held back and why."""

    candidates: tuple[Candidate, ...]
    rejected: tuple[RejectedCandidate, ...]
    strictly_gated: bool = False
    """Whether a strict gate held any release back, so waiving it could still find a target."""


def classify_rung(
    version: str,
    record: ScanRecord,
    installed_major: tuple[int, int] | None,
    registry: RegistryReader,
) -> RecommendationRung:
    """Place *version* on the widening ladder relative to what *record*'s root manifest declares."""
    # The declaration, not version_constraint's last-writer-wins accumulator: this rung decides whether `ossiq apply`
    # may write, so it must match the string the user is shown. Transitive-only records declare nothing and fall back,
    # since None would admit every candidate as IN_RANGE.
    constraint = record.version_constraint_declared or record.version_constraint
    return ladder_classify_rung(version, constraint, installed_major, registry.package_registry)


def build_candidates(
    record: ScanRecord,
    releases: list[PackageVersion],
    registry: RegistryReader,
    *,
    now: datetime | None = None,
    validator: Callable[[str, str], DirectUpdateImpact] | None = None,
    transitive_by_name: dict[str, ScanRecord] | None = None,
    structural_gates: Sequence[StructuralGate] = (),
    binding_gates: Sequence[StructuralGate] = (),
    strict_gates: Sequence[StructuralGate] = (),
    policy_blocks: Mapping[str, tuple[str, ...]] | None = None,
    policy: Policy | None = None,
) -> BuiltCandidates:
    """Build *record*'s ascending ladder of releases newer than the installed one, plus the releases held back.
    A candidate's rung comes from `classify_rung`, the call the version ladder makes, so the two cannot disagree.
    A release that a policy block, a gate or `validator` rules out becomes a `RejectedCandidate`, the newest per rung,
    so a blank or lower pick can be explained. The cooldown is left to `select_target`, which must see fresh releases
    to take one when a CVE leaves no other choice.

    Args:
        validator: Returns the transitive impact of moving to a release; one that is not actionable rejects it.
        structural_gates: Advisory checks, waived when they would reject every release.
        binding_gates: Checks the installer enforces whatever OSS IQ says, so they are never waived.
        strict_gates: Checks this function never waives; `strictly_gated` on the result says whether one fired.
        policy_blocks: Reasons a supply-chain policy rules out each version, which are never waived even when
            they empty the ladder.
        policy: Read only for its cooldown waivers, which tag a candidate `cooldown_waived`.
    """
    # Mirrors the EXPLOITABLE_CVE motive: malware, EPSS at or above the noise threshold, or unscored.
    qualifying_cves = [cve for cve in record.known_advisories if is_exploitable(cve)]
    installed_ids = {cve.id for cve in record.cve}
    installed_exploitable = any(map(is_exploitable, record.cve))
    new_advisories = [cve for cve in record.known_advisories if cve.id not in installed_ids]
    installed_major = major_key(record.installed_version, registry.package_registry)
    transitive_by_name = transitive_by_name or {}

    installable = installable_releases(releases, registry, now=now, newer_than=record.installed_version)
    installable.sort(key=cmp_to_key(lambda a, b: registry.compare_versions(a.version, b.version)))
    reasons, strictly_gated = gate_reasons(installable, structural_gates, binding_gates, strict_gates)

    candidates: list[Candidate] = []
    rejected_by_rung: dict[RecommendationRung, RejectedCandidate] = {}
    for pv in installable:
        rung = classify_rung(pv.version, record, installed_major, registry)

        policy_reasons = (policy_blocks or {}).get(pv.version)
        if policy_reasons:
            rejected_by_rung[rung] = RejectedCandidate(
                version=pv.version, reason="; ".join(policy_reasons), held_by_policy=True
            )
            continue

        gate_reason = reasons.get(pv.version)
        if gate_reason is not None:
            rejected_by_rung[rung] = RejectedCandidate(version=pv.version, reason=gate_reason)
            continue

        hits = [cve for cve in qualifying_cves if cve_affects_version(cve, pv.version)]
        # Malware is never a target; a package with nothing exploitable is not moved onto something that is.
        malware = next((cve for cve in hits if cve.is_malware), None)
        if malware is not None or (hits and not installed_exploitable):
            why = (
                f"it is malicious ({malware.id})"
                if malware
                else f"it carries {hits[0].id}, which the installed version does not"
            )
            rejected_by_rung[rung] = RejectedCandidate(version=pv.version, reason=why)
            continue

        candidate = Candidate(
            version=pv.version,
            rung=rung,
            has_cve=bool(hits),
            adds_advisory=any(cve_affects_version(cve, pv.version) for cve in new_advisories),
            age_days=age_days_from_iso(pv.published_date_iso, now=now),
            published_at=parse_iso_datetime(pv.published_date_iso),
            cooldown_waived=policy is not None and policy.waives(PolicyRule.COOLDOWN, record.package_name, pv.version),
        )

        impact = validator(record.package_name, pv.version) if validator is not None else None
        if impact is None or impact.is_actionable:
            candidates.append(candidate)
        else:
            # Overwriting keeps the newest rejected release per rung, since installable is sorted ascending.
            headline, detail = describe_rejection(impact, transitive_by_name)
            rejected_by_rung[rung] = RejectedCandidate(
                version=pv.version,
                reason=headline,
                detail=detail,
                held_by_override=user_override_hold(impact),
                held_by_peer=peer_hold(impact),
            )

    rejected = tuple(rejected_by_rung[rung] for rung in sorted(rejected_by_rung, key=RUNG_ORDER.__getitem__))
    return BuiltCandidates(candidates=tuple(candidates), rejected=rejected, strictly_gated=strictly_gated)


def clears_motive(selection: StrategySelection, built: BuiltCandidates) -> bool:
    """Whether *selection* found a target that leaves no qualifying CVE behind.
    End-of-life is resolved by any target. An exploitable CVE needs a target that carries none itself, since
    `select_target` falls back to a still-affected release when nothing clean is in reach, which is the case a waived
    gate might improve on.
    """
    if selection.target_version is None:
        return False
    picked = next((c for c in built.candidates if c.version == selection.target_version), None)
    return picked is None or not picked.has_cve
