"""Compact, agent-oriented decision built from existing scan/package results.

Pure mapping layer consumed by both the ``--format agent`` CLI renderers and the
local MCP server. No I/O and no new analysis — it only reshapes data already
produced by ``service.package`` and ``service.project`` into a small JSON-ready
decision an AI agent can act on directly.
"""

from typing import Any

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.common import (
    END_OF_LIFE_STATUSES,
    ENGINE_CONTEXT_KEY_BY_REGISTRY,
    INACTIVE_STATUSES,
    WIDENING_RUNGS,
    CutoffHeldFix,
    DataCompleteness,
    EngineContext,
    ProjectPackagesRegistry,
    RegistryStatus,
    SignalCoverage,
)
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.domain.cve import CVE
from ossiq.domain.packages_manager import PackageManagerCli
from ossiq.domain.project import UnresolvedPeer
from ossiq.domain.update_plan import PeerRepair, TransitiveImpact
from ossiq.domain.version import VERSION_DIFF_MAJOR, VERSION_DIFF_MINOR, VERSION_DIFF_PATCH, PackageVersion
from ossiq.risk.maintenance import NOT_MAINTAINED
from ossiq.risk.triage import is_exploitable
from ossiq.service.package import RULE_MALWARE, RULE_NOT_FOUND, PackageDetailResult, registry_status_note
from ossiq.service.project.breaking_changes import (
    compute_latest_compatible_major,
    esm_interop_note,
    module_system_label,
)
from ossiq.service.project.cutoff_fixes import exemption_command
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.service.project.next_action import (
    CHECK_FOR_THE_FIX,
    CHECK_RELEASE_NOTES,
    CONSTRAINED_CHECK_NEWER,
    FIND_ALTERNATIVE,
    NEXT_ACTION_PRIORITY,
    UPDATE_IMMEDIATELY,
    engine_mismatch_summary,
    has_writable_upgrade,
    next_action_label,
)
from ossiq.solver.version_matchers import cve_affects_version, engine_compatibility
from ossiq.strategy.compare import compare_target

# JSON-ready decision shape. The output is JSON, so a plain dict is the natural
# (and lazy) carrier; the type alias documents intent without a dataclass.
AgentDecision = dict[str, Any]

# The skills ship apart from the CLI (skills.sh), so they check this before trusting a payload's shape.
# Bump it when a key an agent reads is renamed, removed or changes meaning; adding a key does not.
AGENT_SCHEMA_VERSION = 1

DO_NOT_INSTALL = "do not install"
INSTALL_WITH_CAUTION = "install with caution"
INSTALL = "install"
NO_ACTION = "no action needed"

BEHIND_DIFFS: frozenset[int] = frozenset({VERSION_DIFF_MAJOR, VERSION_DIFF_MINOR, VERSION_DIFF_PATCH})


def cve_summary(cve: CVE) -> dict[str, Any]:
    """Reduce a CVE to the fields an agent needs to reason about risk.

    `epss` rides along when scored: without it, `dependency_health.suppressed_cves` counted a CVE
    the entry showed no score for, which read as a contradiction. Absent means unscored.
    `fixed_in` names the releases that close each affected line, so an agent picking its own target
    doesn't have to bisect the release history through `update_context` to find one.
    """
    summary: dict[str, Any] = {"id": cve.id, "severity": str(cve.severity), "summary": cve.summary}
    if cve.epss is not None:
        summary["epss"] = round(cve.epss, 4)
    if cve.fix_versions:
        summary["fixed_in"] = list(cve.fix_versions)
    return summary


def held_cve_fix_summary(fix: CutoffHeldFix, project_path: str, update_strategy: str | None = None) -> dict[str, Any]:
    """A CVE fix the release cutoff refuses, with the command that exempts it.

    The command lifts the user's own supply-chain control for that one release, so an agent asks
    before it runs it.
    """
    return {
        "package": fix.package_name,
        "installed": fix.installed_version,
        "fix": fix.version,
        "fixes": list(fix.fixes),
        "refused_by": fix.enforced_by,
        "cutoff": fix.cutoff.isoformat() if fix.cutoff is not None else None,
        "exception_setting": fix.exception_setting,
        "command": exemption_command(project_path, [fix], update_strategy),
    }


def build_add_decide(detail: PackageDetailResult, requested_version: str | None = None) -> AgentDecision:
    """Decision for adding a single package (prospective or already installed).

    No triage signal here by design: the `add` path has no installed repository history to sample for
    dormancy. A prospective package's maintenance verdict from changelog IQ arrives as a rule in
    `detail.warnings` instead, so it reads like every other reason.
    """
    insight = detail.insight
    recommended = insight.recommended_version if insight else None
    latest = insight.latest_version if insight else None
    first = detail.records[0] if detail.records else None

    if detail.is_prospective:
        cves = detail.prospective_cves
        package_name = detail.prospective_name or ""
        judged = insight.policy_checked_version if insight else None
    else:
        package_name = first.package_name if first else ""
        judged = requested_version or (first.installed_version if first else None)
        cves = first.cve if first else []
        if first and judged and judged != first.installed_version:
            cves = [cve for cve in first.known_advisories if cve_affects_version(cve, judged)]

    reasons = [warning.message for warning in detail.warnings]
    for cve in cves:
        reasons.append(f"{cve.id} ({cve.severity}) affects version {judged}")

    prefer_recommended = bool(recommended and latest and recommended != latest)
    if prefer_recommended:
        reasons.append(f"recommend {recommended} rather than latest {latest}")

    # A "critical" rule (e.g. single-version typosquat risk) is a hard stop.
    if any(warning.severity == "critical" for warning in detail.warnings):
        next_action = DO_NOT_INSTALL
    elif detail.warnings or cves or prefer_recommended:
        next_action = INSTALL_WITH_CAUTION
    else:
        next_action = INSTALL

    # An empty CompatibilityFacts for the prospective case keeps the three ladder keys present and
    # null, rather than making each one carry its own guard.
    ladder = first.compatibility if (not detail.is_prospective and first) else CompatibilityFacts()

    result: AgentDecision = {
        "schema_version": AGENT_SCHEMA_VERSION,
        "operation": "add",
        "registry": detail.packages_registry.lower(),
        "package": package_name,
        "next_action": next_action,
        "recommended_version": recommended,
        # A prospective add has no declared constraint yet, so the ladder is meaningless — only
        # populated for a package already installed in the project.
        "latest_in_range": ladder.latest_in_range,
        "latest_in_major": ladder.latest_in_major,
        "latest_compatible_major": ladder.latest_compatible_major,
        "reasons": reasons,
        "cves": [cve_summary(cve) for cve in cves],
        "warnings": [warning.rule_id for warning in detail.warnings],
    }
    if requested_version:
        result["requested_version"] = requested_version
    return result


CHECK_VERDICTS = {INSTALL: "allow", INSTALL_WITH_CAUTION: "warn", DO_NOT_INSTALL: "block"}


def build_check_decide(detail: PackageDetailResult, operation: str = "check") -> AgentDecision:
    """The install gate's answer for one package: `allow`, `warn` or `block`, and the one line why.

    Built on `build_add_decide`, so `check`, `add` and the MCP tool never disagree about a package.

    Args:
        detail: The prospective detail of the package.
        operation: What the payload answers for: `check`, or `add` when it reports an install.

    Returns:
        `status` is `malware`, `not_found`, `deprecated` or `quarantined` (the registry's word, which wins), else
        changelog IQ's `maintained`, `winding_down`, `abandoned` or `deprecated`, else `unknown`.
        `reason` is the first critical warning, else the first reason of any kind, else None.
    """
    add = build_add_decide(detail)
    insight = detail.insight
    if RULE_MALWARE in add["warnings"]:
        status = "malware"
    elif RULE_NOT_FOUND in add["warnings"]:
        status = "not_found"
    elif insight and insight.registry_status in END_OF_LIFE_STATUSES:
        status = RegistryStatus.DEPRECATED.value
    elif insight and insight.registry_status == RegistryStatus.QUARANTINED:
        status = RegistryStatus.QUARANTINED.value
    else:
        status = (insight.maintenance_state if insight else None) or "unknown"
    critical = next((warning.message for warning in detail.warnings if warning.severity == "critical"), None)
    return {
        "schema_version": AGENT_SCHEMA_VERSION,
        "operation": operation,
        "registry": add["registry"],
        "package": add["package"],
        "version": add["recommended_version"],
        "verdict": CHECK_VERDICTS[add["next_action"]],
        "status": status,
        "reason": critical or next(iter(add["reasons"]), None),
        "warnings": add["warnings"],
    }


DEPENDENCY_HEALTH_QUESTION = "Is this dependency healthy long-term? Advisory; next_action says what to do now."
"""Stated on every `dependency_health` object: benchmark agents read a `retain` verdict as the answer
to "should I update?" and shipped a HIGH CVE next to it."""


def triage_summary(record: ScanRecord) -> dict[str, Any] | None:
    """Reduce a record's triage decision to the fields an agent needs, or None when it has none.

    Advisory only: the triage action never changes the headline ``next_action``. The maintenance
    model's threshold behind "refactor" is not yet fully calibrated, so an agent is told what the
    signal says without having its build blocked on it.
    """
    result = record.triage
    if result is None:
        return None

    summary: dict[str, Any] = {
        "question": DEPENDENCY_HEALTH_QUESTION,
        "action": result.action,
        "reason": result.reason,
    }
    if result.max_epss is not None:
        summary["max_epss"] = round(result.max_epss, 4)
    if result.suppressed_cves:
        summary["suppressed_cves"] = result.suppressed_cves
    if result.cve_data_unavailable:
        summary["cve_data_unavailable"] = True
    if record.maintenance is not None:
        summary["maintenance_state"] = record.maintenance.state
        summary["maintenance_risk"] = round(record.maintenance.p_not_maintained, 4)
        if record.signal_coverage != SignalCoverage.FULL:
            # The maintenance verdict is real, not fabricated - but it was assessed from
            # whatever signals were actually reachable, not the full set. A console reader
            # already sees this via the scan's "N unassessed" summary; an agent reading this one
            # record in isolation over MCP/--format agent previously had no way to know at all.
            summary["maintenance_signal_coverage"] = record.signal_coverage.value
    if record.deprecation is not None and record.deprecation.signals:
        summary["deprecation_signals"] = sorted(record.deprecation.signals)
        if record.deprecation.successor:
            summary["deprecation_successor"] = record.deprecation.successor
    return summary


def impact_summary(impact: TransitiveImpact) -> dict[str, Any]:
    """Reduce a transitive impact to from/to plus a conflict flag.

    `kind` says what "from/to" means: a further copy of the package is installed beside the current
    one (`new_copy`), or an override has to move to match (`override_bump`), rather than the
    installed copy being replaced.
    """
    return {
        "package": impact.package_name,
        "from": impact.current_version,
        "to": impact.projected_version,
        "conflict": impact.has_conflict,
        "kind": impact.kind.value,
    }


def peer_summary(peer: UnresolvedPeer) -> dict[str, Any]:
    """Reduce an unresolved peer to what an agent needs to see why a package cannot load it.

    An empty `installed_elsewhere` means the peer is installed nowhere; otherwise it lists the
    versions sitting out of the declaring package's reach.
    """
    return {
        "package": peer.package,
        "spec": peer.spec,
        "optional": peer.optional,
        "installed_elsewhere": list(peer.installed_elsewhere),
    }


def peer_repair_summary(repair: PeerRepair) -> dict[str, Any]:
    """Reduce a peer repair to the manifest entry `apply` adds and the family moves it carries."""
    return {
        "package": repair.package,
        "suggested_constraint": repair.spec,
        "is_dev_dependency": repair.is_dev,
        "requirers": list(repair.requirers),
        "family_moves": [impact_summary(move) for move in repair.family_moves],
    }


def recommendation_clears_cves(record: ScanRecord) -> bool:
    """Whether `recommended_version` moves off every advisory the installed version carries.

    A target no advisory affects is a fix - in range or not. Widening is a separate question the
    entry answers with `requires_constraint_widening`; it doesn't make the fix any less of one.
    """
    target = record.recommended_version
    if target is None or target == record.installed_version:
        return False
    return not any(cve_affects_version(cve, target) for cve in record.cve)


def agent_next_action(record: ScanRecord) -> str:
    """The headline action for one update entry.

    `next_action_label` plus two escalations the console view carries as badges rather than
    ladder rules: a CVE with no available fix outranks plain version drift, and an installed
    version gone from the registry (when nothing else is due) means leave the package.

    "No available fix" means `recommended_version` does not clear the CVEs, not merely that it
    sits outside the declared range: judging it by the range made one entry say `to: 11.1.1` (a
    fix) and "Check for the Fix" (no fix) at once. A fix that needs the range widened first reads
    "Constrained. Check newer version" instead of "Update Immediately", since a plain bump won't
    reach it, unless `apply` writes the widening itself (see `has_writable_upgrade`).
    """
    label = next_action_label(record)
    can_fix = has_writable_upgrade(record)

    if record.cve and label in (None, UPDATE_IMMEDIATELY, CHECK_RELEASE_NOTES, CONSTRAINED_CHECK_NEWER):
        if not recommendation_clears_cves(record):
            return CHECK_FOR_THE_FIX
        if not can_fix and label in (None, UPDATE_IMMEDIATELY):
            return CONSTRAINED_CHECK_NEWER
    gone = record.is_installed_package_unpublished or (
        (record.is_installed_deprecated or record.is_installed_yanked) and not can_fix
    )
    if label is None and gone:
        return FIND_ALTERNATIVE
    return label or UPDATE_IMMEDIATELY


def build_update_entry(record: ScanRecord, engine_context: EngineContext | None = None) -> dict[str, Any]:
    """Build one update entry for a direct dependency.

    B7: every direct dependency gets an entry, even when nothing needs to change. Previously a
    package that cleared none of the actionability checks below was omitted entirely - but an
    agent reading the response has no way to tell "this package is fine" from "this package was
    never analysed" when an entry is simply missing. "Nothing to change" is now an explicit
    per-package statement (next_action=NO_ACTION, empty reasons) instead of an omission.
    """
    engine_context = engine_context or EngineContext()
    facts = record.compatibility
    installed = record.installed_version
    recommended = record.recommended_version
    cves = record.cve
    diff_index = record.versions_diff_index.diff_index
    is_major_drift = diff_index == VERSION_DIFF_MAJOR
    can_fix = has_writable_upgrade(record)
    unmaintained_state = record.maintenance.state if record.maintenance is not None else None
    unmaintained = unmaintained_state in NOT_MAINTAINED
    violations = record.provenance.violations if record.provenance is not None else ()

    actionable = (
        bool(cves)
        or can_fix
        or diff_index in BEHIND_DIFFS
        or unmaintained
        or record.is_installed_deprecated
        or record.is_installed_yanked
        or record.is_installed_package_unpublished
        or record.registry_status in INACTIVE_STATUSES
        or bool(violations)
        or any(rc.held_by_policy for rc in record.rejected_candidates)
    )

    # Every entry carries the full version picture regardless of actionability - installed,
    # latest-in-range, latest-in-major, and latest overall - per the defect report's B7 correct
    # behaviour. latest_version (the absolute newest) was previously only implicit in "to"/the
    # ladder fields and could differ from both, e.g. a pinned major behind an API break.
    base: dict[str, Any] = {
        "package": record.package_name,
        # Two npm aliases of one package produce two entries sharing "package"; without the
        # manifest key a consumer cannot tell which declaration each one answers for, nor which
        # line of package.json to edit. Omitted when it adds nothing, matching the export.
        **(
            {"dependency_name": record.dependency_name}
            if record.dependency_name and record.dependency_name != record.package_name
            else {}
        ),
        "from": installed,
        "latest_version": record.latest_version,
        "latest_in_range": facts.latest_in_range,
        "latest_in_major": facts.latest_in_major,
        "latest_compatible_major": facts.latest_compatible_major,
        "latest_preserving_module_system": facts.latest_preserving_module_system,
        "module_system": record.compatibility.module_system.value if record.compatibility.module_system else None,
        "recommended_module_system": (
            record.compatibility.recommended_module_system.value
            if record.compatibility.recommended_module_system
            else None
        ),
        "breaking_change": record.compatibility.breaking_change,
        "engine_requirement": record.compatibility.engine_requirement,
        "engine_compatible": record.compatibility.engine_compatible,
        # Omitted rather than null when no newer release is ESM-only for this project, so the
        # common CommonJS-free entry carries no noise.
        **({"module_system_note": facts.module_system_note} if facts.module_system_note else {}),
        # Part of `base`, not of the actionable branch: a package whose peer cannot be loaded may
        # have nothing else due, and its entry would otherwise read as "no action needed" alone.
        **(
            {"unresolved_peers": [peer_summary(peer) for peer in record.unresolved_peers]}
            if record.unresolved_peers
            else {}
        ),
        # Same reason: a package that breaks the user's own supply-chain policy has nothing else due
        # more often than not, and must not read as "no action needed".
        **({"policy_violations": list(violations)} if violations else {}),
    }

    if not actionable:
        return {
            **base,
            "next_action": NO_ACTION,
            "to": installed,
            "reasons": [],
            "cves": [],
            "transitive_impact": [],
        }

    reasons: list[str] = [f"{cve.id} ({cve.severity})" for cve in cves]
    if record.is_installed_yanked:
        reasons.append("installed version is yanked")
    if record.is_installed_package_unpublished:
        reasons.append("package is unpublished")
    reasons.extend(f"installed version breaks your supply-chain policy: {reason}" for reason in violations)
    # The registry retiring the whole package says more than one deprecated release does, so it
    # replaces that reason rather than joining it. A scan record does not know its registry, hence
    # no "on npm" here; the add decision, which does, names it.
    retired_note = (
        registry_status_note(record.registry_status, None, record.deprecation_message)
        if record.registry_status in INACTIVE_STATUSES
        else None
    )
    if retired_note:
        reasons.append(f"package is {retired_note}")
    elif record.is_installed_deprecated:
        reason_suffix = f': "{record.deprecation_message}"' if record.deprecation_message else ""
        reasons.append(f"installed version is deprecated{reason_suffix}")
    if unmaintained:
        reasons.append(f"upstream looks {unmaintained_state}")
    if is_major_drift:
        reasons.append(f"major version drift behind {record.latest_version}")
    elif diff_index in BEHIND_DIFFS and not can_fix:
        reasons.append(f"behind the latest {record.latest_version}")
    # Only blame the declared range when it genuinely admits nothing newer. A tier that refused to
    # move the package produces the same "no writable target", and this reason then contradicted
    # strategy_withheld_reason further down in the very same entry.
    if (
        diff_index in BEHIND_DIFFS
        and not can_fix
        and record.version_constraint_declared
        and not (record.strategy_selection is not None and record.strategy_selection.withheld_reason)
        and facts.latest_in_range in (None, installed)
    ):
        reasons.append(f"declared range {record.version_constraint_declared} caps this below {record.latest_version}")
    if can_fix:
        reasons.append(f"recommend updating {installed} -> {recommended}")
    for rc in record.rejected_candidates:
        reasons.append(f"{rc.version} rejected: {rc.full_reason}")
    if facts.breaking_change:
        reasons.append(facts.breaking_change)
        if facts.module_system_note:
            reasons.append(facts.module_system_note)
    if facts.engine_compatible is False:
        # engine_mismatch_reason's own sentence, not a raw dict interpolated into user-facing
        # text - the same string the console shows and the gate wrote into rejected_candidates.
        mismatch = engine_mismatch_summary(record, engine_context.versions)
        if mismatch:
            reasons.append(f"{mismatch} ({engine_context.source})")

    entry: dict[str, Any] = {
        **base,
        "next_action": agent_next_action(record),
        "to": recommended,
        "reasons": reasons,
        "cves": [cve_summary(cve) for cve in cves],
        "transitive_impact": [impact_summary(impact) for impact in record.update_transitive_impacts],
    }
    # A ladder pick that only exists by widening the declared constraint (IN_MAJOR/LATEST) is not
    # something the writers apply unless the tier or an escalating motive authorizes it — see
    # build_update_plan's held_for_widening. Flag it explicitly so a consumer doesn't read "to" as
    # a safe target to write as-is.
    if record.recommended_from_rung in WIDENING_RUNGS:
        entry["requires_constraint_widening"] = True
        # The one signal that tells an agent `apply` will write this pick (after its own widening
        # confirmation) rather than leave the range to a human; the tier alone does not say.
        if record.strategy_selection is not None and record.strategy_selection.widening_authorized:
            entry["widening_authorized"] = True
        # A transitive-only dep has no declaration of its own; naming it would print "declared
        # range None must be widened".
        if record.version_constraint_declared:
            reasons.append(
                f"declared range {record.version_constraint_declared} must be widened to reach {recommended}"
            )
        else:
            reasons.append(f"{recommended} is outside the declared range")
    # A pick that crosses to ESM-only got there one of two ways: a `latest`/`cutting-edge` tier on
    # a require(esm)-capable runtime, or a CVE/end-of-life motive with no clean release left on the
    # module line. It can sit inside the declared range, so requires_constraint_widening above
    # would not flag it - same second look the CLI asks a human for
    # (`upgrade all` asks about it, as `needs_ack`). The break itself is already in `reasons` and in
    # `breaking_change`; this is the machine-readable gate.
    if facts.breaking_change:
        entry["carries_known_break"] = True
    triage = triage_summary(record)
    if triage is not None:
        entry["dependency_health"] = triage
    if record.strategy_selection is not None:
        entry["motives"] = sorted(m.value for m in record.strategy_selection.motives)
        if record.strategy_selection.withheld_reason:
            entry["strategy_withheld_reason"] = record.strategy_selection.withheld_reason
    return entry


def headline_next_action(entries: list[dict[str, Any]]) -> str:
    """The most urgent next action across the update entries, by ladder priority."""
    labels = {entry["next_action"] for entry in entries}
    for label in NEXT_ACTION_PRIORITY:
        if label in labels:
            return label
    return NO_ACTION


def data_completeness_summary(completeness: DataCompleteness) -> dict[str, Any]:
    """B8 point 2: in a machine-readable format, a degraded data source must be visible inside
    the document itself, not just as a side-channel console warning - an agent or script reading
    this JSON never sees show_scan_progress's warning (agent/MCP callers bypass it entirely via
    the silent on_step callback), so without this the degradation is invisible to exactly the
    consumer who most needs to know about it.

    The same argument applies to *why* a source degraded and to the API quota behind it: an agent
    that can see "3 repositories not found" retries nothing, where one that sees a bare `partial`
    may well re-run the whole scan into an exhausted quota.
    """
    return {
        "overall": completeness.overall.value,
        "sources": [
            {
                "step": step,
                "status": status.value,
                **(
                    {"failures": [{"reason": reason.value, "count": count} for reason, count in failures]}
                    if (failures := completeness.diagnostics_for(step).failures)
                    else {}
                ),
            }
            for step, status in sorted(completeness.by_step.items())
        ],
        "api_budgets": [
            {
                "resource": budget.resource,
                "limit": budget.limit,
                "remaining": budget.remaining,
                "reset_at": budget.reset_at,
                "needed": budget.needed,
            }
            for budget in completeness.budgets
        ],
    }


def runtime_context_summary(scan: ScanResult) -> dict[str, Any]:
    """The runtime every record's engine_compatible was checked against, stated once.

    One fact about the scan, so it belongs at the top of the document rather than repeated on every
    update entry - where it had already drifted, reporting "detected" on actionable entries and
    "none" on the rest of the same scan.
    """
    summary: dict[str, Any] = {
        "engine_versions": dict(scan.engine_context.versions),
        "engine_context_source": scan.engine_context.source.value,
        "package_manager": scan.package_manager,
        "package_manager_version": scan.package_manager_version,
        "project_declares_esm": scan.declares_esm,
    }
    if (mismatch := scan.runtime_mismatch) is not None:
        summary["runtime_mismatch"] = {
            "engine": mismatch.engine,
            "pinned": mismatch.pinned,
            "pin_file": mismatch.pin_file,
            "runtime": mismatch.runtime,
            "runtime_source": mismatch.runtime_source.value,
        }
    return summary


def build_update_decide(scan: ScanResult, update_strategy: str | None = None) -> AgentDecision:
    """Decision for updating a project's direct dependencies."""
    direct_records = scan.production_packages + scan.optional_packages
    entries = [build_update_entry(record, scan.engine_context) for record in direct_records]
    result: AgentDecision = {
        "schema_version": AGENT_SCHEMA_VERSION,
        "operation": "update",
        "registry": scan.packages_registry.lower(),
        "next_action": headline_next_action(entries),
        "updates": entries,
        "data_completeness": data_completeness_summary(scan.data_completeness),
        "runtime_context": runtime_context_summary(scan),
    }
    if update_strategy is not None:
        result["update_strategy"] = update_strategy
    # An agent never sees the plan's "Repairs unresolved peers" section, so what `apply` would add to
    # the manifest has to ride in the document, as the per-entry `unresolved_peers` it answers do.
    if scan.peer_repairs:
        result["peer_repairs"] = [peer_repair_summary(repair) for repair in scan.peer_repairs]
    # Transitive ones included: no update entry names them, and the cutoff holds them all the same.
    all_records = direct_records + scan.transitive_packages
    held = [r.cutoff_held_fix for r in all_records if r.cutoff_held_fix is not None]
    if held:
        result["held_cve_fixes"] = [held_cve_fix_summary(fix, scan.project_path, update_strategy) for fix in held]
    # Same reasoning as data_completeness: an agent reading this JSON never sees a console
    # warning, so anything worth warning a human about belongs inside the document too.
    if scan.source_warnings:
        result["warnings"] = list(scan.source_warnings)
    return result


def target_has_qualifying_cve(record: ScanRecord, version: str) -> bool:
    """Whether *version* is malicious or affected by an exploitable CVE, the installed version's or another."""
    return any(is_exploitable(cve) and cve_affects_version(cve, version) for cve in record.known_advisories)


def build_update_context(
    detail: PackageDetailResult,
    target_version: str | None,
    releases: list[PackageVersion],
    registry: AbstractPackageRegistryApi,
    engine_context: EngineContext,
    project_declares_esm: bool,
    package_manager: PackageManagerCli | None = None,
    package_manager_version: str | None = None,
) -> dict[str, Any]:
    """Diff installed_version -> target_version for a single package, and judge the target.

    Reuses the same pure helpers (module_system_label, engine_compatibility) that the
    recommendation pipeline uses for `recommended_version`, against an arbitrary target an agent is
    evaluating that may not be OSS IQ's own recommendation (e.g. "what changes if I go to 6.0.0").
    `comparison` holds that target up against the recommendation (`strategy.compare`): a diff with
    no break and no rejection used to read as approval, even for a deprecated, older release.
    """
    record = detail.records[0] if (not detail.is_prospective and detail.records) else None
    package_name = record.package_name if record else (detail.prospective_name or "")
    installed_version = record.installed_version if record else None
    recommended = record.recommended_version if record else None

    to_version = target_version or recommended
    if to_version is None:
        return {"package": package_name, "error": "no recommendation available; pass target_version explicitly"}

    registry_enum = registry.package_registry
    module_system, breaking_change = module_system_label(
        package_name,
        installed_version or "0.0.0",
        to_version,
        releases,
        registry_enum,
        project_declares_esm,
    )
    target_release = next((pv for pv in releases if pv.version == to_version), None)
    engine_requirement = target_release.runtime_requirements if target_release else None

    latest_compatible_major = (
        record.compatibility.latest_compatible_major
        if record is not None
        else compute_latest_compatible_major(
            package_name, releases, "0.0.0", registry, registry_enum, node_version=engine_context.versions.get("node")
        )
    )

    rejected = record.rejected_candidates if record else []
    rejected_up_to_target = [rc for rc in rejected if registry.compare_versions(rc.version, to_version) <= 0]

    engine_key = ENGINE_CONTEXT_KEY_BY_REGISTRY.get(registry_enum)
    context_version = engine_context.versions.get(engine_key) if engine_key else None

    comparison = compare_target(
        to_version,
        recommended,
        is_deprecated=bool(target_release and target_release.is_deprecated),
        is_yanked=bool(target_release and target_release.is_yanked),
        has_qualifying_cve=bool(record) and target_has_qualifying_cve(record, to_version),
        breaking_change=breaking_change,
        compare=registry.compare_versions,
    )
    note = (
        (record.compatibility.module_system_note if record else None)
        or esm_interop_note(engine_context.versions.get("node"))
        if breaking_change and registry_enum == ProjectPackagesRegistry.NPM
        else None
    )

    return {
        "package": package_name,
        "registry": registry_enum.value.lower(),
        "from_version": installed_version,
        "to_version": to_version,
        "module_system": {
            "from": record.compatibility.module_system.value if record and record.compatibility.module_system else None,
            "to": module_system.value if module_system else None,
            "project_declares_esm": project_declares_esm,
        },
        "comparison": {
            "verdict": comparison.verdict.value,
            "reasons": list(comparison.reasons),
            "recommended_version": recommended,
            "better_available": comparison.better_available,
        },
        "breaking_change": breaking_change,
        **({"module_system_note": note} if note else {}),
        "latest_compatible_major": latest_compatible_major,
        "engine": {
            "requirement": engine_requirement,
            "context_version": context_version,
            "context_source": engine_context.source.value,
            "compatible": engine_compatibility(engine_requirement, engine_context.versions),
        },
        "package_manager": package_manager,
        "package_manager_version": package_manager_version,
        "rejected_candidates": [{"version": rc.version, "reason": rc.reason} for rc in rejected_up_to_target],
    }
