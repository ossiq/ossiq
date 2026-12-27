"""The update decision: one entry per direct dependency."""

import dataclasses
from typing import Any

from ossiq.domain.common import INACTIVE_STATUSES
from ossiq.domain.runtime import EngineContext
from ossiq.domain.strategy import WIDENING_RUNGS
from ossiq.domain.version import VERSION_DIFF_MAJOR, VERSION_DIFF_MINOR, VERSION_DIFF_PATCH
from ossiq.risk.maintenance import NOT_MAINTAINED
from ossiq.service.agent.schema import AGENT_SCHEMA_VERSION, AgentDecision
from ossiq.service.agent.summaries import (
    cve_summary,
    data_completeness_summary,
    held_cve_fix_summary,
    impact_summary,
    peer_repair_summary,
    peer_summary,
    runtime_context_summary,
    triage_summary,
)
from ossiq.service.package.rules import registry_status_note
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.service.project.next_action import (
    CHECK_FOR_THE_FIX,
    CHECK_RELEASE_NOTES,
    CONSTRAINED_CHECK_NEWER,
    FIND_ALTERNATIVE,
    HELD,
    NEXT_ACTION_PRIORITY,
    UPDATE_IMMEDIATELY,
    engine_mismatch_summary,
    has_writable_upgrade,
    next_action_label,
)
from ossiq.solver.version_matchers import cve_affects_version

NO_ACTION = "no action needed"

BEHIND_DIFFS: frozenset[int] = frozenset({VERSION_DIFF_MAJOR, VERSION_DIFF_MINOR, VERSION_DIFF_PATCH})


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

    if record.cve and label in (None, UPDATE_IMMEDIATELY, CHECK_RELEASE_NOTES, CONSTRAINED_CHECK_NEWER, HELD):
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

    Args:
        record: The dependency to describe.
        engine_context: The runtime versions the scan checked against."""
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
        # Without it an agent reads `to` as a move to make, against what the team committed. It sits
        # beside the recommendation, not in its place, so a CVE on a held package stays visible.
        **({"held": record.held_reason} if record.held_reason else {}),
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
    # Transitive ones included, which no update entry names. Same shape as `upgrade plan --format agent`.
    if scan.holds:
        result["holds"] = [dataclasses.asdict(hold) for hold in scan.holds]
    # An agent never sees the plan's repair steps, so what `apply` would add to the manifest has to
    # ride in the document, as the per-entry `unresolved_peers` it answers do.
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
