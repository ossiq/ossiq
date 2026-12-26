"""The per-package and per-scan summaries an agent decision is assembled from."""

from typing import Any

from ossiq.domain.cve import CVE
from ossiq.domain.diagnostics import DataCompleteness, SignalCoverage
from ossiq.domain.holds import CutoffHeldFix
from ossiq.domain.project import UnresolvedPeer
from ossiq.domain.update_plan import PeerRepair, TransitiveImpact
from ossiq.service.project.cutoff_fixes import exemption_command
from ossiq.service.project.models import ScanRecord, ScanResult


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
