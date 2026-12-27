"""The `add` and `check` decisions: whether to install a package."""

from ossiq.domain.common import END_OF_LIFE_STATUSES, RegistryStatus
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.service.agent.schema import AGENT_SCHEMA_VERSION, AgentDecision
from ossiq.service.agent.summaries import cve_summary
from ossiq.service.package.models import PackageDetailResult
from ossiq.service.package.rules import RULE_MALWARE, RULE_NOT_FOUND
from ossiq.solver.version_matchers import cve_affects_version

DO_NOT_INSTALL = "do not install"
INSTALL_WITH_CAUTION = "install with caution"
INSTALL = "install"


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

    held = first.held_reason if first and not detail.is_prospective else None
    if held:
        reasons.append(f"held in .ossiq.yaml: {held}")

    prefer_recommended = bool(recommended and latest and recommended != latest)
    if prefer_recommended:
        reasons.append(f"recommend {recommended} rather than latest {latest}")

    # A "critical" rule (e.g. single-version typosquat risk) is a hard stop.
    if any(warning.severity == "critical" for warning in detail.warnings):
        next_action = DO_NOT_INSTALL
    elif detail.warnings or cves or prefer_recommended or held:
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
    if held:
        result["held"] = held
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
