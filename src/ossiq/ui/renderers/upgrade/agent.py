"""Agent renderer for `ossiq upgrade`: one JSON document per subcommand, the same shape every time."""

from __future__ import annotations

import dataclasses
import json
from collections import Counter
from typing import Any

from ossiq.domain.changelog import RangeChangelog
from ossiq.domain.common import Command, UserInterfaceType
from ossiq.service.agent.schema import AGENT_SCHEMA_VERSION
from ossiq.service.agent.summaries import held_cve_fix_summary
from ossiq.service.upgrade.models import StepPackage, StepStatus, UpgradeSession, UpgradeStep
from ossiq.service.upgrade.view import PackagePreview, StepPreview, UpgradeView
from ossiq.ui.interfaces import AbstractUserInterfaceRenderer


def changelog_payload(changelog: RangeChangelog, *, full: bool = False) -> dict[str, Any]:
    """The flags of a changelog; with *full*, its breaking items and the whole UCS document (inert text) too."""
    payload: dict[str, Any] = {
        "status": changelog.status.value,
        "detail": changelog.detail,
        "risk_level": changelog.risk_level,
        "breaking_change": changelog.breaking_change,
        "security_fix": changelog.security_fix,
        "cve_references": list(changelog.cve_references),
        "migration_guides": [dataclasses.asdict(guide) for guide in changelog.guides],
        "web_url": changelog.web_url,
    }
    if full:
        payload["breaking"] = [
            {"version": i.version, "category": i.category, "text": i.text, "references": list(i.references)}
            for i in changelog.breaking_items
        ]
        payload["source_url"] = changelog.source_url
        payload["markdown"] = changelog.markdown
    return payload


def move_payload(package: StepPackage) -> dict[str, Any]:
    return {
        "name": package.name,
        "is_direct": package.is_direct,
        "is_repair": package.is_repair,
        "is_security": package.is_security,
        "needs_ack": package.needs_ack,
        "crosses_major": package.crosses_major,
        "requires_constraint_widening": package.widens_constraint,
        "from": package.current,
        "to": package.target,
        "range_changes": [{"from": change.declared, "to": change.written} for change in package.range_changes],
    }


def package_payload(item: PackagePreview) -> dict[str, Any]:
    """A move plus what the next decision needs; the rest is `ossiq status` and `upgrade changelog`."""
    payload = move_payload(item.package)
    if item.record is None:
        return payload
    payload["cves"] = [cve.id for cve in item.record.cve]
    if item.package.is_direct:
        context = item.update_context
        # Same guard as the console's "What changes" block; null here reads as it does for a clean target.
        if context and "error" not in context:
            payload["breaking_change"] = context["breaking_change"]
            payload["engine_compatible"] = context["engine"]["compatible"]
        else:
            payload["breaking_change"] = payload["engine_compatible"] = None
        payload["changelog"] = changelog_payload(item.changelog) if item.changelog else None
    elif item.changelog:
        payload["changelog"] = changelog_payload(item.changelog)
    return payload


def step_payload(step: UpgradeStep, preview: StepPreview | None) -> dict[str, Any]:
    if preview:
        packages = [package_payload(item) for item in preview.packages]
    else:
        packages = [move_payload(package) for package in step.packages]
    payload: dict[str, Any] = {
        "step": step.number,
        "status": step.status.value,
        "packages": packages,
        "last_test": dataclasses.asdict(step.last_run) if step.last_run else None,
    }
    if step.note:
        payload["note"] = step.note
    if step.removes_overrides:
        payload["removes_overrides"] = list(step.removes_overrides)
    return payload


def session_payload(session: UpgradeSession, step: UpgradeStep | None) -> dict[str, Any]:
    counts = Counter(s.status for s in session.steps)
    return {
        "id": session.session_id,
        "step": step.number if step else None,
        "total_steps": len(session.steps),
        "completed": counts[StepStatus.COMPLETED],
        "skipped": counts[StepStatus.SKIPPED],
        "pending": len(session.steps) - counts[StepStatus.COMPLETED] - counts[StepStatus.SKIPPED],
        "test_command": session.test_command,
        "baseline_exit_code": session.baseline.exit_code if session.baseline else None,
    }


def view_payload(view: UpgradeView) -> dict[str, Any]:
    return {
        "schema_version": AGENT_SCHEMA_VERSION,
        "outcome": view.outcome.value,
        "needs_attention": view.attention,
        "message": view.message,
        "session": session_payload(view.session, view.step) if view.session else None,
        # Null, not empty: an empty list would read as "no steps left". `session.pending` counts them.
        "steps": [step_payload(step, None) for step in view.session.steps]
        if view.session and view.lists_steps
        else None,
        "step": step_payload(view.step, view.preview) if view.step else None,
        "changelogs": [
            {"name": package.name, "from": package.current, "to": package.target, **changelog_payload(c, full=True)}
            for package, c in view.changelogs
        ],
        "commands": list(view.commands),
        "held_cve_fixes": [
            held_cve_fix_summary(fix, view.plan.project_path, view.plan.strategy) for fix in view.plan.held_cve_fixes
        ]
        if view.plan
        else [],
        "holds": [{"package": hold.package, "reason": hold.reason} for hold in view.plan.held_by_config]
        if view.plan
        else [],
        "pinned_tags": [
            {"package": name, "from": change.declared, "to": change.written}
            for name, changes in view.plan.pinned_tags.items()
            for change in changes
        ]
        if view.plan
        else [],
        "open_cves": [dataclasses.asdict(cve) for cve in view.plan.open_cves] if view.plan else [],
    }


class AgentUpgradeRenderer(AbstractUserInterfaceRenderer):
    """Render an `UpgradeView` as JSON on stdout, for an LLM agent or a script."""

    command = Command.UPGRADE
    user_interface_type = UserInterfaceType.AGENT

    @staticmethod
    def supports(command: Command, user_interface_type: UserInterfaceType) -> bool:
        return command == Command.UPGRADE and user_interface_type == UserInterfaceType.AGENT

    def render(self, data: UpgradeView, **kwargs: Any) -> None:
        print(json.dumps(view_payload(data), indent=2))
