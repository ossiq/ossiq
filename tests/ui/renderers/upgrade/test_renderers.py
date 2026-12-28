"""The upgrade renderers: the agent JSON shape every subcommand shares, and the console reading of a step."""

from __future__ import annotations

import dataclasses
import json
import os
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast

from ossiq.domain.changelog import ChangelogItem, ChangelogStatus, MigrationGuide, RangeChangelog
from ossiq.domain.common import Command, ConstraintType, UserInterfaceType
from ossiq.domain.holds import CutoffHeldFix
from ossiq.domain.strategy import UpdateStrategy
from ossiq.domain.update_plan import ConfigHold, RangeChange, UpdateEntry, UpdatePlan
from ossiq.service.update.models import PlanOptions
from ossiq.service.upgrade.models import CommandRun, StepPackage, StepStatus, UpgradeSession, UpgradeStep
from ossiq.service.upgrade.view import Outcome, PackagePreview, StepPreview, UpgradeView
from ossiq.settings import Settings
from ossiq.ui.registry import get_renderer
from ossiq.ui.renderers.upgrade.agent import move_payload
from ossiq.ui.renderers.upgrade.console import ConsoleUpgradeRenderer, without_front_matter

CHANGELOG = RangeChangelog(
    status=ChangelogStatus.OK,
    source_url="https://api.changelogiq.dev/v1/npm/packages/zod/changelog?from=1.0.0&to=2.0.0",
    web_url="https://changelogiq.dev/?ecosystem=npm&package=zod&from=1.0.0&to=2.0.0",
    risk_level="HIGH",
    breaking_change=True,
    security_fix=True,
    cve_references=("CVE-2024-1",),
    items=(ChangelogItem("2.0.0", "Removed", "Remove the shim", True, ("https://github.com/o/r/issues/1",)),),
    guides=(MigrationGuide("2.0.0", "Upgrading", "https://example.com/up"),),
    markdown="---\nrisk_level: HIGH\n---\n\n# Changelog\n",
)


def package(name: str, *, direct: bool = True) -> StepPackage:
    return StepPackage(f"{name}@1.0.0", name, name, direct, "1.0.0", "2.0.0")


def session(*steps: UpgradeStep, test_command: str | None = "npm test") -> UpgradeSession:
    return UpgradeSession(
        session_id="seq_1",
        created_at="2026-11-07T00:00:00Z",
        package_manager="npm",
        registry="npm",
        options=PlanOptions(project_path="/work/app"),
        test_command=test_command,
        snapshot_files=("package.json",),
        steps=steps,
        baseline=CommandRun(0, "t", ""),
    )


def held_plan() -> UpdatePlan:
    held = UpdateEntry(
        package_name="@vue/reactivity",
        current_version="3.5.30",
        recommended_version="3.5.38",
        is_direct=False,
        reason=None,
        constraint_type=ConstraintType.DECLARED,
    )
    return UpdatePlan(
        project_name="app",
        project_path="/work/app",
        registry_type="NPM",
        package_manager_name="npm",
        direct_entries=[],
        transitive_entries=[],
        held_for_cooldown=[held],
        cooldown_period=7,
        available_at_higher_tier={UpdateStrategy.LATEST: 2},
    )


def planned_view(*steps: UpgradeStep, plan: UpdatePlan | None = None) -> UpgradeView:
    return UpgradeView(Outcome.PLANNED, session(*steps), None, plan=plan, lists_steps=True)


def marked_steps() -> tuple[UpgradeStep, ...]:
    return (
        UpgradeStep(1, StepStatus.PENDING, (dataclasses.replace(package("lodash"), is_security=True),)),
        UpgradeStep(2, StepStatus.PENDING, (dataclasses.replace(package("uuid"), needs_ack=True),)),
        UpgradeStep(
            3,
            StepStatus.PENDING,
            (StepPackage("peer-repair:peer", "peer", "peer", False, "", "~1.2.0", is_repair=True),),
        ),
    )


def pending_view(**kwargs: Any) -> UpgradeView:
    step = UpgradeStep(1, StepStatus.PENDING, (package("zod"), package("helper", direct=False)))
    preview = StepPreview(
        packages=(
            PackagePreview(step.packages[0], None, None, None, CHANGELOG),
            PackagePreview(step.packages[1], None, None, None),
        ),
        engine_context=cast(Any, None),
    )
    return UpgradeView(
        Outcome.IN_PROGRESS,
        session(step, UpgradeStep(2, StepStatus.PENDING, (package("vite"),))),
        step,
        preview=preview,
        commands=("changelog", "apply", "skip"),
        **kwargs,
    )


def render_agent(view: UpgradeView, capsys) -> dict[str, Any]:
    get_renderer(Command.UPGRADE, UserInterfaceType.AGENT, Settings()).render(data=view)
    return json.loads(capsys.readouterr().out)


def test_agent_output_has_the_same_top_level_keys_in_every_state(capsys) -> None:
    states = [
        pending_view(),
        UpgradeView(Outcome.ABORTED, None, None, message="gone"),
        UpgradeView(Outcome.NOTHING_TO_DO, None, None),
        planned_view(*marked_steps()),
    ]

    shapes = {tuple(render_agent(view, capsys)) for view in states}

    assert shapes == {
        (
            "schema_version",
            "outcome",
            "needs_attention",
            "message",
            "session",
            "steps",
            "step",
            "changelogs",
            "commands",
            "held_cve_fixes",
            "holds",
            "pinned_tags",
            "open_cves",
        )
    }


def test_agent_planned_view_lists_every_step_with_its_markers(capsys) -> None:
    payload = render_agent(planned_view(*marked_steps()), capsys)

    assert payload["outcome"] == "PLANNED" and payload["step"] is None and payload["commands"] == []
    assert [(s["step"], s["packages"][0]["name"]) for s in payload["steps"]] == [
        (1, "lodash"),
        (2, "uuid"),
        (3, "peer"),
    ]
    lodash, uuid, peer = (s["packages"][0] for s in payload["steps"])
    assert (lodash["is_security"], uuid["needs_ack"], peer["is_repair"], peer["from"]) == (True, True, True, "")


def test_agent_pending_step_lists_every_package_with_its_move(capsys) -> None:
    payload = render_agent(pending_view(), capsys)

    assert payload["schema_version"] == 1
    # The queue is for `plan` and `status`; an open step already says how many are left.
    assert payload["steps"] is None
    assert payload["session"]["step"] == 1 and payload["session"]["total_steps"] == 2
    assert payload["session"]["pending"] == 2
    assert [(p["name"], p["is_direct"], p["from"], p["to"]) for p in payload["step"]["packages"]] == [
        ("zod", True, "1.0.0", "2.0.0"),
        ("helper", False, "1.0.0", "2.0.0"),
    ]
    assert payload["commands"] == ["changelog", "apply", "skip"]


def test_agent_applied_step_carries_the_last_test_run(capsys) -> None:
    step = UpgradeStep(
        1,
        StepStatus.AWAITING_REFACTOR,
        (package("zod"),),
        last_run=CommandRun(1, "2026-11-07T00:00:01Z", "1 failed"),
    )
    view = UpgradeView(Outcome.IN_PROGRESS, session(step), step, attention=True, message="Tests failed")

    payload = render_agent(view, capsys)

    assert payload["needs_attention"] is True
    assert payload["step"]["status"] == "AWAITING_REFACTOR"
    assert payload["step"]["last_test"] == {"exit_code": 1, "ran_at": "2026-11-07T00:00:01Z", "output_tail": "1 failed"}


def test_agent_changelog_view_carries_the_whole_document(capsys) -> None:
    step = UpgradeStep(1, StepStatus.PENDING, (package("zod"),))
    view = UpgradeView(
        Outcome.IN_PROGRESS, session(step), step, changelogs=((step.packages[0], CHANGELOG),), commands=("apply",)
    )

    (entry,) = render_agent(view, capsys)["changelogs"]

    assert entry["name"] == "zod" and entry["markdown"] == CHANGELOG.markdown
    assert entry["breaking"] == [
        {
            "version": "2.0.0",
            "category": "Removed",
            "text": "Remove the shim",
            "references": ["https://github.com/o/r/issues/1"],
        }
    ]
    assert entry["migration_guides"] == [{"version": "2.0.0", "title": "Upgrading", "url": "https://example.com/up"}]


def previewed_package(item: PackagePreview, capsys) -> dict[str, Any]:
    step = UpgradeStep(1, StepStatus.PENDING, (item.package,))
    preview = StepPreview(packages=(item,), engine_context=cast(Any, None))
    view = UpgradeView(Outcome.IN_PROGRESS, session(step), step, preview=preview, commands=("apply",))
    return render_agent(view, capsys)["step"]["packages"][0]


def test_agent_direct_package_carries_the_decision_fields_and_not_the_blobs(capsys) -> None:
    record = cast(Any, SimpleNamespace(cve=[SimpleNamespace(id="CVE-2024-1")]))
    context = {"breaking_change": "cjs -> esm", "engine": {"compatible": False}}
    move = dataclasses.replace(package("zod"), crosses_major=True, widens_constraint=True)

    item = previewed_package(PackagePreview(move, record, None, context, CHANGELOG), capsys)

    assert (item["crosses_major"], item["requires_constraint_widening"]) == (True, True)
    assert (item["breaking_change"], item["engine_compatible"]) == ("cjs -> esm", False)
    assert item["cves"] == ["CVE-2024-1"]
    assert not {"update", "update_context"} & item.keys()


def test_agent_step_changelog_keeps_the_flags_and_leaves_the_text_to_upgrade_changelog(capsys) -> None:
    record = cast(Any, SimpleNamespace(cve=[]))

    changelog = previewed_package(PackagePreview(package("zod"), record, None, None, CHANGELOG), capsys)["changelog"]

    assert (changelog["risk_level"], changelog["breaking_change"], changelog["security_fix"]) == ("HIGH", True, True)
    assert changelog["migration_guides"] == [
        {"version": "2.0.0", "title": "Upgrading", "url": "https://example.com/up"}
    ]
    assert changelog["web_url"] == CHANGELOG.web_url
    assert not {"breaking", "source_url", "markdown"} & changelog.keys()


def test_agent_package_without_a_usable_context_has_null_verdict_fields(capsys) -> None:
    record = cast(Any, SimpleNamespace(cve=[]))
    context = {"package": "zod", "error": "no recommendation available"}

    item = previewed_package(PackagePreview(package("zod"), record, None, context), capsys)

    assert item["breaking_change"] is None and item["engine_compatible"] is None


def test_agent_transitive_package_carries_its_cves_and_no_verdict_fields(capsys) -> None:
    record = cast(Any, SimpleNamespace(cve=[SimpleNamespace(id="CVE-2024-2")]))

    item = previewed_package(PackagePreview(package("helper", direct=False), record, None, None), capsys)

    assert item["cves"] == ["CVE-2024-2"]
    assert not {"breaking_change", "engine_compatible", "changelog"} & item.keys()


def test_console_shows_the_queue_the_changelog_summary_and_the_next_commands(capsys) -> None:
    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=pending_view(message="Hello"))

    out = capsys.readouterr().out
    assert "step 1 of 2" in out
    assert "zod 1.0.0 → 2.0.0" in out and "vite 1.0.0 → 2.0.0" in out
    assert "moves with it" in out
    assert "risk HIGH" in out and "CVE-2024-1" in out
    assert "Remove the shim" in out
    assert "Migration guide 2.0.0: Upgrading" in out
    assert "ossiq upgrade apply /work/app" in out


def test_console_says_so_when_a_changelog_is_missing(capsys) -> None:
    missing = RangeChangelog(ChangelogStatus.NOT_FOUND, "api", "https://changelogiq.dev/?x", detail="unknown")
    view = pending_view()
    assert view.preview is not None
    first = view.preview.packages[0]
    preview = StepPreview(
        (PackagePreview(first.package, None, None, None, missing), *view.preview.packages[1:]), cast(Any, None)
    )

    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(
        data=UpgradeView(view.outcome, view.session, view.step, preview=preview, commands=view.commands)
    )

    out = capsys.readouterr().out
    assert "Not available (not_found)" in out and "https://changelogiq.dev/?x" in out


def test_console_shows_the_tail_of_a_failing_test_run(capsys) -> None:
    step = UpgradeStep(
        1,
        StepStatus.AWAITING_REFACTOR,
        (package("zod"),),
        last_run=CommandRun(1, "t", "line one\nAssertionError: boom"),
    )
    view = UpgradeView(Outcome.IN_PROGRESS, session(step), step, commands=("test", "rollback"), attention=True)

    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=view)

    out = capsys.readouterr().out
    assert "exited with 1" in out and "AssertionError: boom" in out


def test_the_changelog_pager_keeps_colours_unless_the_user_configured_less(capsys, monkeypatch) -> None:
    view = UpgradeView(Outcome.IN_PROGRESS, None, None, changelogs=((package("zod"), CHANGELOG),))
    renderer = ConsoleUpgradeRenderer(Settings())

    monkeypatch.delenv("LESS", raising=False)
    renderer.render_changelogs(view)
    assert os.environ["LESS"] == "-R"

    monkeypatch.setenv("LESS", "-X")
    renderer.render_changelogs(view)
    assert os.environ["LESS"] == "-X"


def test_the_front_matter_is_left_out_of_the_pager_view() -> None:
    assert without_front_matter("---\nrisk_level: HIGH\n---\n\n# Changelog\n") == "# Changelog\n"
    assert without_front_matter("# Changelog\n") == "# Changelog\n"


def test_console_prints_square_brackets_from_tests_and_changelogs_as_they_are(capsys) -> None:
    """Test output and changelog text are not Rich markup: `[/tmp/x]` must not crash, `[Symbol.iterator]` must show."""
    tricky = RangeChangelog(
        ChangelogStatus.OK,
        "api",
        "web",
        items=(ChangelogItem("2.0.0", "Changed", "Drop [Symbol.iterator] and [/tmp/x] support", True),),
        guides=(MigrationGuide("2.0.0", "Moving [/old] to [new]", "https://example.com/[x]"),),
    )
    step = UpgradeStep(
        1,
        StepStatus.AWAITING_REFACTOR,
        (package("zod"),),
        last_run=CommandRun(1, "t", "FAIL [/tmp/x] in [suite]"),
    )
    renderer = ConsoleUpgradeRenderer(Settings())

    renderer.render(data=UpgradeView(Outcome.IN_PROGRESS, session(step), step, attention=True, message="Bad [/x] news"))
    renderer.render_changelog_summary(tricky)

    out = capsys.readouterr().out
    assert "FAIL [/tmp/x] in [suite]" in out and "Bad [/x] news" in out
    assert "Drop [Symbol.iterator] and [/tmp/x] support" in out
    assert "Moving [/old] to [new]" in out


def test_console_marks_cve_fixes_acknowledgements_and_added_peers(capsys) -> None:
    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=planned_view(*marked_steps()))

    out = capsys.readouterr().out
    assert "lodash 1.0.0 → 2.0.0 CVE" in out
    assert "uuid 1.0.0 → 2.0.0 ⚠" in out
    assert "peer add → ~1.2.0" in out
    assert out.count("widens a declared range or carries a known break") == 1


def widening(name: str, *changes: tuple[str, str], needs_ack: bool = True) -> StepPackage:
    ranges = tuple(RangeChange(declared, written) for declared, written in changes)
    return dataclasses.replace(package(name), needs_ack=needs_ack, range_changes=ranges)


def test_console_lists_the_ranges_marked_moves_rewrite_in_columns(capsys) -> None:
    steps = (
        UpgradeStep(1, StepStatus.PENDING, (widening("appdirs", (">=1.4,<=1.4.3", ">=1.4,<=1.4.4")),)),
        UpgradeStep(2, StepStatus.PENDING, (widening("toml", (">=0.9,<0.10", ">=0.9,<0.11"), ("", "==0.10.2")),)),
        UpgradeStep(3, StepStatus.PENDING, (widening("zod", ("^1.0.0", "^1.1.0"), needs_ack=False),)),
        UpgradeStep(4, StepStatus.COMPLETED, (widening("done", ("^1.0.0", "^2.0.0")),)),
    )

    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=planned_view(*steps))

    out = capsys.readouterr().out
    assert out[out.index("  ⚠ widens") :].splitlines()[1:4] == [
        "    appdirs  >=1.4,<=1.4.3 → >=1.4,<=1.4.4",
        "    toml     >=0.9,<0.10   → >=0.9,<0.11",
        "    toml     any version   → ==0.10.2",
    ]
    assert "^1.1.0" not in out and "^2.0.0" not in out


def test_the_agent_payload_carries_the_ranges_of_every_move() -> None:
    changed = move_payload(widening("zod", ("^1.0.0", "^1.1.0"), needs_ack=False))

    assert changed["range_changes"] == [{"from": "^1.0.0", "to": "^1.1.0"}]
    assert move_payload(package("vite"))["range_changes"] == []


def test_console_leaves_the_legend_out_when_no_step_needs_acknowledging(capsys) -> None:
    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=pending_view())

    assert "widens a declared range" not in capsys.readouterr().out


def test_console_shows_a_planned_view_as_steps_without_state_or_pointer_then_the_holds(capsys) -> None:
    view = planned_view(*marked_steps(), plan=held_plan())

    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=view)

    out = capsys.readouterr().out
    assert "Upgrade: planned" in out
    assert "PENDING" not in out and "▶" not in out
    assert out.index("lodash") < out.index("Held for cooldown")
    assert "7-day" in out and "@vue/reactivity" in out
    assert "2 more updates available under --update-strategy latest." in out


def test_console_shows_the_holds_of_a_plan_that_queues_nothing(capsys) -> None:
    view = UpgradeView(Outcome.NOTHING_TO_DO, None, None, message="Nothing to upgrade at this tier.", plan=held_plan())

    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=view)

    out = capsys.readouterr().out
    assert "Nothing to upgrade at this tier." in out and "Held for cooldown" in out


def test_console_shows_a_started_sessions_holds_once_beside_the_first_step(capsys) -> None:
    view = dataclasses.replace(pending_view(), plan=held_plan())
    renderer = get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings())

    renderer.render(data=view)
    out = capsys.readouterr().out
    renderer.render(data=pending_view())

    assert "Held for cooldown" in out
    assert "Held for cooldown" not in capsys.readouterr().out


def held_fix_plan() -> UpdatePlan:
    fix = CutoffHeldFix(
        package_name="certifi",
        installed_version="2026.7.22",
        version="2026.10.18",
        published_at=datetime(2026, 10, 18, 16, 21, tzinfo=UTC),
        enforced_by="uv exclude-newer",
        exception_setting="[tool.uv] exclude-newer-package",
        cutoff=datetime(2026, 9, 18, tzinfo=UTC),
        fixes=("GHSA-6q48-6c7w-9gw2",),
    )
    return UpdatePlan(
        project_name="app",
        project_path=".",
        registry_type="PYPI",
        package_manager_name="uv",
        direct_entries=[],
        transitive_entries=[],
        strategy=UpdateStrategy.SECURITY,
        held_cve_fixes=[fix],
    )


def test_agent_lists_the_config_holds_with_their_reasons(capsys) -> None:
    plan = dataclasses.replace(held_fix_plan(), held_by_config=[ConfigHold("vite", "breaks the build")])
    view = UpgradeView(Outcome.NOTHING_TO_DO, None, None, message="Nothing to upgrade.", plan=plan)

    assert render_agent(view, capsys)["holds"] == [{"package": "vite", "reason": "breaks the build"}]


def test_console_offers_the_exemption_for_a_cve_fix_the_cutoff_holds(capsys) -> None:
    view = UpgradeView(
        Outcome.NOTHING_TO_DO, None, None, message="Nothing to upgrade at this tier.", plan=held_fix_plan()
    )

    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=view)

    out = capsys.readouterr().out
    assert "CVE fixes past the uv exclude-newer cutoff (2026-09-18 00:00 UTC):" in out
    assert "certifi  2026.7.22 → 2026.10.18  fixes GHSA-6q48-6c7w-9gw2" in out
    assert "[tool.uv] exclude-newer-package" in out  # square brackets survive Rich markup
    # The tier rides along: under `security`, the plain command would also take every drift update.
    assert "ossiq upgrade start --update-strategy security --override certifi==2026.10.18" in out


def test_agent_carries_the_held_fix_with_its_command(capsys) -> None:
    view = UpgradeView(Outcome.NOTHING_TO_DO, None, None, message="Nothing to upgrade.", plan=held_fix_plan())

    (fix,) = render_agent(view, capsys)["held_cve_fixes"]

    assert fix == {
        "package": "certifi",
        "installed": "2026.7.22",
        "fix": "2026.10.18",
        "fixes": ["GHSA-6q48-6c7w-9gw2"],
        "refused_by": "uv exclude-newer",
        "cutoff": "2026-09-18T00:00:00+00:00",
        "exception_setting": "[tool.uv] exclude-newer-package",
        "command": "ossiq upgrade start --update-strategy security --override certifi==2026.10.18",
    }


def override_step(number: int = 1) -> UpgradeStep:
    return UpgradeStep(number, StepStatus.PENDING, (), removes_overrides=("ms@2.1.2", "foo@1.0.0"))


def test_console_names_the_override_step_in_the_queue_and_lists_its_keys(capsys) -> None:
    step = override_step()
    view = UpgradeView(
        Outcome.IN_PROGRESS,
        session(step, UpgradeStep(2, StepStatus.PENDING, (package("zod"),))),
        step,
        preview=StepPreview(packages=(), engine_context=cast(Any, None)),
        commands=("apply", "skip"),
    )

    get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings()).render(data=view)

    out = capsys.readouterr().out
    assert "remove overrides OSS IQ wrote that no installed copy needs (2)" in out
    assert "zod 1.0.0 → 2.0.0" in out
    assert "ms@2.1.2" in out and "foo@1.0.0" in out


def test_agent_override_step_carries_its_keys_and_no_packages(capsys) -> None:
    step = override_step()
    view = UpgradeView(Outcome.IN_PROGRESS, session(step), step, commands=("apply", "skip"))

    payload = render_agent(view, capsys)

    assert payload["step"]["packages"] == []
    assert payload["step"]["removes_overrides"] == ["ms@2.1.2", "foo@1.0.0"]


def test_console_explains_no_longer_recommended_once_when_a_step_carries_it(capsys) -> None:
    steps = tuple(
        UpgradeStep(number, StepStatus.SKIPPED, (package(name),), note="no longer recommended")
        for number, name in ((1, "vite"), (2, "zod"))
    )
    renderer = get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, Settings())

    renderer.render(data=planned_view(*steps))
    marked = capsys.readouterr().out
    renderer.render(data=planned_view(*marked_steps()))

    assert marked.count("nothing left to do") == 1
    assert "nothing left to do" not in capsys.readouterr().out
