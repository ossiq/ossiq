from __future__ import annotations

import dataclasses
import json
import subprocess
import sys
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest
import typer
import typer.main
from rich.text import Text
from typer.testing import CliRunner

from ossiq.cli import app
from ossiq.commands.upgrade import (
    ENGINE_CALLS,
    make_env,
    menu_line,
    offer_cve_fix_exemptions,
    run_interactive,
    stdout_to_stderr,
)
from ossiq.domain.exceptions import UpgradeSessionError
from ossiq.domain.holds import CutoffHeldFix
from ossiq.domain.update_plan import UpdatePlan
from ossiq.service.update.models import PlanOptions
from ossiq.service.upgrade import store
from ossiq.service.upgrade.describe import PASSING_COMMANDS
from ossiq.settings import Settings
from tests.service.upgrade.helpers import BREAKS_ON_UPGRADE, env_for, make_project, start

runner = CliRunner()


def test_a_child_process_writes_to_stderr_while_stdout_is_redirected(capfd) -> None:
    with stdout_to_stderr():
        subprocess.run(["echo", "from npm"], check=True)
    print("after")
    sys.stdout.flush()

    captured = capfd.readouterr()
    assert captured.out.strip() == "after"
    assert "from npm" in captured.err


def test_every_subcommand_is_listed() -> None:
    result = runner.invoke(app, ["upgrade", "--help"])

    assert result.exit_code == 0
    for name in (
        "plan",
        "start",
        "all",
        "status",
        "changelog",
        "apply",
        "test",
        "rollback",
        "skip",
        "continue",
        "finish",
        "abort",
    ):
        assert name in result.stdout


def test_a_subcommand_without_a_session_says_how_to_start_one(tmp_path) -> None:
    result = runner.invoke(app, ["upgrade", "test", str(tmp_path)])

    assert result.exit_code == 1
    assert "No upgrade session" in result.output
    assert "ossiq upgrade start" in result.output


def test_abort_without_a_session_fails_the_same_way(tmp_path) -> None:
    result = runner.invoke(app, ["upgrade", "abort", str(tmp_path)])

    assert result.exit_code == 1
    assert "No upgrade session" in result.output


class TestUpgradePlan:
    """`upgrade plan` plans once, checks the overrides, shows the steps and writes nothing."""

    @pytest.fixture
    def project(self, tmp_path, monkeypatch):
        project = make_project(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "ossiq.commands.upgrade.plan_project", lambda settings, options, progress=None: project.plan(options)
        )
        return project

    def test_it_lists_the_steps_and_leaves_the_project_alone(self, project) -> None:
        result = runner.invoke(app, ["upgrade", "plan", str(project.root)])

        assert result.exit_code == 0
        assert "Upgrade: planned" in result.output and "vite 1.0.0 → 2.0.0" in result.output
        assert "zod 1.0.0 → 2.0.0" in result.output
        assert not store.exists(project.root)
        assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}

    def test_package_shows_only_that_step(self, project) -> None:
        result = runner.invoke(app, ["upgrade", "plan", str(project.root), "--package", "zod"])

        assert result.exit_code == 0, result.output
        assert "zod 1.0.0 → 2.0.0" in result.output and "vite 1.0.0 → 2.0.0" not in result.output

    def test_the_agent_format_prints_one_json_document(self, project) -> None:
        result = runner.invoke(app, ["upgrade", "plan", str(project.root), "--format", "agent"])

        payload = json.loads(result.stdout)
        assert result.exit_code == 0 and payload["outcome"] == "PLANNED"
        assert [s["packages"][0]["name"] for s in payload["steps"]] == ["vite", "zod"]

    def test_an_override_for_a_package_outside_the_tree_exits_2(self, project, monkeypatch) -> None:
        def with_unknown(settings, options, progress=None):
            sources, scan, plan = project.plan(options)
            return sources, scan, dataclasses.replace(plan, unknown_override_packages=("no-such-pkg",))

        monkeypatch.setattr("ossiq.commands.upgrade.plan_project", with_unknown)

        result = runner.invoke(app, ["upgrade", "plan", str(project.root), "--override", "no-such-pkg==1.0.0"])

        assert result.exit_code == 2
        assert "no-such-pkg" in result.output

    def test_start_refuses_a_session_in_the_way_before_it_scans(self, project, monkeypatch) -> None:
        start(project)

        def never(settings, options, progress=None):
            raise AssertionError("scanned")

        monkeypatch.setattr("ossiq.commands.upgrade.plan_project", never)

        result = runner.invoke(app, ["upgrade", "start", str(project.root)])

        assert result.exit_code == 1 and "already in progress" in result.output

    def test_start_shows_the_first_step_and_the_session_stays_for_the_next_command(self, project) -> None:
        result = runner.invoke(app, ["upgrade", "start", str(project.root), "--limit", "1"])

        assert result.exit_code == 0
        assert "step 1 of 1" in result.output
        assert store.exists(project.root)


class TestInteractiveMenu:
    """The menu is a loop over the engine calls the subcommands make; it holds no logic of its own."""

    @pytest.fixture
    def project(self, tmp_path, monkeypatch):
        return make_project(tmp_path, monkeypatch)

    @staticmethod
    def answers(monkeypatch, *replies: str) -> list[str]:
        asked: list[str] = []
        queue = list(replies)

        def prompt(text, *args, **kwargs):
            asked.append(text)
            return queue.pop(0)

        monkeypatch.setattr(typer, "prompt", prompt)
        return asked

    def run(self, project, first_view):
        ctx = typer.Context(typer.main.get_command(app), obj=Settings())
        run_interactive(ctx, env_for(project), first_view, str(project.root))

    def test_apply_then_next_walks_a_step_through_and_quit_keeps_the_session(
        self, project, monkeypatch, capsys
    ) -> None:
        view = start(project, test_command="true")
        self.answers(monkeypatch, "a", "n", "q")

        self.run(project, view)

        out = capsys.readouterr().out
        assert project.installed() == {"vite": "2.0.0", "zod": "1.0.0"}
        assert "step 2 of 2" in out
        assert "Session kept" in out
        assert store.exists(project.root)

    def test_a_key_the_state_does_not_offer_is_asked_again(self, project, monkeypatch, capsys) -> None:
        view = start(project)
        asked = self.answers(monkeypatch, "n", "z", "q")

        self.run(project, view)

        assert len(asked) == 3
        assert capsys.readouterr().out.count("Pick one of") == 2

    def test_rollback_after_a_failing_step_returns_to_the_choice(self, project, monkeypatch) -> None:
        view = start(project, test_command=BREAKS_ON_UPGRADE)
        self.answers(monkeypatch, "a", "r", "q")

        self.run(project, view)

        assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}

    def test_abort_asks_first_and_a_no_changes_nothing(self, project, monkeypatch) -> None:
        view = start(project)
        self.answers(monkeypatch, "x", "q")
        monkeypatch.setattr(typer, "confirm", lambda *a, **k: False)

        self.run(project, view)

        assert store.exists(project.root)

    def test_abort_confirmed_ends_the_session(self, project, monkeypatch) -> None:
        view = start(project)
        self.answers(monkeypatch, "x")
        monkeypatch.setattr(typer, "confirm", lambda *a, **k: True)

        self.run(project, view)

        assert not store.exists(project.root)

    def test_skip_keeps_the_reason_it_was_given(self, project, monkeypatch) -> None:
        view = start(project)
        self.answers(monkeypatch, "s", "needs a rewrite", "q")

        self.run(project, view)

        assert store.load(project.root).steps[0].note == "needs a rewrite"

    def test_an_error_is_shown_and_the_menu_goes_on(self, project, monkeypatch, capsys) -> None:
        view = start(project)
        self.answers(monkeypatch, "a", "q")

        def refuse(env, path):
            raise UpgradeSessionError("boom")

        monkeypatch.setitem(ENGINE_CALLS, "apply", refuse)

        self.run(project, view)

        captured = capsys.readouterr()
        assert "boom" in captured.out + captured.err
        assert "Session kept" in captured.out

    def test_after_the_last_step_the_menu_offers_finish_and_abort(self, project, monkeypatch, capsys) -> None:
        view = start(project, limit=1)
        self.answers(monkeypatch, "a", "n", "f")

        self.run(project, view)

        out = capsys.readouterr().out
        assert "f finish   x abort   q quit" in out
        assert not store.exists(project.root)

    def test_the_menu_lists_only_what_the_state_allows(self) -> None:
        pending = menu_line(("changelog", "apply", "skip", "finish", "abort"))
        failing = menu_line(("test", "rollback", "skip", "abort"))

        assert "w web" in pending and "n next step" not in pending
        assert "t test" in failing and "a apply" not in failing and "w web" not in failing
        assert "n next step" in menu_line(PASSING_COMMANDS)


FIX = CutoffHeldFix(
    package_name="certifi",
    installed_version="2026.7.22",
    version="2026.10.18",
    published_at=datetime(2026, 10, 18, 16, 21, tzinfo=UTC),
    enforced_by="uv exclude-newer",
    exception_setting="[tool.uv] exclude-newer-package",
    cutoff=datetime(2026, 9, 18, tzinfo=UTC),
    fixes=("GHSA-6q48-6c7w-9gw2",),
)


def held_fix_planned():
    plan = UpdatePlan(
        project_name="demo",
        project_path=".",
        registry_type="PYPI",
        package_manager_name="uv",
        direct_entries=[],
        transitive_entries=[],
        held_cve_fixes=[FIX],
    )
    return object(), object(), plan


class TestOfferCveFixExemptions:
    """A yes is the user's consent: it becomes an `--override` and the plan is rebuilt from the same scan."""

    def test_a_yes_becomes_an_override_and_re_plans_without_scanning(self, monkeypatch) -> None:
        planned = held_fix_planned()
        replans = []
        monkeypatch.setattr(typer, "confirm", lambda *a, **k: True)
        monkeypatch.setattr(
            "ossiq.commands.upgrade.plan_from_scan",
            lambda sources, scan, options: replans.append((sources, scan, options)) or "re-planned",
        )

        result, options = offer_cve_fix_exemptions(planned, PlanOptions(project_path="."))

        assert result == "re-planned"
        assert options.overrides == (("certifi", "2026.10.18"),)
        assert replans == [(planned[0], planned[1], options)]  # the same sources and scan

    def test_a_no_leaves_the_plan_and_the_options_alone(self, monkeypatch) -> None:
        planned, options = held_fix_planned(), PlanOptions(project_path=".")
        monkeypatch.setattr(typer, "confirm", lambda *a, **k: False)
        monkeypatch.setattr("ossiq.commands.upgrade.plan_from_scan", lambda *a: pytest.fail("re-planned"))

        assert offer_cve_fix_exemptions(planned, options) == (planned, options)

    def test_the_question_names_the_fix_the_cutoff_and_where_the_exception_goes(self, monkeypatch) -> None:
        asked = []
        monkeypatch.setattr(typer, "confirm", lambda text, **k: asked.append((text, k)) or False)

        offer_cve_fix_exemptions(held_fix_planned(), PlanOptions(project_path="."))

        ((text, kwargs),) = asked
        assert "certifi 2026.7.22 has GHSA-6q48-6c7w-9gw2" in text
        assert "2026.10.18, was published after your uv exclude-newer cutoff (2026-09-18 00:00 UTC)" in text
        assert "Exempt only that release in [tool.uv] exclude-newer-package and install it?" in text
        assert kwargs["default"] is False  # lifting the user's own cutoff is never the default


class TestStartOffersExemptions:
    @pytest.fixture
    def project(self, tmp_path, monkeypatch):
        project = make_project(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "ossiq.commands.upgrade.plan_project", lambda settings, options, progress=None: project.plan(options)
        )
        return project

    def offers(self, monkeypatch) -> list:
        calls = []
        monkeypatch.setattr(
            "ossiq.commands.upgrade.offer_cve_fix_exemptions",
            lambda planned, options: calls.append(options) or (planned, options),
        )
        return calls

    def test_a_person_at_a_console_is_asked(self, project, monkeypatch) -> None:
        calls = self.offers(monkeypatch)
        monkeypatch.setattr("ossiq.commands.upgrade.is_interactive", lambda: True)

        runner.invoke(app, ["upgrade", "start", str(project.root), "--limit", "1"])

        assert len(calls) == 1

    def test_a_pipe_is_never_asked(self, project, monkeypatch) -> None:
        calls = self.offers(monkeypatch)
        monkeypatch.setattr("ossiq.commands.upgrade.is_interactive", lambda: False)

        runner.invoke(app, ["upgrade", "start", str(project.root), "--limit", "1"])

        assert calls == []

    def test_an_agent_is_never_asked_even_at_a_terminal(self, project, monkeypatch) -> None:
        calls = self.offers(monkeypatch)
        monkeypatch.setattr("ossiq.commands.upgrade.is_interactive", lambda: True)

        runner.invoke(app, ["upgrade", "start", str(project.root), "--limit", "1", "--format", "agent"])

        assert calls == []


class TestShowProgress:
    """`upgrade` scans after every step, so it draws one spinner line unless --show-progress asks for the step list."""

    @pytest.fixture
    def silent_seen(self, tmp_path, monkeypatch) -> tuple[object, list[bool]]:
        project = make_project(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "ossiq.commands.upgrade.plan_project", lambda settings, options, progress=None: project.plan(options)
        )
        seen: list[bool] = []

        @contextmanager
        def spy(settings):
            seen.append(settings.silent)
            yield None

        monkeypatch.setattr("ossiq.commands.upgrade.show_scan_progress", spy)
        return project, seen

    @pytest.mark.parametrize(
        ("args", "expected"),
        [
            ([], True),
            (["--show-progress"], False),
        ],
    )
    def test_the_spinner_is_the_default_and_the_flag_asks_for_the_step_list(self, silent_seen, args, expected) -> None:
        project, seen = silent_seen

        result = runner.invoke(app, ["upgrade", "plan", str(project.root), *args])

        assert result.exit_code == 0 and seen == [expected]

    def test_show_progress_beats_the_global_silent_flag(self, silent_seen) -> None:
        project, seen = silent_seen

        result = runner.invoke(app, ["--silent", "upgrade", "plan", str(project.root), "--show-progress"])

        assert result.exit_code == 0 and seen == [False]

    def test_a_subcommand_that_never_scans_has_no_such_option(self) -> None:
        result = runner.invoke(app, ["upgrade", "finish", "--show-progress"])

        assert result.exit_code == 2


class TestChangelogSource:
    """An upgrade step reads its changelog from changelog IQ."""

    def test_the_fetcher_asks_changelogiq(self, monkeypatch) -> None:
        asked: list[str] = []
        monkeypatch.setattr(
            "ossiq.service.upgrade.preview.fetch_range_changelog",
            lambda session, ecosystem, package, *rest, **kwargs: asked.append(package),
        )
        env = make_env(Settings(), "agent")
        assert env.fetch_changelog is not None

        env.fetch_changelog("npm", move("zod"))

        assert asked == ["zod"]


def move(name: str):
    from ossiq.service.upgrade.models import StepPackage

    return StepPackage(move_key=name, name=name, registry_name=name, is_direct=True, current="1.0.0", target="2.0.0")


@pytest.mark.parametrize("command", ["start", "plan"])
def test_to_is_offered_on_both_planning_commands(command: str) -> None:
    result = runner.invoke(app, ["upgrade", command, "--help"])

    # Rich colors help under CI (GITHUB_ACTIONS) and splits the option name across ANSI codes.
    assert "--to" in Text.from_ansi(result.output).plain


def test_to_and_package_cannot_be_combined(tmp_path) -> None:
    result = runner.invoke(app, ["upgrade", "start", str(tmp_path), "--to", "vite@^7", "--package", "vite"])

    assert result.exit_code == 2
    assert "cannot be combined" in result.output


class TestUpgradeAll:
    """`upgrade all` asks once, runs every step through the engine's loop, and exits 3 when a step was skipped."""

    @pytest.fixture
    def project(self, tmp_path, monkeypatch):
        project = make_project(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "ossiq.commands.upgrade.plan_project", lambda settings, options, progress=None: project.plan(options)
        )
        return project

    @staticmethod
    def at_terminal(monkeypatch, present: bool = True) -> None:
        monkeypatch.setattr("ossiq.commands.upgrade.is_interactive", lambda: present)

    def run_all(self, project, *args: str, **kwargs):
        return runner.invoke(app, ["upgrade", "all", str(project.root), *args], **kwargs)

    def test_yes_runs_every_step_and_ends_the_session(self, project) -> None:
        result = self.run_all(project, "--yes", "--test-command", "true")

        assert result.exit_code == 0
        assert project.installed() == {"vite": "2.0.0", "zod": "2.0.0"}
        assert not store.exists(project.root)
        assert "2 of 2 steps kept" in result.stdout and "Upgrade: finished" in result.stdout

    def test_the_first_step_runs_on_the_plan_that_was_shown(self, project, monkeypatch) -> None:
        scans = []

        def scan(settings, options, progress=None):
            scans.append(options)
            return project.plan(options)

        monkeypatch.setattr("ossiq.commands.upgrade.plan_project", scan)

        assert self.run_all(project, "--yes").exit_code == 0
        assert len(scans) == 2  # one to start with, one before the second step

    def test_a_skipped_step_exits_3_and_the_rest_still_ran(self, project) -> None:
        result = self.run_all(project, "--yes", "--test-command", BREAKS_ON_UPGRADE)

        assert result.exit_code == 3
        assert project.installed() == {"vite": "1.0.0", "zod": "2.0.0"}
        assert "tests failed (exit 1)" in result.stdout

    @pytest.mark.parametrize(
        "args", [["upgrade", "all", "--verbose"], ["--verbose", "upgrade", "all"]], ids=["after", "global"]
    )
    def test_verbose_shows_the_output_of_a_passing_test_command(self, project, args) -> None:
        result = runner.invoke(app, [*args, str(project.root), "--yes", "--test-command", "echo from-the-test"])

        assert result.exit_code == 0
        assert "    from-the-test" in result.stdout.splitlines()

    def test_verbose_sends_the_test_output_to_stderr_in_the_agent_format(self, project) -> None:
        result = self.run_all(
            project, "--yes", "--verbose", "--format", "agent", "--test-command", "echo from-the-test"
        )

        assert json.loads(result.stdout)["outcome"] == "FINISHED"
        assert "    from-the-test" in result.stderr.splitlines()

    def test_each_step_is_announced_on_stderr_not_stdout(self, project) -> None:
        result = self.run_all(project, "--yes")

        assert "vite 1.0.0 → 2.0.0" in result.stderr and "COMPLETED" in result.stderr
        assert "No test command was set" in result.stdout

    def test_a_refusal_shows_one_line_in_the_summary_and_the_rest_on_stderr(self, project) -> None:
        project.manager.refuse = True
        project.manager.refusal = "npm install failed (exit 1):\nnpm error [ERESOLVE]"

        result = self.run_all(project, "--yes")

        # The console wraps at 80 columns.
        assert "(install refused: npm install failed (exit 1))" in " ".join(result.stdout.split())
        assert "npm error [ERESOLVE]" not in result.stdout and "npm error [ERESOLVE]" in result.stderr

    def test_the_agent_format_prints_one_json_document(self, project) -> None:
        result = self.run_all(project, "--yes", "--format", "agent", "--test-command", BREAKS_ON_UPGRADE)

        payload = json.loads(result.stdout)
        assert result.exit_code == 3 and payload["outcome"] == "FINISHED" and payload["needs_attention"]
        assert [s["status"] for s in payload["steps"]] == ["SKIPPED", "COMPLETED"]
        assert payload["steps"][0]["note"].startswith("tests failed")

    def test_nobody_to_ask_and_no_yes_refuses_before_it_scans(self, project, monkeypatch) -> None:
        self.at_terminal(monkeypatch, present=False)

        def never(settings, options, progress=None):
            raise AssertionError("scanned")

        monkeypatch.setattr("ossiq.commands.upgrade.plan_project", never)

        result = self.run_all(project)

        assert result.exit_code == 1 and "--yes" in result.output
        assert not store.exists(project.root)

    def test_an_agent_at_a_terminal_still_needs_yes(self, project, monkeypatch) -> None:
        self.at_terminal(monkeypatch)

        result = self.run_all(project, "--format", "agent")

        assert result.exit_code == 1 and "--yes" in result.output

    def test_two_yeses_keep_the_run(self, project, monkeypatch) -> None:
        self.at_terminal(monkeypatch)

        result = self.run_all(project, "--test-command", "true", input="y\ny\n")

        assert result.exit_code == 0
        assert project.installed() == {"vite": "2.0.0", "zod": "2.0.0"}
        assert not store.exists(project.root)

    def test_the_first_question_names_a_move_to_acknowledge_and_a_missing_test_command(
        self, project, monkeypatch
    ) -> None:
        self.at_terminal(monkeypatch)
        project.widening = {"vite"}

        result = self.run_all(project, input="n\n")

        assert result.exit_code == 0
        assert "going on agrees to them" in result.stderr and "vite 1.0.0 → 2.0.0" in result.stderr
        assert "vite  <2 → <3" in result.stderr
        assert "nothing will be tested" in result.stderr
        assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
        assert not store.exists(project.root)

    def test_a_no_at_the_end_puts_every_file_back(self, project, monkeypatch) -> None:
        self.at_terminal(monkeypatch)

        result = self.run_all(project, "--test-command", "true", input="y\nn\n")

        assert result.exit_code == 0
        assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
        assert not store.exists(project.root) and "Session aborted" in result.stdout

    def test_keeping_a_run_with_a_skipped_step_still_exits_3(self, project, monkeypatch) -> None:
        self.at_terminal(monkeypatch)

        result = self.run_all(project, "--test-command", BREAKS_ON_UPGRADE, input="y\ny\n")

        assert result.exit_code == 3
        assert project.installed() == {"vite": "1.0.0", "zod": "2.0.0"}

    def test_a_run_that_cannot_put_a_step_back_stops_with_exit_3_and_names_the_way_out(
        self, project, monkeypatch
    ) -> None:
        self.at_terminal(monkeypatch)
        project.manager.refuse = True
        project.manager.sync_fails = True

        result = self.run_all(project, input="y\n")

        assert result.exit_code == 3
        assert "stopped at step 1" in result.stdout and "ossiq upgrade abort" in result.stdout
        assert "Keep what was installed?" not in result.stderr
        assert store.exists(project.root)

    def test_it_refuses_a_session_in_the_way(self, project) -> None:
        start(project)

        result = self.run_all(project, "--yes")

        assert result.exit_code == 1 and "already in progress" in result.output

    def test_nothing_to_upgrade_changes_nothing(self, project) -> None:
        project.targets = project.installed()

        result = self.run_all(project, "--yes")

        assert result.exit_code == 0 and "No updates recommended" in result.stdout
        assert not store.exists(project.root)

    def test_the_limit_and_the_project_file_decide_what_runs(self, project) -> None:
        (project.root / ".ossiq.yaml").write_text("version: 1\nupgrade:\n  test-command: 'true'\n")

        result = self.run_all(project, "--yes", "--limit", "1")

        assert result.exit_code == 0 and project.installed() == {"vite": "2.0.0", "zod": "1.0.0"}
        assert "1 of 1 steps kept" in result.stdout and "No test command" not in result.stdout

    def test_a_session_an_interrupted_run_leaves_is_one_the_stepper_can_end(self, project, monkeypatch) -> None:
        def interrupt_the_first_step(*args, **kwargs):
            raise KeyboardInterrupt

        # The baseline runs in `opening`, so this interrupts only a step's own test run.
        monkeypatch.setattr("ossiq.service.upgrade.run_all.run_command", interrupt_the_first_step)

        self.run_all(project, "--yes", "--test-command", "true")

        assert store.exists(project.root)
        assert project.installed() == {"vite": "2.0.0", "zod": "1.0.0"}
        shown = runner.invoke(app, ["upgrade", "status", str(project.root)])
        assert "AWAITING_TEST" in shown.stdout and "ossiq upgrade test" in shown.stdout
        finished = runner.invoke(app, ["upgrade", "finish", str(project.root)])
        assert finished.exit_code == 3 and store.exists(project.root)
        aborted = runner.invoke(app, ["upgrade", "abort", str(project.root)])
        assert aborted.exit_code == 0 and not store.exists(project.root)
        assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}


class TestDeprecatedAliases:
    """`plan` and `apply` are `upgrade plan` and `upgrade all` under their old names, with a notice on stderr."""

    @pytest.fixture
    def project(self, tmp_path, monkeypatch):
        project = make_project(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "ossiq.commands.upgrade.plan_project", lambda settings, options, progress=None: project.plan(options)
        )
        return project

    def test_plan_is_upgrade_plan_with_a_notice_on_stderr_only(self, project) -> None:
        result = runner.invoke(app, ["plan", str(project.root), "--format", "agent"])

        assert result.exit_code == 0
        assert "`ossiq plan` is deprecated; use `ossiq upgrade plan`" in result.stderr
        assert json.loads(result.stdout)["outcome"] == "PLANNED"
        assert not store.exists(project.root)

    def test_apply_is_upgrade_all_with_a_notice_on_stderr_only(self, project) -> None:
        result = runner.invoke(app, ["apply", str(project.root), "--yes", "--format", "agent"])

        assert result.exit_code == 0
        assert "`ossiq apply` is deprecated; use `ossiq upgrade all`" in result.stderr
        assert json.loads(result.stdout)["outcome"] == "FINISHED"
        assert project.installed() == {"vite": "2.0.0", "zod": "2.0.0"}

    @pytest.mark.parametrize("alias", ["plan", "apply"])
    def test_an_alias_takes_every_option_of_the_command_it_stands_for(self, alias: str) -> None:
        result = runner.invoke(app, [alias, "--help"])

        plain = Text.from_ansi(result.output).plain
        assert f"Deprecated: use `ossiq upgrade {'all' if alias == 'apply' else alias}`" in plain
        for option in ("--to", "--format", "--allow-partial", "--show-progress", "--override", "--pin-all"):
            assert option in plain
        assert ("--yes" in plain) == (alias == "apply")
