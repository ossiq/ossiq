"""The upgrade state machine, driven on real files with a fake package manager and real shell test commands."""

from __future__ import annotations

import dataclasses
from typing import Any, cast

import pytest

from ossiq.domain.exceptions import PackageManagerExecutionError, UpgradeSessionError
from ossiq.domain.update_plan import ConfigHold, PeerRepair
from ossiq.service.upgrade import describe, engine, opening, store
from ossiq.service.upgrade.env import UpgradeEnv
from ossiq.service.upgrade.models import StepStatus
from ossiq.service.upgrade.view import Outcome
from ossiq.settings import Settings
from ossiq.sources.project_config import load_upgrade_config
from tests.service.upgrade.helpers import BREAKS_ON_UPGRADE, FIXABLE, Project, current, env_for, options, start


def test_applying_the_override_step_drops_only_the_overrides(project: Project) -> None:
    project.unneeded = ("ms@2.1.2",)
    start(project, test_command="true")

    view = engine.apply(env_for(project), str(project.root))

    assert current(view) == (1, StepStatus.AWAITING_REVIEW)
    assert project.manager.dropped == ["ms@2.1.2"]
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}


def test_a_package_step_never_drops_overrides(project: Project) -> None:
    project.unneeded = ("ms@2.1.2",)
    start(project)
    engine.skip(env_for(project), str(project.root))

    engine.apply(env_for(project), str(project.root))

    assert project.installed() == {"vite": "2.0.0", "zod": "1.0.0"}
    assert project.manager.dropped == []


def test_an_override_step_whose_overrides_are_gone_is_skipped(project: Project) -> None:
    project.unneeded = ("ms@2.1.2",)
    start(project)
    project.unneeded = ()

    view = engine.status(env_for(project), str(project.root))

    assert current(view) == (2, StepStatus.PENDING)
    assert "Step 1 is no longer recommended" in (view.message or "")


def test_apply_installs_the_step_and_keeps_it_when_tests_pass(project: Project) -> None:
    start(project, test_command="true")
    lines: list[str] = []

    view = engine.apply(dataclasses.replace(env_for(project), on_line=lines.append), str(project.root))

    assert lines == ["Installing...", "$ true"]
    assert current(view) == (1, StepStatus.AWAITING_REVIEW)
    assert project.installed() == {"vite": "2.0.0", "zod": "1.0.0"}
    assert not view.attention
    assert "continue" in view.commands


def test_continue_completes_the_step_and_previews_the_next(project: Project) -> None:
    start(project, test_command="true")
    engine.apply(env_for(project), str(project.root))

    view = engine.accept(env_for(project), str(project.root))

    assert current(view) == (2, StepStatus.PENDING)
    assert [p.name for p in cast(Any, view.step).packages] == ["zod"]


def test_continue_on_a_pending_step_shows_it_and_installs_nothing(project: Project) -> None:
    start(project)

    view = engine.accept(env_for(project), str(project.root))

    assert current(view) == (1, StepStatus.PENDING)
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}


def test_the_last_continue_keeps_the_session_open_for_finish_or_abort(project: Project) -> None:
    start(project, limit=1)
    engine.apply(env_for(project), str(project.root))

    view = engine.accept(env_for(project), str(project.root))

    assert view.outcome is Outcome.COMPLETED
    assert view.commands == ("finish", "abort")
    assert store.exists(project.root)
    assert engine.status(env_for(project), str(project.root)).outcome is Outcome.COMPLETED

    assert engine.finish(env_for(project), str(project.root)).outcome is Outcome.FINISHED
    assert not store.exists(project.root)


def test_failing_tests_need_attention_and_block_continue(project: Project) -> None:
    start(project, test_command=BREAKS_ON_UPGRADE)

    view = engine.apply(env_for(project), str(project.root))

    assert current(view) == (1, StepStatus.AWAITING_REFACTOR)
    assert view.attention
    assert "continue" not in view.commands
    refused = engine.accept(env_for(project), str(project.root))
    assert refused.attention and current(refused) == (1, StepStatus.AWAITING_REFACTOR)


def test_tests_can_be_rerun_until_they_pass(project: Project) -> None:
    start(project, test_command=FIXABLE)
    engine.apply(env_for(project), str(project.root))

    (project.root / "fixed").write_text("")
    view = engine.run_tests(env_for(project), str(project.root))

    assert current(view) == (1, StepStatus.AWAITING_REVIEW)
    assert cast(Any, view.step).last_run.exit_code == 0


def test_rollback_restores_the_files_and_shows_the_same_step_again(project: Project) -> None:
    start(project, test_command=BREAKS_ON_UPGRADE)
    engine.apply(env_for(project), str(project.root))

    view = engine.rollback(env_for(project), str(project.root))

    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
    assert project.manager.synced == 1
    assert current(view) == (1, StepStatus.PENDING)
    assert "working tree" in (view.message or "")


def test_skip_rolls_an_applied_step_back_and_moves_on(project: Project) -> None:
    start(project, test_command=BREAKS_ON_UPGRADE)
    engine.apply(env_for(project), str(project.root))

    view = engine.skip(env_for(project), str(project.root), "breaks the build")

    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
    assert current(view) == (2, StepStatus.PENDING)
    assert cast(Any, view.session).steps[0].note == "breaks the build"


def test_skip_a_pending_step_touches_no_file(project: Project) -> None:
    start(project)

    view = engine.skip(env_for(project), str(project.root))

    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
    assert project.manager.synced == 0
    assert current(view) == (2, StepStatus.PENDING)


def test_skip_with_hold_writes_the_package_into_the_config(project: Project) -> None:
    start(project)

    view = engine.skip(env_for(project), str(project.root), "breaks the build", hold=True)

    assert load_upgrade_config(project.root).holds == (ConfigHold("vite", "breaks the build"),)
    assert "vite is now held" in (view.message or "")


def test_skip_with_hold_needs_a_reason_and_a_package(project: Project) -> None:
    project.unneeded = ("ms@2.1.2",)
    start(project)

    with pytest.raises(UpgradeSessionError):
        engine.skip(env_for(project), str(project.root), hold=True)
    with pytest.raises(UpgradeSessionError):  # the first step only drops an override
        engine.skip(env_for(project), str(project.root), "x", hold=True)

    assert load_upgrade_config(project.root).holds == ()


def test_a_refused_install_restores_the_files_and_leaves_the_step_pending(project: Project) -> None:
    start(project)
    project.manager.refuse = True

    view = engine.apply(env_for(project), str(project.root))

    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
    assert current(view) == (1, StepStatus.PENDING)
    assert view.attention and "refused" in (view.message or "")


def test_apply_will_not_install_a_version_the_user_has_not_seen(project: Project) -> None:
    start(project)
    project.targets["vite"] = "2.1.0"

    view = engine.apply(env_for(project), str(project.root))

    assert project.installed()["vite"] == "1.0.0"
    assert view.attention
    assert cast(Any, view.step).packages[0].target == "2.1.0"


def test_a_step_that_is_no_longer_recommended_is_skipped(project: Project) -> None:
    start(project)
    project.targets["vite"] = "1.0.0"

    view = engine.status(env_for(project), str(project.root))

    assert current(view) == (2, StepStatus.PENDING)
    assert "no longer recommended" in (view.message or "")


def test_a_move_the_plan_now_ties_to_the_step_joins_it_and_its_own_step_skips(project: Project) -> None:
    start(project)
    project.together = [("vite@1.0.0", "zod@1.0.0")]

    view = engine.apply(env_for(project), str(project.root))

    assert view.attention
    assert [p.name for p in cast(Any, view.step).packages] == ["vite", "zod"]
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}

    engine.apply(env_for(project), str(project.root))
    assert project.installed() == {"vite": "2.0.0", "zod": "2.0.0"}

    view = engine.accept(env_for(project), str(project.root))
    assert view.outcome is Outcome.COMPLETED


def test_apply_needs_a_pending_step(project: Project) -> None:
    start(project)
    engine.apply(env_for(project), str(project.root))

    with pytest.raises(UpgradeSessionError, match="PENDING"):
        engine.apply(env_for(project), str(project.root))


def test_finish_keeps_the_applied_step_and_ends_the_session(project: Project) -> None:
    start(project, test_command="true")
    engine.apply(env_for(project), str(project.root))

    view = engine.finish(env_for(project), str(project.root))

    assert view.outcome is Outcome.FINISHED
    assert project.installed()["vite"] == "2.0.0"
    assert not (project.root / ".ossiq").exists()


def test_finish_refuses_while_the_tests_fail(project: Project) -> None:
    start(project, test_command=BREAKS_ON_UPGRADE)
    engine.apply(env_for(project), str(project.root))

    view = engine.finish(env_for(project), str(project.root))

    assert view.attention and store.exists(project.root)


def test_abort_restores_what_start_saw_and_syncs_the_environment(project: Project) -> None:
    start(project, test_command="true")
    engine.apply(env_for(project), str(project.root))
    engine.accept(env_for(project), str(project.root))
    engine.apply(env_for(project), str(project.root))

    view = engine.abort(env_for(project), str(project.root))

    assert view.outcome is Outcome.ABORTED
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
    assert project.manager.synced == 1
    assert not (project.root / ".ossiq").exists()


def test_abort_before_anything_was_applied_does_not_reinstall(project: Project) -> None:
    start(project)

    engine.abort(env_for(project), str(project.root))

    assert project.manager.synced == 0


def test_status_survives_a_new_process(project: Project) -> None:
    start(project, test_command=BREAKS_ON_UPGRADE)
    engine.apply(env_for(project), str(project.root))

    view = engine.status(env_for(project), str(project.root))

    assert current(view) == (1, StepStatus.AWAITING_REFACTOR)
    assert "test" in view.commands


def test_a_step_keeps_crosses_major_through_a_re_plan_and_only_plan_and_status_list_the_queue(
    project: Project,
) -> None:
    started = start(project)
    assert started.step is not None and not started.lists_steps
    assert all(p.crosses_major for p in started.step.packages)

    shown = engine.status(env_for(project), str(project.root))

    # `status` re-plans through sync_step, which rebuilds each package: the flag must come out of that too.
    assert shown.lists_steps and shown.step is not None
    assert all(p.crosses_major for p in shown.step.packages)
    assert opening.plan(env_for(project), options(project)).lists_steps


def test_changelog_fetches_the_range_of_each_direct_package_of_the_step(project: Project) -> None:
    from ossiq.domain.changelog import ChangelogStatus, RangeChangelog

    asked: list[tuple[str, str, str, str]] = []

    def fetch(ecosystem: str, package: Any) -> RangeChangelog:
        asked.append((ecosystem, package.registry_name, package.current, package.target))
        return RangeChangelog(ChangelogStatus.OK, "api", "web")

    start(project)
    env = UpgradeEnv(settings=cast(Any, None), plan=project.plan, fetch_changelog=fetch)

    view = engine.changelog(env, str(project.root))

    assert asked == [("npm", "vite", "1.0.0", "2.0.0")]
    assert [package.name for package, _ in view.changelogs] == ["vite"]
    assert view.commands == describe.PENDING_COMMANDS


def test_changelog_without_a_fetcher_shows_nothing_rather_than_failing(project: Project) -> None:
    start(project)

    assert engine.changelog(env_for(project), str(project.root)).changelogs == ()


def test_web_links_name_the_page_for_each_direct_package_without_fetching(project: Project) -> None:
    start(project)

    ((package, url),) = engine.web_links(Settings(), str(project.root))

    assert package.name == "vite"
    assert url == "https://changelogiq.dev/?ecosystem=npm&package=vite&from=1.0.0&to=2.0.0"


def test_a_peer_repair_is_a_step_that_installs_only_when_its_turn_comes(project: Project) -> None:
    project.repairs = [PeerRepair("peer", "~1.2.0", False, ("vite",))]

    view = start(project, test_command="true")

    assert [[p.name for p in s.packages] for s in cast(Any, view.session).steps] == [["vite"], ["peer"], ["zod"]]
    engine.apply(env_for(project), str(project.root))
    assert "peer" not in project.installed()

    engine.accept(env_for(project), str(project.root))
    engine.apply(env_for(project), str(project.root))
    assert project.installed()["peer"] == "~1.2.0"


def test_a_repair_with_a_new_range_is_shown_again_and_one_the_plan_dropped_is_skipped(project: Project) -> None:
    project.repairs = [PeerRepair("peer", "~1.2.0", False, ("vite",))]
    start(project, test_command="true")
    engine.apply(env_for(project), str(project.root))
    engine.accept(env_for(project), str(project.root))

    project.repairs = [PeerRepair("peer", "~1.3.0", False, ("vite",))]
    view = engine.apply(env_for(project), str(project.root))

    assert view.attention and "peer" not in project.installed()
    assert cast(Any, view.step).packages[0].target == "~1.3.0"

    project.repairs = []
    view = engine.status(env_for(project), str(project.root))

    assert current(view) == (3, StepStatus.PENDING)
    assert "no longer recommended" in (view.message or "")


def test_abort_after_every_step_is_done_puts_back_what_start_saw(project: Project) -> None:
    start(project, test_command="true")
    for _ in range(2):
        engine.apply(env_for(project), str(project.root))
        engine.accept(env_for(project), str(project.root))

    view = engine.abort(env_for(project), str(project.root))

    assert view.outcome is Outcome.ABORTED
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
    assert project.manager.synced == 1
    assert not store.exists(project.root)


def test_a_changed_flag_on_a_move_is_not_a_new_version_to_review(project: Project) -> None:
    start(project)
    session = store.load(project.root)
    stale = dataclasses.replace(session.steps[0].packages[0], is_security=True, needs_ack=True)
    store.save(project.root, session.with_step(dataclasses.replace(session.steps[0], packages=(stale,))))

    view = engine.apply(env_for(project), str(project.root))

    assert project.installed()["vite"] == "2.0.0" and not view.attention


def keep_off_public_services(project: Project, shared: str = "[]") -> None:
    (project.root / ".ossiq.yaml").write_text(
        f"version: 1\nregistries:\n  private-packages: [vite]\n  share-private-names-with: {shared}\n"
    )


def test_changelog_never_asks_about_a_private_package(project: Project) -> None:
    asked: list[str] = []

    def fetch(ecosystem: str, package: Any) -> Any:
        asked.append(package.registry_name)

    keep_off_public_services(project)
    start(project)

    view = engine.changelog(
        UpgradeEnv(settings=Settings(), plan=project.plan, fetch_changelog=fetch), str(project.root)
    )

    assert asked == []
    assert view.changelogs == ()


def test_changelog_asks_about_a_private_package_the_project_shares_with_changelog_iq(project: Project) -> None:
    asked: list[str] = []

    def fetch(ecosystem: str, package: Any) -> Any:
        asked.append(package.registry_name)

    keep_off_public_services(project, "[changelog-iq]")
    start(project)

    engine.changelog(UpgradeEnv(settings=Settings(), plan=project.plan, fetch_changelog=fetch), str(project.root))

    assert asked == ["vite"]


def test_web_links_leave_out_a_private_package(project: Project) -> None:
    keep_off_public_services(project)
    start(project)

    assert engine.web_links(Settings(), str(project.root)) == ()


@pytest.mark.parametrize("fails", ["sync", "scan"])
def test_a_rollback_that_failed_half_way_can_run_again(project: Project, fails: str) -> None:
    """Restoring from a snapshot that is gone would delete the manifest: a file it lacks did not exist."""
    start(project, test_command=BREAKS_ON_UPGRADE)
    engine.apply(env_for(project), str(project.root))

    def no_scan(_: Any) -> Any:
        raise PackageManagerExecutionError("no network")

    broken = env_for(project) if fails == "sync" else UpgradeEnv(settings=cast(Any, None), plan=no_scan)
    project.manager.sync_fails = fails == "sync"
    with pytest.raises(PackageManagerExecutionError):
        engine.rollback(broken, str(project.root))
    project.manager.sync_fails = False

    assert current(engine.rollback(env_for(project), str(project.root))) == (1, StepStatus.PENDING)
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}


def interrupt_apply(project: Project, monkeypatch: pytest.MonkeyPatch, during: str) -> None:
    """Start a session and press Ctrl-C while its first step installs, or while its tests run."""

    def stop(*args: Any, **kwargs: Any) -> Any:
        raise KeyboardInterrupt

    real = project.manager.execute_update

    def half_install(plan: Any) -> None:
        real(plan)
        stop()

    start(project, test_command="true")
    with monkeypatch.context() as patched:
        if during == "install":
            patched.setattr(project.manager, "execute_update", half_install)
        else:
            patched.setattr(engine, "run_command", stop)
        with pytest.raises(KeyboardInterrupt):
            engine.apply(env_for(project), str(project.root))
    assert project.installed()["vite"] == "2.0.0"


@pytest.mark.parametrize(
    ("during", "status", "commands"),
    [
        ("install", "INTERRUPTED", ("rollback", "skip", "abort")),
        ("tests", "AWAITING_TEST", ("test", "rollback", "skip", "abort")),
    ],
)
def test_an_interrupted_step_stays_open_and_cannot_be_kept(
    project: Project, monkeypatch: pytest.MonkeyPatch, during: str, status: str, commands: tuple[str, ...]
) -> None:
    """Its packages already moved, so a fresh plan has nothing left for it: that must not read as skipped."""
    interrupt_apply(project, monkeypatch, during)

    shown = engine.status(env_for(project), str(project.root))
    assert current(shown) == (1, status)
    assert shown.commands == commands and shown.message

    for keep in (engine.accept, engine.finish):
        refused = keep(env_for(project), str(project.root))
        assert refused.attention and refused.message == shown.message
        assert current(refused) == (1, status)
    assert store.exists(project.root)


def test_a_step_interrupted_in_its_tests_is_kept_once_they_pass(
    project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    interrupt_apply(project, monkeypatch, "tests")

    assert current(engine.run_tests(env_for(project), str(project.root))) == (1, StepStatus.AWAITING_REVIEW)
    assert current(engine.accept(env_for(project), str(project.root))) == (2, StepStatus.PENDING)
    assert project.installed() == {"vite": "2.0.0", "zod": "1.0.0"}


def test_a_step_interrupted_in_its_install_cannot_be_tested_only_undone(
    project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tests that pass on a half-finished install prove nothing about the step."""
    interrupt_apply(project, monkeypatch, "install")

    with pytest.raises(UpgradeSessionError, match="INTERRUPTED"):
        engine.run_tests(env_for(project), str(project.root))

    assert current(engine.rollback(env_for(project), str(project.root))) == (1, StepStatus.PENDING)
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"} and project.manager.synced == 1


@pytest.mark.parametrize("during", ["install", "tests"])
def test_skipping_an_interrupted_step_puts_it_back(
    project: Project, monkeypatch: pytest.MonkeyPatch, during: str
) -> None:
    interrupt_apply(project, monkeypatch, during)

    view = engine.skip(env_for(project), str(project.root))

    assert current(view) == (2, StepStatus.PENDING)
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"} and project.manager.synced == 1


def test_a_rollback_that_failed_half_way_cannot_be_kept(project: Project) -> None:
    """The files are back but the packages may not be: `continue` would count an undone step as done."""
    start(project, test_command="true")
    engine.apply(env_for(project), str(project.root))
    project.manager.sync_fails = True
    with pytest.raises(PackageManagerExecutionError):
        engine.rollback(env_for(project), str(project.root))

    view = engine.accept(env_for(project), str(project.root))

    assert view.attention and current(view) == (1, "INTERRUPTED")
