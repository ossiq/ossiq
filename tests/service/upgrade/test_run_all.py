"""`upgrade all`'s loop: each step installed and tested, then kept or rolled back, on the fake project."""

from __future__ import annotations

from typing import Any, cast

import pytest

from ossiq.domain.exceptions import UpgradeSessionError
from ossiq.domain.update_plan import PeerRepair
from ossiq.service.upgrade import describe, engine, store
from ossiq.service.upgrade import run_all as loop
from ossiq.service.upgrade.models import StepStatus
from ossiq.service.upgrade.view import Outcome, UpgradeView
from tests.service.upgrade.helpers import BREAKS_ON_UPGRADE, BREAKS_ON_ZOD, Project, env_for, start


def run_all(project: Project, **kwargs: Any) -> UpgradeView:
    return loop.run_all(env_for(project), str(project.root), **kwargs)


def statuses(view: UpgradeView) -> list[StepStatus]:
    return [step.status for step in cast(Any, view.session).steps]


def test_run_all_installs_every_step_and_keeps_those_whose_tests_pass(project: Project) -> None:
    start(project, test_command="true")

    view = run_all(project)

    assert project.installed() == {"vite": "2.0.0", "zod": "2.0.0"}
    assert view.outcome is Outcome.COMPLETED
    assert statuses(view) == [StepStatus.COMPLETED, StepStatus.COMPLETED]
    assert not view.attention
    assert view.commands == describe.END_COMMANDS and view.lists_steps
    assert "2 of 2 steps kept" in (view.message or "")
    assert store.exists(project.root)


def test_a_step_whose_tests_fail_is_rolled_back_and_skipped_and_the_run_goes_on(project: Project) -> None:
    start(project, test_command=BREAKS_ON_UPGRADE)

    view = run_all(project)

    vite, zod = cast(Any, view.session).steps
    assert project.installed() == {"vite": "1.0.0", "zod": "2.0.0"}
    assert (vite.status, zod.status) == (StepStatus.SKIPPED, StepStatus.COMPLETED)
    assert "tests failed (exit 1)" in vite.note and vite.last_run.exit_code == 1
    assert view.attention and "1 skipped" in (view.message or "")
    assert project.manager.synced == 1


def test_a_refused_install_is_skipped_with_the_reason_and_the_run_goes_on(project: Project) -> None:
    start(project)
    project.manager.refuse = True
    project.manager.refusal = "npm install failed (exit 1):\nERESOLVE"

    def mend(step: Any) -> None:
        project.manager.refuse = project.manager.refuse and step.status is not StepStatus.SKIPPED

    view = run_all(project, on_step=mend)

    vite, zod = cast(Any, view.session).steps
    assert project.installed() == {"vite": "1.0.0", "zod": "2.0.0"}
    assert (vite.status, zod.status) == (StepStatus.SKIPPED, StepStatus.COMPLETED)
    assert vite.note == "install refused: npm install failed (exit 1):\nERESOLVE"
    assert view.attention


def test_versions_the_new_plan_changes_are_taken(project: Project) -> None:
    start(project)
    project.targets["vite"] = "2.1.0"

    view = run_all(project)

    assert project.installed()["vite"] == "2.1.0"
    assert cast(Any, view.session).steps[0].packages[0].target == "2.1.0"
    assert not view.attention


def test_a_move_that_was_confirmed_as_a_widening_is_taken_at_the_version_confirmed(project: Project) -> None:
    project.widening = {"vite"}
    start(project)

    view = run_all(project)

    assert project.installed()["vite"] == "2.0.0"
    assert statuses(view) == [StepStatus.COMPLETED, StepStatus.COMPLETED]


@pytest.mark.parametrize("kind", ["widening", "breaking"])
def test_a_widening_or_a_known_break_the_new_plan_adds_skips_the_step(project: Project, kind: str) -> None:
    start(project)
    getattr(project, kind).add("vite")

    view = run_all(project)

    vite, zod = cast(Any, view.session).steps
    assert project.installed() == {"vite": "1.0.0", "zod": "2.0.0"}
    assert vite.status is StepStatus.SKIPPED and "vite → 2.0.0" in vite.note
    assert zod.status is StepStatus.COMPLETED
    assert view.attention


def test_a_confirmed_widening_whose_version_changes_skips_the_step(project: Project) -> None:
    project.widening = {"vite"}
    start(project)
    project.targets["vite"] = "3.0.0"

    view = run_all(project)

    assert project.installed()["vite"] == "1.0.0"
    assert "vite → 3.0.0" in cast(Any, view.session).steps[0].note


def test_run_all_with_no_test_command_keeps_every_step_and_says_nothing_was_tested(project: Project) -> None:
    start(project)

    view = run_all(project)

    assert statuses(view) == [StepStatus.COMPLETED, StepStatus.COMPLETED]
    assert "nothing was checked" in (view.message or "")


def test_run_all_can_end_the_session_itself(project: Project) -> None:
    start(project, test_command=BREAKS_ON_UPGRADE)

    view = run_all(project, end_session=True)

    assert view.outcome is Outcome.FINISHED and view.attention and view.lists_steps
    assert not store.exists(project.root)
    assert project.installed() == {"vite": "1.0.0", "zod": "2.0.0"}


def test_abort_after_run_all_puts_back_what_start_saw(project: Project) -> None:
    start(project, test_command="true")
    run_all(project)

    engine.abort(env_for(project), str(project.root))

    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
    assert project.manager.synced == 1
    assert not store.exists(project.root)


def test_run_all_reports_each_step_as_it_starts_and_as_it_ends(project: Project) -> None:
    start(project)
    seen: list[tuple[int, StepStatus]] = []

    run_all(project, on_step=lambda step: seen.append((step.number, step.status)))

    assert seen == [
        (1, StepStatus.PENDING),
        (1, StepStatus.COMPLETED),
        (2, StepStatus.PENDING),
        (2, StepStatus.COMPLETED),
    ]


def test_run_all_leaves_a_session_the_stepper_can_read_after_every_step(project: Project) -> None:
    start(project, test_command="true")
    states: list[list[StepStatus]] = []

    def watch(step: Any) -> None:
        states.append([s.status for s in store.load(project.root).steps])

    run_all(project, on_step=watch)

    assert states[1] == [StepStatus.COMPLETED, StepStatus.PENDING]
    assert engine.status(env_for(project), str(project.root)).outcome is Outcome.COMPLETED


def test_run_all_refuses_a_session_with_an_applied_step(project: Project) -> None:
    start(project, test_command="true")
    engine.apply(env_for(project), str(project.root))

    with pytest.raises(UpgradeSessionError, match="needs a step that is PENDING"):
        run_all(project)


def test_run_all_installs_a_plan_of_only_peer_repairs(project: Project) -> None:
    project.targets.clear()
    project.repairs = [PeerRepair("peer", "~1.2.0", False, ("vite",))]
    start(project)

    view = run_all(project)

    assert project.installed()["peer"] == "~1.2.0"
    assert statuses(view) == [StepStatus.COMPLETED]


def test_a_rolled_back_step_restores_the_installed_set_saved_just_before_it(
    project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = project.manager
    manager.environment = "env-0"
    real = manager.execute_update

    def install(plan: Any) -> None:
        real(plan)
        manager.environment = f"env-{int(cast(str, manager.environment).split('-')[1]) + 1}"

    monkeypatch.setattr(manager, "execute_update", install)
    start(project, test_command=BREAKS_ON_ZOD)
    assert store.installed_set(project.root, store.START) == "env-0"

    run_all(project)
    assert manager.restored == ["env-1"]

    engine.abort(env_for(project), str(project.root))
    assert manager.restored == ["env-1", "env-0"]


def test_a_step_that_cannot_be_put_back_stops_the_run_and_leaves_the_session(project: Project) -> None:
    start(project)
    project.manager.refuse = True
    project.manager.sync_fails = True

    view = run_all(project, end_session=True)

    assert view.outcome is Outcome.IN_PROGRESS and view.attention
    assert view.commands == describe.INTERRUPTED_COMMANDS  # not `finish`: the packages may not match the files
    assert "stopped at step 1" in (view.message or "") and "npm install failed" in (view.message or "")
    assert statuses(view) == [StepStatus.INTERRUPTED, StepStatus.PENDING]
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}
    assert store.exists(project.root)


def test_a_stopped_run_keeps_the_steps_it_had_finished(project: Project) -> None:
    start(project, test_command=BREAKS_ON_ZOD)
    project.manager.sync_fails = True

    view = run_all(project)

    assert statuses(view) == [StepStatus.COMPLETED, StepStatus.INTERRUPTED]
    assert project.installed() == {"vite": "2.0.0", "zod": "1.0.0"}
    project.manager.sync_fails = False  # whatever kept the environment from syncing is fixed
    assert engine.abort(env_for(project), str(project.root)).outcome is Outcome.ABORTED
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}


def test_abort_after_an_interrupted_install_syncs_the_environment_though_no_step_finished(
    project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    start(project)

    def interrupted(plan: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(project.manager, "execute_update", interrupted)
    with pytest.raises(KeyboardInterrupt):
        run_all(project)
    shown = engine.status(env_for(project), str(project.root))
    assert statuses(shown) == [StepStatus.INTERRUPTED, StepStatus.PENDING]

    engine.abort(env_for(project), str(project.root))

    assert project.manager.synced == 1
    assert not store.exists(project.root)


def test_a_step_an_earlier_step_made_unnecessary_is_skipped_without_needing_attention(project: Project) -> None:
    start(project)

    def zod_moved_with_vite(step: Any) -> None:
        if step.number == 1 and step.status is StepStatus.COMPLETED:
            project.targets["zod"] = "1.0.0"  # the plan no longer recommends a move of zod

    view = run_all(project, on_step=zod_moved_with_vite)

    zod = cast(Any, view.session).steps[1]
    assert (zod.status, zod.note) == (StepStatus.SKIPPED, "no longer recommended")
    assert not view.attention
    assert "1 of 2 steps kept, 1 no longer needed." in (view.message or "")


def test_abort_syncs_again_when_the_first_step_could_not_be_put_back(project: Project) -> None:
    start(project, test_command=BREAKS_ON_UPGRADE)
    project.manager.sync_fails = True
    run_all(project)
    project.manager.sync_fails = False

    engine.abort(env_for(project), str(project.root))

    assert project.manager.synced == 2


def test_a_confirmed_move_that_joins_an_earlier_step_is_taken(project: Project) -> None:
    project.widening = {"zod"}
    start(project)
    project.together = [("vite@1.0.0", "zod@1.0.0")]

    view = run_all(project)

    assert project.installed() == {"vite": "2.0.0", "zod": "2.0.0"}
    assert statuses(view) == [StepStatus.COMPLETED, StepStatus.SKIPPED]
    assert not view.attention
