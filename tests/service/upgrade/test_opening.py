"""Starting a session, and the steps `plan` and `proposal` show first, on the fake project of `helpers`."""

from __future__ import annotations

import dataclasses
from typing import Any, cast

import pytest

from ossiq.domain.exceptions import UpgradeSessionError
from ossiq.messages import HELP_PLAN_NO_RECOMMENDATIONS, HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER
from ossiq.service.upgrade import describe, engine, opening, store
from ossiq.service.upgrade.env import UpgradeEnv
from ossiq.service.upgrade.models import StepStatus
from ossiq.service.upgrade.view import Outcome
from ossiq.strategy.pyramid import UpdateStrategy
from tests.service.update.helpers import make_cve, make_record
from tests.service.upgrade.helpers import Project, current, env_for, options, start


def test_start_queues_one_step_per_package_and_shows_the_first(project: Project) -> None:
    view = start(project)

    assert view.outcome is Outcome.IN_PROGRESS
    assert view.session is not None
    assert [[p.name for p in s.packages] for s in view.session.steps] == [["vite"], ["zod"]]
    assert current(view) == (1, StepStatus.PENDING)
    assert view.commands == describe.PENDING_COMMANDS
    assert store.exists(project.root)


def test_start_limit_and_package_narrow_the_queue(project: Project) -> None:
    assert len(cast(Any, start(project, limit=1).session).steps) == 1
    store.end(project.root)
    assert [p.name for p in cast(Any, start(project, package="zod").session).steps[0].packages] == ["zod"]


def test_unneeded_overrides_get_a_step_of_their_own_before_any_package(project: Project) -> None:
    project.unneeded = ("ms@2.1.2", "foo@1.0.0")

    view = start(project)

    assert view.session is not None
    steps = view.session.steps
    assert [(s.removes_overrides, [p.name for p in s.packages]) for s in steps] == [
        (("ms@2.1.2", "foo@1.0.0"), []),
        ((), ["vite"]),
        ((), ["zod"]),
    ]
    assert current(view) == (1, StepStatus.PENDING)


def test_the_override_step_counts_toward_the_limit_and_a_package_run_leaves_it_out(project: Project) -> None:
    project.unneeded = ("ms@2.1.2",)

    assert [s.removes_overrides for s in cast(Any, start(project, limit=2).session).steps] == [("ms@2.1.2",), ()]
    store.end(project.root)
    assert [s.removes_overrides for s in cast(Any, start(project, package="zod").session).steps] == [()]


def test_a_project_with_only_unneeded_overrides_still_has_a_session(project: Project) -> None:
    project.targets.clear()
    project.unneeded = ("ms@2.1.2",)

    view = start(project)

    assert view.outcome is Outcome.IN_PROGRESS
    assert cast(Any, view.session).steps[0].removes_overrides == ("ms@2.1.2",)


def test_start_refuses_to_run_over_a_session(project: Project) -> None:
    start(project)

    with pytest.raises(UpgradeSessionError, match="already in progress"):
        start(project)


def test_start_refuses_a_package_manager_without_session_support(project: Project) -> None:
    project.manager.supports_upgrade_session = False

    with pytest.raises(UpgradeSessionError, match="does not support npm"):
        start(project)
    assert not store.exists(project.root)


def test_start_with_nothing_to_upgrade_writes_no_session(project: Project) -> None:
    project.targets = project.installed()

    assert start(project).outcome is Outcome.NOTHING_TO_DO
    assert not store.exists(project.root)


def test_start_refuses_when_the_tests_already_fail(project: Project) -> None:
    with pytest.raises(UpgradeSessionError, match="already fails"):
        start(project, test_command="echo broken && false")
    assert not store.exists(project.root)


def test_start_takes_the_limit_and_test_command_from_the_project_file(project: Project) -> None:
    (project.root / ".git").mkdir()
    (project.root / ".ossiq.yaml").write_text('version: 1\nupgrade:\n  limit: 1\n  test-command: "true"\n')

    view = start(project)

    assert view.session is not None
    assert len(view.session.steps) == 1 and view.session.test_command == "true"


def test_a_flag_beats_the_project_file(project: Project) -> None:
    (project.root / ".git").mkdir()
    (project.root / ".ossiq.yaml").write_text('version: 1\nupgrade:\n  limit: 1\n  test-command: "false"\n')

    view = start(project, limit=2, test_command="true")

    assert view.session is not None
    assert len(view.session.steps) == 2 and view.session.test_command == "true"


def test_plan_lists_every_step_with_the_plan_and_writes_nothing(project: Project) -> None:
    view = opening.plan(env_for(project), options(project))

    assert view.outcome is Outcome.PLANNED
    assert [[p.name for p in s.packages] for s in cast(Any, view.session).steps] == [["vite"], ["zod"]]
    assert view.step is None and view.commands == () and view.plan is not None
    assert not (project.root / ".ossiq").exists()
    assert project.installed() == {"vite": "1.0.0", "zod": "1.0.0"}


def test_plan_ignores_the_project_file_limit_that_start_honours(project: Project) -> None:
    (project.root / ".git").mkdir()
    (project.root / ".ossiq.yaml").write_text("version: 1\nupgrade:\n  limit: 1\n")

    assert len(cast(Any, opening.plan(env_for(project), options(project)).session).steps) == 2
    assert len(cast(Any, start(project).session).steps) == 1


def test_plan_and_start_reuse_a_plan_they_are_given(project: Project) -> None:
    planned = project.plan(options(project))

    def never(_: Any) -> Any:
        raise AssertionError("planned twice")

    env = UpgradeEnv(settings=cast(Any, None), plan=never)
    assert opening.plan(env, options(project), planned=planned).outcome is Outcome.PLANNED
    assert opening.start(env, options(project), planned=planned).outcome is Outcome.IN_PROGRESS


def test_plan_with_nothing_to_move_says_so_and_still_carries_the_plan(project: Project) -> None:
    project.targets = project.installed()

    view = opening.plan(env_for(project), options(project))

    assert (view.outcome, view.message) == (Outcome.NOTHING_TO_DO, HELP_PLAN_NO_RECOMMENDATIONS)
    assert view.plan is not None
    assert not (project.root / ".ossiq").exists()


def test_the_message_for_nothing_to_move_names_a_tier_other_than_the_default(project: Project) -> None:
    project.targets = project.installed()
    project.strategy = UpdateStrategy.SECURITY

    view = opening.plan(env_for(project), options(project))

    assert view.message == HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER.format(tier="security")


def test_plan_refuses_a_package_manager_without_session_support(project: Project) -> None:
    project.manager.supports_upgrade_session = False

    with pytest.raises(UpgradeSessionError, match="does not support npm"):
        opening.plan(env_for(project), options(project))


def test_start_carries_the_plan_for_its_holds_and_a_later_status_does_not(project: Project) -> None:
    assert start(project).plan is not None
    assert engine.status(env_for(project), str(project.root)).plan is None


def test_start_over_a_session_refuses_before_it_scans(project: Project) -> None:
    start(project)

    def never(_: Any) -> Any:
        raise AssertionError("scanned")

    with pytest.raises(UpgradeSessionError, match="already in progress"):
        opening.start(UpgradeEnv(settings=cast(Any, None), plan=never), options(project))


def test_proposal_shows_the_steps_start_would_queue_and_saves_nothing(project: Project) -> None:
    (project.root / ".ossiq.yaml").write_text("version: 1\nupgrade:\n  limit: 1\n  test-command: 'true'\n")

    view = opening.proposal(env_for(project), options(project))

    assert view.outcome is Outcome.PLANNED and view.lists_steps
    assert len(cast(Any, view.session).steps) == 1 and cast(Any, view.session).test_command == "true"
    assert not store.exists(project.root)


def with_open_cves(project: Project) -> None:
    """Give both packages a CVE on the installed version that the planned move clears."""
    for name in ("vite", "zod"):
        record = make_record(name, "1.0.0", "2.0.0")
        record.cve = [dataclasses.replace(make_cve(name), id=f"GHSA-{name}", affected_versions=("1.0.0",))]
        project.records.append(record)


def still_open(view: Any) -> list[str]:
    return [cve.package for cve in view.plan.open_cves]


def test_a_move_left_out_of_the_queue_keeps_its_cve_open(project: Project) -> None:
    with_open_cves(project)

    assert still_open(opening.plan(env_for(project), options(project))) == []
    assert still_open(opening.plan(env_for(project), options(project), package="vite")) == ["zod"]
    assert still_open(start(project, limit=1)) == ["zod"]
