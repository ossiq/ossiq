from __future__ import annotations

import dataclasses
import json

import pytest

from ossiq.domain.common import CapReach
from ossiq.domain.exceptions import UpgradeSessionError
from ossiq.domain.update_plan import RangeChange
from ossiq.service.update.models import PlanOptions
from ossiq.service.upgrade import store
from ossiq.service.upgrade.models import (
    CommandRun,
    StepPackage,
    StepStatus,
    UpgradeSession,
    UpgradeStep,
    session_from_json,
    session_to_json,
)
from ossiq.strategy.pyramid import UpdateStrategy


def package(name: str = "zod") -> StepPackage:
    return StepPackage(
        move_key=f"{name}@1.0.0", name=name, registry_name=name, is_direct=True, current="1.0.0", target="2.0.0"
    )


def session(*statuses: StepStatus) -> UpgradeSession:
    steps = tuple(UpgradeStep(number=i + 1, status=s, packages=(package(f"p{i}"),)) for i, s in enumerate(statuses))
    return UpgradeSession(
        session_id="seq_1",
        created_at="2026-11-07T11:00:00Z",
        package_manager="npm",
        registry="npm",
        options=PlanOptions(
            project_path="/p",
            registry_type="npm",
            update_strategy=UpdateStrategy.LATEST,
            strategy_overrides=(("zod", UpdateStrategy.SECURITY),),
            overrides=(("left-pad", "1.3.0"),),
            raise_caps_to=CapReach.MAJOR,
        ),
        test_command="npm test",
        snapshot_files=("package.json", "package-lock.json"),
        steps=steps,
        baseline=CommandRun(exit_code=0, ran_at="2026-11-07T11:00:05Z", output_tail="ok"),
    )


def test_a_session_survives_a_round_trip_through_json() -> None:
    original = session(StepStatus.COMPLETED, StepStatus.PENDING)

    assert session_from_json(session_to_json(original)) == original


def test_an_override_step_survives_a_round_trip_and_older_files_load_without_it() -> None:
    original = session(StepStatus.PENDING)
    original = dataclasses.replace(
        original,
        steps=(UpgradeStep(number=1, status=StepStatus.PENDING, packages=(), removes_overrides=("ms@2.1.2",)),),
    )
    data = json.loads(session_to_json(original))

    assert session_from_json(json.dumps(data)) == original
    del data["steps"][0]["removes_overrides"]
    assert session_from_json(json.dumps(data)).steps[0].removes_overrides == ()


def test_a_session_file_written_by_0_1_15_still_loads() -> None:
    original = session(StepStatus.COMPLETED, StepStatus.PENDING)
    data = json.loads(session_to_json(original))
    data["peer_repairs"] = True
    for step in data["steps"]:
        for package in step["packages"]:
            del package["is_repair"]

    assert session_from_json(json.dumps(data)) == original


def test_a_session_file_written_before_the_step_flags_still_loads_with_both_off() -> None:
    original = session(StepStatus.COMPLETED, StepStatus.PENDING)
    data = json.loads(session_to_json(original))
    for step in data["steps"]:
        for package in step["packages"]:
            del package["crosses_major"], package["widens_constraint"], package["range_changes"]

    assert session_from_json(json.dumps(data)) == original


def test_a_session_file_written_before_raise_caps_to_loads_without_it() -> None:
    data = json.loads(session_to_json(session(StepStatus.PENDING)))
    del data["options"]["raise_caps_to"]

    assert session_from_json(json.dumps(data)).options.raise_caps_to is None


def test_the_ranges_a_step_rewrites_survive_a_round_trip() -> None:
    changed = dataclasses.replace(package(), range_changes=(RangeChange("^1.0.0", "^2.0.0"),))
    original = dataclasses.replace(session(StepStatus.PENDING), steps=(UpgradeStep(1, StepStatus.PENDING, (changed,)),))

    assert session_from_json(session_to_json(original)) == original


def test_the_current_step_is_the_first_one_not_finished() -> None:
    current = session(
        StepStatus.COMPLETED, StepStatus.SKIPPED, StepStatus.AWAITING_REFACTOR, StepStatus.PENDING
    ).current

    assert current is not None and current.number == 3


def test_no_current_step_once_every_step_is_finished() -> None:
    assert session(StepStatus.COMPLETED, StepStatus.SKIPPED).current is None


def test_a_file_that_is_not_a_session_names_a_way_out_that_works_without_it() -> None:
    with pytest.raises(UpgradeSessionError, match="unreadable") as raised:
        session_from_json('{"version": 1}')

    hint = raised.value.hint or ""
    assert "ossiq upgrade abort" not in hint  # it reads the same file, so it fails the same way
    assert f"{store.STATE_DIR}/{store.SNAPSHOTS_DIR}/{store.START}/" in hint and "delete .ossiq/" in hint


def test_a_session_from_another_version_is_refused() -> None:
    with pytest.raises(UpgradeSessionError, match="version 9"):
        session_from_json('{"version": 9}')


def test_load_without_a_session_says_how_to_start_one(tmp_path) -> None:
    with pytest.raises(UpgradeSessionError, match="No upgrade session"):
        store.load(tmp_path)


def test_save_keeps_the_state_out_of_version_control(tmp_path) -> None:
    store.save(tmp_path, session(StepStatus.PENDING))

    assert (tmp_path / ".ossiq" / ".gitignore").read_text() == "*\n"
    assert store.load(tmp_path) == session(StepStatus.PENDING)


def test_restore_puts_files_back_and_removes_ones_that_did_not_exist(tmp_path) -> None:
    (tmp_path / "package.json").write_text("before")
    store.snapshot(tmp_path, "step-1", ["package.json", "package-lock.json"])

    (tmp_path / "package.json").write_text("after")
    (tmp_path / "package-lock.json").write_text("created by the step")
    store.restore(tmp_path, "step-1", ["package.json", "package-lock.json"])

    assert (tmp_path / "package.json").read_text() == "before"
    assert not (tmp_path / "package-lock.json").exists()


def test_a_snapshot_keeps_the_installed_set_beside_the_files_and_a_missing_one_reads_as_none(tmp_path) -> None:
    (tmp_path / "requirements.txt").write_text("idna==3.4\n")

    store.snapshot(tmp_path, "step-1", ["requirements.txt"], "idna==3.4\nsix==1.16.0\n")
    store.snapshot(tmp_path, "step-2", ["requirements.txt"])

    assert store.installed_set(tmp_path, "step-1") == "idna==3.4\nsix==1.16.0\n"
    assert store.installed_set(tmp_path, "step-2") is None
    store.drop_snapshot(tmp_path, "step-1")
    assert store.installed_set(tmp_path, "step-1") is None


def test_end_removes_the_state_directory(tmp_path) -> None:
    store.save(tmp_path, session(StepStatus.PENDING))
    store.snapshot(tmp_path, store.START, ["package.json"])

    store.end(tmp_path)

    assert not (tmp_path / ".ossiq").exists()


def test_end_leaves_a_directory_that_holds_something_else(tmp_path) -> None:
    store.save(tmp_path, session(StepStatus.PENDING))
    (tmp_path / ".ossiq" / "mine.txt").write_text("not yours")

    store.end(tmp_path)

    assert [p.name for p in (tmp_path / ".ossiq").iterdir()] == ["mine.txt"]


class TestChangelogPackages:
    @staticmethod
    def step(*packages: StepPackage) -> UpgradeStep:
        return UpgradeStep(number=1, status=StepStatus.PENDING, packages=packages)

    def test_a_step_with_a_direct_package_is_read_by_it_alone(self):
        direct, rider = package("vite"), dataclasses.replace(package("esbuild"), is_direct=False)

        assert self.step(direct, rider).changelog_packages == (direct,)

    def test_a_step_of_transitive_moves_alone_is_read_by_them(self):
        transitive = dataclasses.replace(package("charset-normalizer"), is_direct=False)

        assert self.step(transitive).changelog_packages == (transitive,)

    def test_a_peer_repair_is_never_read_for_its_target_is_a_range(self):
        repair = dataclasses.replace(package("react"), is_direct=False, is_repair=True, current="", target="^18")

        assert self.step(repair).changelog_packages == ()
