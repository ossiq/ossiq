"""What an upgrade session remembers between commands: its steps, their states and the last test run."""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from ossiq.domain.common import CapReach
from ossiq.domain.exceptions import UpgradeSessionError
from ossiq.domain.update_plan import RangeChange
from ossiq.service.update.models import PlanOptions
from ossiq.strategy.pyramid import UpdateStrategy

SESSION_VERSION = 1


class StepStatus(StrEnum):
    PENDING = "PENDING"
    INTERRUPTED = "INTERRUPTED"
    """An install or an undo began and has not ended, so the step may be half done."""
    AWAITING_TEST = "AWAITING_TEST"
    """Installed, and the test run that follows has not ended."""
    AWAITING_REVIEW = "AWAITING_REVIEW"
    AWAITING_REFACTOR = "AWAITING_REFACTOR"
    COMPLETED = "COMPLETED"
    SKIPPED = "SKIPPED"


DONE = (StepStatus.COMPLETED, StepStatus.SKIPPED)
INSTALLED = (StepStatus.AWAITING_TEST, StepStatus.AWAITING_REVIEW, StepStatus.AWAITING_REFACTOR)
# What leaving the step out has to undo: a half-done install counts, though its tests would prove nothing.
APPLIED = (StepStatus.INTERRUPTED, *INSTALLED)


@dataclass(frozen=True)
class StepPackage:
    """One package a step moves."""

    move_key: str
    """`UpdateEntry.move_key`: how the step finds this package in a fresh plan."""
    name: str
    """The manifest key, which an npm alias makes differ from the registry name."""
    registry_name: str
    is_direct: bool
    current: str
    target: str
    """The version the last preview showed; `apply` refuses to install a different one."""
    is_repair: bool = False
    """A peer repair adds the package: `current` is empty and `target` is the range written for it."""
    is_security: bool = False
    """The move fixes a known CVE, which is why the queue put it early."""
    is_private: bool = False
    """The scan kept the package's name off public services, whatever the project's config says now."""
    needs_ack: bool = False
    """The move widens the declared range or carries a known break: what `upgrade all` asks about once."""
    widens_constraint: bool = False
    """The target lies outside the declared range. Kept apart from `needs_ack`, which a known break sets too."""
    crosses_major: bool = False
    """The move changes the major version; set once by the queue, so no surface recomputes it."""
    range_changes: tuple[RangeChange, ...] = ()
    """The declared ranges the step rewrites; empty when they already admit the target."""


@dataclass(frozen=True)
class CommandRun:
    """The outcome of the test command."""

    exit_code: int
    ran_at: str
    output_tail: str


@dataclass(frozen=True)
class UpgradeStep:
    number: int
    status: StepStatus
    packages: tuple[StepPackage, ...]
    last_run: CommandRun | None = None
    note: str | None = None
    """Why the step was skipped."""
    removes_overrides: tuple[str, ...] = ()
    """Keys of the `overrides` OSS IQ wrote that no installed copy needs. A step that has them moves no package."""

    @property
    def changelog_packages(self) -> tuple[StepPackage, ...]:
        """The packages whose changelogs the step is read by: its direct ones, else the transitive moves it holds.

        A peer repair never counts: its target is a range, not a release.
        """
        direct = tuple(package for package in self.packages if package.is_direct)
        return direct or tuple(package for package in self.packages if not package.is_repair)


@dataclass(frozen=True)
class UpgradeSession:
    session_id: str
    created_at: str
    package_manager: str
    registry: str
    """"npm" or "pypi": where changelogs are looked up."""
    options: PlanOptions
    test_command: str | None
    snapshot_files: tuple[str, ...]
    steps: tuple[UpgradeStep, ...]
    baseline: CommandRun | None = None

    @property
    def current(self) -> UpgradeStep | None:
        """The first step that is not finished, or None when every step is."""
        return next((step for step in self.steps if step.status not in DONE), None)

    def with_step(self, step: UpgradeStep) -> UpgradeSession:
        return dataclasses.replace(self, steps=tuple(step if s.number == step.number else s for s in self.steps))


def session_to_json(session: UpgradeSession) -> str:
    return json.dumps({"version": SESSION_VERSION, **dataclasses.asdict(session)}, indent=2) + "\n"


def run_from_dict(data: dict[str, Any] | None) -> CommandRun | None:
    return CommandRun(**data) if data else None


def package_from_dict(data: dict[str, Any]) -> StepPackage:
    package = StepPackage(**data)
    # JSON gives back dicts; a session written before the field existed has none.
    return dataclasses.replace(package, range_changes=tuple(RangeChange(**c) for c in data.get("range_changes", ())))


def options_from_dict(data: dict[str, Any]) -> PlanOptions:
    # A session written before the field existed has none.
    reach = data.get("raise_caps_to")
    return PlanOptions(
        project_path=data["project_path"],
        registry_type=data["registry_type"],
        allow_prerelease=data["allow_prerelease"],
        allow_prerelease_packages=tuple(data["allow_prerelease_packages"]),
        production=data["production"],
        update_strategy=UpdateStrategy(data["update_strategy"]),
        strategy_overrides=tuple((name, UpdateStrategy(tier)) for name, tier in data["strategy_overrides"]),
        ignore_packages=tuple(data["ignore_packages"]),
        pin_all=data["pin_all"],
        rewrite_versions=data["rewrite_versions"],
        overrides=tuple((name, version) for name, version in data["overrides"]),
        allow_partial=data["allow_partial"],
        raise_caps_to=CapReach(reach) if reach else None,
    )


def session_from_json(text: str) -> UpgradeSession:
    """Read a session file.

    Raises:
        UpgradeSessionError: The text is not a session this version of OSS IQ wrote.
    """
    try:
        data = json.loads(text)
        if data["version"] != SESSION_VERSION:
            raise UpgradeSessionError(
                f"The session file is version {data['version']}; this OSS IQ reads version {SESSION_VERSION}.",
                hint="Run `ossiq upgrade abort` with the OSS IQ that started the session, or delete .ossiq/.",
            )
        steps = tuple(
            UpgradeStep(
                number=step["number"],
                status=StepStatus(step["status"]),
                packages=tuple(package_from_dict(package) for package in step["packages"]),
                last_run=run_from_dict(step["last_run"]),
                note=step["note"],
                removes_overrides=tuple(step.get("removes_overrides", ())),
            )
            for step in data["steps"]
        )
        return UpgradeSession(
            session_id=data["session_id"],
            created_at=data["created_at"],
            package_manager=data["package_manager"],
            registry=data["registry"],
            options=options_from_dict(data["options"]),
            test_command=data["test_command"],
            snapshot_files=tuple(data["snapshot_files"]),
            steps=steps,
            baseline=run_from_dict(data["baseline"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise UpgradeSessionError(
            f"The session file is unreadable ({exc.__class__.__name__}: {exc}).",
            # Not `abort`: it reads this file too.
            hint="To undo the session, copy the files in .ossiq/snapshots/start/ back to the project and reinstall. "
            "To keep what is installed, leave them. Then delete .ossiq/.",
        ) from exc
