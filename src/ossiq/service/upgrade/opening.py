"""Start an upgrade session, or show the one a start would queue."""

from __future__ import annotations

import dataclasses
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from ossiq.domain.exceptions import UpgradeSessionError
from ossiq.domain.update_plan import UpdatePlan
from ossiq.messages import HELP_PLAN_NO_RECOMMENDATIONS, HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER
from ossiq.service.update.models import PlanOptions
from ossiq.service.update.open_cves import open_cves_after
from ossiq.service.upgrade import store
from ossiq.service.upgrade.describe import pending_view
from ossiq.service.upgrade.env import Planned, UpgradeEnv
from ossiq.service.upgrade.models import StepStatus, UpgradeSession, UpgradeStep
from ossiq.service.upgrade.queue import queue_steps
from ossiq.service.upgrade.runner import run_command
from ossiq.service.upgrade.view import Outcome, UpgradeView
from ossiq.sources.project_config import load_upgrade_config
from ossiq.strategy.pyramid import DEFAULT_STRATEGY

BASELINE_TAIL_LINES = 30


def require_no_session(root: Path) -> None:
    """Refuse to begin over a session that is still open.

    Raises:
        UpgradeSessionError: A session exists in *root*.
    """
    if store.exists(root):
        raise UpgradeSessionError(
            "An upgrade session is already in progress here.",
            hint="Run `ossiq upgrade status` to resume it, or `ossiq upgrade abort` to discard it.",
        )


def nothing_to_do(plan: UpdatePlan) -> UpgradeView:
    """The view of a plan that queues no step; it carries the plan, so what is held back still shows."""
    if plan.all_entries or plan.peer_repairs or plan.has_holds or plan.open_cves:
        message = "Nothing to upgrade at this tier."
    elif plan.strategy == DEFAULT_STRATEGY:
        message = HELP_PLAN_NO_RECOMMENDATIONS
    else:
        message = HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER.format(tier=plan.strategy.value)
    return UpgradeView(Outcome.NOTHING_TO_DO, None, None, message=message, plan=plan)


def queue_session(
    env: UpgradeEnv,
    options: PlanOptions,
    *,
    package: str | None = None,
    moves: Mapping[str, str] | None = None,
    limit: int | None = None,
    test_command: str | None = None,
    planned: Planned | None = None,
) -> tuple[UpgradeSession, Planned]:
    """Plan the project and queue its updates as a session, without writing anything.

    Args:
        env: Planning, output and settings.
        options: The project and the tier to plan with; kept so every later step re-plans the same way.
        package: Queue only this direct package.
        moves: Queue only the steps that move one of these packages, each with the one it lands with (target mode).
        limit: Queue only the first this many steps.
        test_command: Stored in the session; nothing runs it here.
        planned: A plan the caller already made, so the project is not scanned twice.

    Returns:
        The session, with no steps when the plan has no moves, and the plan it came from.

    Raises:
        UpgradeSessionError: The package manager does not support upgrade sessions.
    """
    planned = planned or env.plan(options)
    sources, scan, plan = planned
    queued = queue_steps(planned, package=package, moves=moves, limit=limit)
    manager = sources.packages_manager
    session = UpgradeSession(
        session_id=f"seq_{uuid.uuid4().hex[:10]}",
        created_at=datetime.now(UTC).isoformat(timespec="seconds"),
        package_manager=manager.package_manager_type.name,
        registry=scan.packages_registry.lower(),
        options=options,
        test_command=test_command,
        snapshot_files=manager.snapshot_files(),
        steps=tuple(
            UpgradeStep(number=i, status=StepStatus.PENDING, packages=packages, removes_overrides=removes)
            for i, (packages, removes) in enumerate(queued, 1)
        ),
    )
    # A run for one package, a limit or a target leaves moves out, and their advisories stay open.
    moved = {package.move_key for packages, _ in queued for package in packages}
    return session, (sources, scan, open_cves_after(plan, scan, moved))


def configured_session(
    env: UpgradeEnv,
    options: PlanOptions,
    *,
    package: str | None = None,
    moves: Mapping[str, str] | None = None,
    limit: int | None = None,
    test_command: str | None = None,
    planned: Planned | None = None,
) -> tuple[UpgradeSession, Planned]:
    """`queue_session` with the project's `upgrade.limit` and `upgrade.test-command` where a flag gave none."""
    config = load_upgrade_config(Path(options.project_path))
    return queue_session(
        env,
        options,
        package=package,
        moves=moves,
        limit=limit if limit is not None else config.limit,
        test_command=test_command or config.test_command,
        planned=planned,
    )


def open_session(env: UpgradeEnv, session: UpgradeSession, planned: Planned) -> UpgradeSession:
    """Run the baseline test, snapshot START and save a queued session.

    Args:
        env: Planning, output and settings.
        session: A session with at least one step, from `configured_session` or a `proposal` view.
        planned: The plan it was queued from.

    Returns:
        The session as saved, with its baseline.

    Raises:
        UpgradeSessionError: A session exists, or the test command already fails.
    """
    root = Path(session.options.project_path)
    require_no_session(root)
    if session.test_command:
        baseline = run_command(session.test_command, root, env.on_line, live=env.live)
        if baseline.exit_code != 0:
            tail = "\n".join(baseline.output_tail.splitlines()[-BASELINE_TAIL_LINES:])
            raise UpgradeSessionError(
                f"The test command already fails before any upgrade (exit {baseline.exit_code}). Last output:\n{tail}",
                hint="Fix the failing tests first, or start without a test command.",
            )
        session = dataclasses.replace(session, baseline=baseline)
    store.snapshot(root, store.START, session.snapshot_files, planned[0].packages_manager.installed_set())
    store.save(root, session)
    return session


def plan(
    env: UpgradeEnv,
    options: PlanOptions,
    planned: Planned | None = None,
    *,
    moves: Mapping[str, str] | None = None,
    package: str | None = None,
) -> UpgradeView:
    """Show every step `start` would queue and what the plan holds back, saving nothing.

    Args:
        env: Planning, output and settings.
        options: The project and the tier to plan with.
        planned: A plan the caller already made, so the project is not scanned twice.
        moves: Show only the steps that move one of these packages (target mode).
        package: Show only the step of this direct package.

    Returns:
        A PLANNED view, or a NOTHING_TO_DO one when the plan has no moves.

    Raises:
        UpgradeSessionError: The package manager does not support upgrade sessions.
    """
    session, planned = queue_session(env, options, package=package, moves=moves, planned=planned)
    if not session.steps:
        return nothing_to_do(planned[2])
    return UpgradeView(Outcome.PLANNED, session, None, plan=planned[2], lists_steps=True)


def proposal(
    env: UpgradeEnv,
    options: PlanOptions,
    *,
    package: str | None = None,
    moves: Mapping[str, str] | None = None,
    limit: int | None = None,
    test_command: str | None = None,
    planned: Planned | None = None,
) -> UpgradeView:
    """Show what `run_all` would run, for the question that comes before it; nothing is saved or tested.

    Takes the arguments of `start`, with the project file's `upgrade.limit` and `upgrade.test-command`
    where no flag gave one.

    Returns:
        A PLANNED view whose session is the one to give `open_session`; or a NOTHING_TO_DO one when the plan
        has no moves.

    Raises:
        UpgradeSessionError: The package manager does not support upgrade sessions.
    """
    session, planned = configured_session(
        env, options, package=package, moves=moves, limit=limit, test_command=test_command, planned=planned
    )
    if not session.steps:
        return nothing_to_do(planned[2])
    return UpgradeView(Outcome.PLANNED, session, None, plan=planned[2], lists_steps=True)


def start(
    env: UpgradeEnv,
    options: PlanOptions,
    *,
    package: str | None = None,
    moves: Mapping[str, str] | None = None,
    limit: int | None = None,
    test_command: str | None = None,
    planned: Planned | None = None,
) -> UpgradeView:
    """Plan the project, queue its updates as steps and show the first one.

    Args:
        env: Planning, output and settings.
        options: The project and the tier to plan with; kept so every later step re-plans the same way.
        package: Queue only this direct package.
        moves: Queue only the steps that move one of these packages (target mode).
        limit: Queue only the first this many steps; the project's `upgrade.limit` when None.
        test_command: Run once now, as a baseline, and after every applied step; the project's
            `upgrade.test-command` when None.
        planned: A plan the caller already made, so the project is not scanned twice.

    Returns:
        The first step's preview, with the plan's holds; or a NOTHING_TO_DO view when the plan has no moves.

    Raises:
        UpgradeSessionError: A session exists, the package manager is unsupported, or the test
            command already fails.
    """
    root = Path(options.project_path)
    require_no_session(root)  # before the scan, which it would waste
    session, planned = configured_session(
        env, options, package=package, moves=moves, limit=limit, test_command=test_command, planned=planned
    )
    if not session.steps:
        return nothing_to_do(planned[2])
    view = pending_view(env, root, open_session(env, session, planned), planned)
    return dataclasses.replace(view, plan=planned[2])
