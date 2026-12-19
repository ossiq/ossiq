"""The step-by-step upgrade engine: each function takes one subcommand from one session state to the next.

The session lives in `<project>/.ossiq/`, so every function starts from the file, not from memory. Files
OSS IQ writes are snapshotted before a step and put back by `rollback`, `skip` and `abort`; commits are
the user's own.
"""

from __future__ import annotations

import dataclasses
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.package_managers.api import create_package_managers
from ossiq.clients.client_changelogiq import web_url
from ossiq.domain.changelog import RangeChangelog
from ossiq.domain.exceptions import (
    PackageManagerExecutionError,
    PackageManagerUpdateIncomplete,
    UpgradeSessionError,
)
from ossiq.domain.privacy import PrivateNames
from ossiq.domain.update_plan import ConfigHold, UpdatePlan
from ossiq.messages import (
    ERROR_UPGRADE_HOLD_NEEDS_REASON,
    ERROR_UPGRADE_HOLD_NOTHING,
    HELP_PLAN_NO_RECOMMENDATIONS,
    HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER,
)
from ossiq.sequence.steps import group_steps
from ossiq.service.project.models import ScanResult
from ossiq.service.update.models import PlanOptions
from ossiq.service.upgrade import store
from ossiq.service.upgrade.models import APPLIED, CommandRun, StepPackage, StepStatus, UpgradeSession, UpgradeStep
from ossiq.service.upgrade.preview import ChangelogFetcher, build_preview, changelog_withheld, release_history_url
from ossiq.service.upgrade.queue import build_queue, step_links, step_packages
from ossiq.service.upgrade.runner import run_command
from ossiq.service.upgrade.view import Outcome, UpgradeView
from ossiq.settings import Settings
from ossiq.sources.project_config import append_hold, find_project_config, load_private_names, load_upgrade_config
from ossiq.sources.project_sources import ProjectSources
from ossiq.strategy.pyramid import DEFAULT_STRATEGY

Planned = tuple[ProjectSources, ScanResult, UpdatePlan]

PENDING_COMMANDS = ("changelog", "apply", "skip", "finish", "abort")
END_COMMANDS = ("finish", "abort")
FAILING_COMMANDS = ("test", "rollback", "skip", "abort")
PASSING_COMMANDS = ("test", "rollback", "continue", "skip", "finish", "abort")
BASELINE_TAIL_LINES = 30
ROLLBACK_NOTE = "Code you changed to fit the new version is still in your working tree."
FAILING_NOTE = "The tests are failing. Fix the code and run test, or roll the step back or skip it."


@dataclass(frozen=True)
class UpgradeEnv:
    """What the engine needs from its caller; planning is injected so only the console shows scan progress."""

    settings: Settings
    plan: Callable[[PlanOptions], Planned]
    on_line: Callable[[str], None] | None = None
    """Receives the test command's output as it arrives."""
    fetch_changelog: ChangelogFetcher | None = None
    """Looks up changelogs; None leaves them out of previews and makes `changelog` show nothing."""


def find_manager(settings: Settings, root: Path, name: str) -> AbstractPackageManagerApi:
    """The package manager the session started with, found without scanning the project."""
    for manager in create_package_managers(str(root), settings):
        if manager.package_manager_type.name == name:
            return manager
    raise UpgradeSessionError(
        f"The project no longer looks like a {name} project.",
        hint="Run `ossiq upgrade abort` from the project the session started in.",
    )


def private_names_of(settings: Settings, root: Path, manager: str) -> PrivateNames:
    """The packages the project keeps off public services, read the way a scan reads them, without scanning."""
    return load_private_names(find_project_config(root), find_manager(settings, root, manager).settings)


def require_step(session: UpgradeSession, *statuses: StepStatus) -> UpgradeStep:
    step = session.current
    if step is None or step.status not in statuses:
        wanted = " or ".join(s.value for s in statuses)
        where = "no step is open" if step is None else f"step {step.number} is {step.status.value}"
        raise UpgradeSessionError(
            f"This needs a step that is {wanted}, but {where}.",
            hint="Run `ossiq upgrade status` to see what can be done now.",
        )
    return step


def version_bump(sources: ProjectSources) -> Callable[[str, str], int]:
    """The size of a move as a version-difference index, by the project's own registry rules."""
    return lambda current, target: sources.packages_registry.difference_versions(current, target).diff_index


def sync_step(step: UpgradeStep, plan: UpdatePlan, bump: Callable[[str, str], int]) -> UpgradeStep:
    """Bring a step in line with a fresh plan; a step left with nothing to move is skipped.

    An earlier step may already have moved a package, and a newer release may have appeared. That
    release may need a move a later step holds; it joins this step, and the later one skips once
    nothing is left in it. A peer repair stays while the plan still repairs that package, and takes
    the range the plan now writes for it.
    """
    if step.removes_overrides:
        still = tuple(key for key in step.removes_overrides if key in plan.unneeded_overrides)
        if not still:
            return dataclasses.replace(step, status=StepStatus.SKIPPED, note="no longer needed")
        return dataclasses.replace(step, removes_overrides=still)
    fresh = step_packages(plan, plan.all_entries, bump)
    kept = [fresh[package.move_key] for package in step.packages if package.move_key in fresh]
    if not kept:
        return dataclasses.replace(step, status=StepStatus.SKIPPED, note="no longer recommended")
    have = {package.move_key for package in kept}
    joined = [
        fresh[key]
        for group in group_steps(list(fresh), step_links(plan))
        if have.intersection(group)
        for key in group
        if key not in have
    ]
    return dataclasses.replace(step, packages=(*kept, *joined))


def moves_of(step: UpgradeStep) -> list[tuple[str, str]]:
    """What a preview showed: each move and its target. A changed flag on a move is not a new thing to review."""
    return [(package.move_key, package.target) for package in step.packages] + [
        ("remove-override", key) for key in step.removes_overrides
    ]


def step_snapshot(step: UpgradeStep) -> str:
    return f"step-{step.number}"


def pending_view(
    env: UpgradeEnv,
    root: Path,
    session: UpgradeSession,
    planned: Planned | None = None,
    *,
    message: str | None = None,
    attention: bool = False,
) -> UpgradeView:
    """Describe the session's current step, preview and all.

    With no step left the session stays open: only `finish` and `abort` end it, so the user can still
    undo everything the run did.
    """
    sources, scan, plan = planned or env.plan(session.options)
    notes = []
    while (step := session.current) is not None:
        synced = sync_step(step, plan, version_bump(sources))
        session = session.with_step(synced)
        if synced.status is not StepStatus.SKIPPED:
            break
        notes.append(f"Step {step.number} is no longer recommended; skipped.")
    if message:
        notes.append(message)
    message = " ".join(notes) or None

    store.save(root, session)
    step = session.current
    if step is None:
        return UpgradeView(
            Outcome.COMPLETED, session, None, commands=END_COMMANDS, message=message or "Every step is done."
        )
    return UpgradeView(
        Outcome.IN_PROGRESS,
        session,
        step,
        preview=build_preview(sources, scan, step, env.fetch_changelog),
        commands=PENDING_COMMANDS,
        message=message,
        attention=attention,
    )


def applied_view(session: UpgradeSession, *, message: str | None = None, attention: bool = False) -> UpgradeView:
    step = session.current
    assert step is not None
    return UpgradeView(
        Outcome.IN_PROGRESS, session, step, commands=next_commands(session, step), message=message, attention=attention
    )


def next_commands(session: UpgradeSession, step: UpgradeStep) -> tuple[str, ...]:
    """The subcommands that make sense for *step* in its state."""
    if step.status is StepStatus.PENDING:
        return PENDING_COMMANDS
    commands = FAILING_COMMANDS if step.status is StepStatus.AWAITING_REFACTOR else PASSING_COMMANDS
    return commands if session.test_command else tuple(c for c in commands if c != "test")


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
    if plan.all_entries or plan.peer_repairs or plan.has_holds:
        message = "Nothing to upgrade at this tier."
    elif plan.strategy == DEFAULT_STRATEGY:
        message = HELP_PLAN_NO_RECOMMENDATIONS
    else:
        message = HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER.format(tier=plan.strategy.value)
    return UpgradeView(Outcome.NOTHING_TO_DO, None, None, message=message, plan=plan)


def queue_steps(
    planned: Planned,
    *,
    package: str | None = None,
    moves: Mapping[str, str] | None = None,
    limit: int | None = None,
) -> list[tuple[tuple[StepPackage, ...], tuple[str, ...]]]:
    """Each step a session of this plan runs, as the moves it makes and the overrides it removes.

    Raises:
        UpgradeSessionError: The package manager does not support upgrade sessions.
    """
    sources, scan, plan = planned
    manager = sources.packages_manager
    if not manager.supports_upgrade_session:
        raise UpgradeSessionError(
            f"`ossiq upgrade` does not support {manager.package_manager_type.name} projects yet.",
            hint="It works with npm, pnpm and uv. `ossiq apply` still applies the whole plan at once.",
        )
    epss = {r.package_name: r.epss or 0.0 for r in scan.production_packages + scan.optional_packages}
    parents = {r.package_name: r.dependency_path[0] for r in scan.transitive_packages if r.dependency_path}
    # Dropping overrides moves nothing, so it goes first: whatever fails after it is not its doing.
    # A run for one package asks for that package only.
    cleanup = [((), plan.unneeded_overrides)] if plan.unneeded_overrides and package is None and moves is None else []
    steps = build_queue(
        plan,
        epss,
        version_bump(sources),
        parents,
        package=package,
        moves=moves,
        limit=None if limit is None else max(0, limit - len(cleanup)),
    )
    return [*cleanup, *((packages, ()) for packages in steps)]


def step_plan(plan: UpdatePlan, packages: tuple[StepPackage, ...], removes_overrides: tuple[str, ...]) -> UpdatePlan:
    """The part of `plan` one step installs."""
    if removes_overrides:
        return plan.overrides_cleanup(removes_overrides)
    return plan.only({p.move_key for p in packages}, {p.name for p in packages if p.is_repair})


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
    sources, scan, _ = planned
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
    return session, planned


def open_session(
    env: UpgradeEnv,
    options: PlanOptions,
    *,
    package: str | None = None,
    moves: Mapping[str, str] | None = None,
    limit: int | None = None,
    test_command: str | None = None,
    planned: Planned | None = None,
) -> tuple[UpgradeSession, Planned]:
    """Queue the updates and, when there are any, run the baseline test, snapshot START and save the session.

    Args:
        env: Planning, output and settings.
        options: The project and the tier to plan with.
        package: Queue only this direct package.
        moves: Queue only the steps that move one of these packages (target mode).
        limit: Queue only the first this many steps; the project's `upgrade.limit` when None.
        test_command: Run once now, as a baseline, and after every applied step; the project's
            `upgrade.test-command` when None.
        planned: A plan the caller already made, so the project is not scanned twice.

    Returns:
        The saved session, with no steps (and nothing written) when the plan has no moves, and the plan.

    Raises:
        UpgradeSessionError: A session exists, the package manager is unsupported, or the test
            command already fails.
    """
    root = Path(options.project_path)
    require_no_session(root)
    config = load_upgrade_config(root)
    session, planned = queue_session(
        env,
        options,
        package=package,
        moves=moves,
        limit=limit if limit is not None else config.limit,
        test_command=test_command or config.test_command,
        planned=planned,
    )
    if not session.steps:
        return session, planned

    if session.test_command:
        baseline = run_command(session.test_command, root, env.on_line)
        if baseline.exit_code != 0:
            tail = "\n".join(baseline.output_tail.splitlines()[-BASELINE_TAIL_LINES:])
            raise UpgradeSessionError(
                f"The test command already fails before any upgrade (exit {baseline.exit_code}). Last output:\n{tail}",
                hint="Fix the failing tests first, or start without a test command.",
            )
        session = dataclasses.replace(session, baseline=baseline)
    store.snapshot(root, store.START, session.snapshot_files)
    store.save(root, session)
    return session, planned


def plan(
    env: UpgradeEnv, options: PlanOptions, planned: Planned | None = None, *, moves: Mapping[str, str] | None = None
) -> UpgradeView:
    """Show every step `start` would queue and what the plan holds back, saving nothing.

    Args:
        env: Planning, output and settings.
        options: The project and the tier to plan with.
        planned: A plan the caller already made, so the project is not scanned twice.
        moves: Show only the steps that move one of these packages (target mode).

    Returns:
        A PLANNED view, or a NOTHING_TO_DO one when the plan has no moves.

    Raises:
        UpgradeSessionError: The package manager does not support upgrade sessions.
    """
    session, planned = queue_session(env, options, moves=moves, planned=planned)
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
    session, planned = open_session(
        env, options, package=package, moves=moves, limit=limit, test_command=test_command, planned=planned
    )
    if not session.steps:
        return nothing_to_do(planned[2])
    view = pending_view(env, Path(options.project_path), session, planned)
    return dataclasses.replace(view, plan=planned[2])


def status(env: UpgradeEnv, path: str) -> UpgradeView:
    """Show the current step: its preview while pending, its test result once applied; with the whole queue."""
    root = Path(path)
    session = store.load(root)
    step = session.current
    view = (
        pending_view(env, root, session) if step is None or step.status is StepStatus.PENDING else applied_view(session)
    )
    return dataclasses.replace(view, lists_steps=True)


def changelog(env: UpgradeEnv, path: str) -> UpgradeView:
    """Fetch the full range changelog of each package in the current step's `changelog_packages`.

    Raises:
        UpgradeSessionError: No step is open.
    """
    session = store.load(Path(path))
    step = require_step(session, StepStatus.PENDING, *APPLIED)
    found: tuple[tuple[StepPackage, RangeChangelog], ...] = ()
    if env.fetch_changelog is not None:
        private = private_names_of(env.settings, Path(path), session.package_manager)
        found = tuple(
            (p, env.fetch_changelog(session.registry, p))
            for p in step.changelog_packages
            if not changelog_withheld(private, p)
        )
    return UpgradeView(Outcome.IN_PROGRESS, session, step, commands=next_commands(session, step), changelogs=found)


def web_links(settings: Settings, path: str, *, use_api: bool = True) -> tuple[tuple[StepPackage, str], ...]:
    """Where to read the current step's changelogs on the web; nothing is fetched to get there.

    A private package gets no link: neither changelog IQ nor the public registry knows it.

    Args:
        settings: Run settings, which find the project's private packages.
        path: The project root.
        use_api: False sends the reader to the registry's release history instead of changelog IQ.

    Raises:
        UpgradeSessionError: No step is open.
    """
    session = store.load(Path(path))
    step = require_step(session, StepStatus.PENDING, *APPLIED)
    private = private_names_of(settings, Path(path), session.package_manager)

    def link(package: StepPackage) -> str:
        if use_api:
            return web_url(session.registry, package.registry_name, package.current, package.target)
        return release_history_url(session.registry, package.registry_name)

    return tuple((p, link(p)) for p in step.changelog_packages if not changelog_withheld(private, p))


def apply(env: UpgradeEnv, path: str) -> UpgradeView:
    """Install the current step, then run the tests.

    Plans again first: if a release appeared since the preview, the step is shown again rather than
    installing something the user has not seen.

    Raises:
        UpgradeSessionError: The current step is not pending.
    """
    root = Path(path)
    session = store.load(root)
    step = require_step(session, StepStatus.PENDING)
    planned = env.plan(session.options)
    sources, _, plan = planned

    synced = sync_step(step, plan, version_bump(sources))
    if (synced.status, moves_of(synced)) != (step.status, moves_of(step)):
        return pending_view(
            env,
            root,
            session.with_step(synced),
            planned,
            message="The versions to install changed since the preview. Review them, then run apply again.",
            attention=True,
        )

    manager = sources.packages_manager
    store.snapshot(root, step_snapshot(step), session.snapshot_files)
    install = step_plan(plan, step.packages, step.removes_overrides)
    try:
        manager.execute_update(install)
    except (PackageManagerExecutionError, PackageManagerUpdateIncomplete) as exc:
        undo_step(root, session, step, manager)
        return pending_view(
            env, root, session, planned, message=f"The install was refused. {exc.render()}", attention=True
        )

    run = run_command(session.test_command, root, env.on_line) if session.test_command else None
    return record_run(root, session, step, run)


def record_run(root: Path, session: UpgradeSession, step: UpgradeStep, run: CommandRun | None) -> UpgradeView:
    failed = run is not None and run.exit_code != 0
    session = session.with_step(
        dataclasses.replace(
            step, status=StepStatus.AWAITING_REFACTOR if failed else StepStatus.AWAITING_REVIEW, last_run=run
        )
    )
    store.save(root, session)
    if run is None:
        message = "Installed. No test command is set, so nothing was checked."
    elif failed:
        message = f"Installed, but the tests failed (exit {run.exit_code})."
    else:
        message = "Installed. The tests passed."
    return applied_view(session, message=message, attention=failed)


def run_tests(env: UpgradeEnv, path: str) -> UpgradeView:
    """Run the test command again on the applied step, e.g. after fixing the code.

    Raises:
        UpgradeSessionError: The step is not applied, or the session has no test command.
    """
    root = Path(path)
    session = store.load(root)
    step = require_step(session, *APPLIED)
    if not session.test_command:
        raise UpgradeSessionError(
            "This session has no test command.",
            hint="Start the session with --test-command, or set upgrade.test-command in .ossiq.yaml.",
        )
    return record_run(root, session, step, run_command(session.test_command, root, env.on_line))


def undo_step(root: Path, session: UpgradeSession, step: UpgradeStep, manager: AbstractPackageManagerApi) -> None:
    """Put the step's files back and make the installed packages match them."""
    snapshot = step_snapshot(step)
    store.restore(root, snapshot, session.snapshot_files)
    store.drop_snapshot(root, snapshot)
    manager.sync_environment()


def rollback(env: UpgradeEnv, path: str) -> UpgradeView:
    """Undo the applied step and show its preview again, to choose once more.

    Raises:
        UpgradeSessionError: The step is not applied.
    """
    root = Path(path)
    session = store.load(root)
    step = require_step(session, *APPLIED)
    undo_step(root, session, step, find_manager(env.settings, root, session.package_manager))
    session = session.with_step(dataclasses.replace(step, status=StepStatus.PENDING, last_run=None))
    return pending_view(env, root, session, message=f"Step {step.number} is rolled back. {ROLLBACK_NOTE}")


def skip(env: UpgradeEnv, path: str, reason: str | None = None, *, hold: bool = False) -> UpgradeView:
    """Leave the current step out, rolling it back first if it was applied.

    Args:
        env: Planning, output and settings.
        path: The project directory.
        reason: Why the step is skipped.
        hold: Also write the step's package under `upgrade.holds`, so later runs leave it out. Needs `reason`.

    Raises:
        UpgradeSessionError: No step is open, or `hold` is set on a step with no package of its own.
    """
    root = Path(path)
    session = store.load(root)
    step = require_step(session, StepStatus.PENDING, *APPLIED)
    held = None
    if hold:
        if not reason:
            raise UpgradeSessionError(ERROR_UPGRADE_HOLD_NEEDS_REASON)
        primary = step.packages[0] if step.packages else None
        if primary is None or primary.is_repair:
            raise UpgradeSessionError(ERROR_UPGRADE_HOLD_NOTHING)
        held = ConfigHold(primary.registry_name, reason)
        # Before the rollback and the re-plan, so a broken file stops the command and the preview omits it.
        append_hold(root, held)
    if step.status in APPLIED:
        undo_step(root, session, step, find_manager(env.settings, root, session.package_manager))
    session = session.with_step(
        dataclasses.replace(step, status=StepStatus.SKIPPED, note=reason or "skipped", last_run=None)
    )
    message = f"Step {step.number} skipped."
    if held:
        message += f" {held.package} is now held in .ossiq.yaml; commit that file."
    return pending_view(env, root, session, message=message)


def accept(env: UpgradeEnv, path: str) -> UpgradeView:
    """Keep the applied step and move to the next one; a pending step is shown as it is.

    A step whose tests fail cannot be kept: it is shown again with what it needs.
    """
    root = Path(path)
    session = store.load(root)
    step = session.current
    if step is None or step.status is StepStatus.PENDING:
        return pending_view(env, root, session)
    if step.status is StepStatus.AWAITING_REFACTOR:
        return applied_view(
            session,
            message=FAILING_NOTE,
            attention=True,
        )
    store.drop_snapshot(root, step_snapshot(step))
    session = session.with_step(dataclasses.replace(step, status=StepStatus.COMPLETED))
    return pending_view(env, root, session, message=f"Step {step.number} done.")


def finish(env: UpgradeEnv, path: str) -> UpgradeView:
    """Stop here and keep what is installed. An applied step with passing tests counts as kept."""
    root = Path(path)
    session = store.load(root)
    step = session.current
    if step is not None and step.status is StepStatus.AWAITING_REFACTOR:
        return applied_view(
            session,
            message=FAILING_NOTE,
            attention=True,
        )
    store.end(root)
    done = sum(1 for s in session.steps if s.status is StepStatus.COMPLETED)
    kept = f" Step {step.number} was applied and is kept." if step and step.status in APPLIED else ""
    return UpgradeView(
        Outcome.FINISHED, session, None, message=f"Session ended with {done} of {len(session.steps)} steps done.{kept}"
    )


def abort(env: UpgradeEnv, path: str) -> UpgradeView:
    """Put the project files back as they were at `start` and end the session."""
    root = Path(path)
    session = store.load(root)
    changed = any(s.status in (StepStatus.COMPLETED, *APPLIED) for s in session.steps)
    store.restore(root, store.START, session.snapshot_files)
    if changed:
        find_manager(env.settings, root, session.package_manager).sync_environment()
    store.end(root)
    return UpgradeView(
        Outcome.ABORTED, session, None, message=f"Session aborted. The project files are as they were. {ROLLBACK_NOTE}"
    )
