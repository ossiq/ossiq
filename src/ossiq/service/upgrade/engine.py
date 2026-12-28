"""The subcommands of an open upgrade session: each function takes one from one session state to the next.

The session lives in `<project>/.ossiq/`, so every function starts from the file, not from memory. Files
OSS IQ writes are snapshotted before a step and put back by `rollback`, `skip` and `abort`; commits are
the user's own. `opening` starts the session, and `run_all` is the same steps without the stops.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.package_managers.api import create_package_managers
from ossiq.clients.client_changelogiq import web_url
from ossiq.domain.changelog import RangeChangelog
from ossiq.domain.exceptions import (
    ApplicationError,
    PackageManagerExecutionError,
    PackageManagerUpdateIncomplete,
    UpgradeSessionError,
)
from ossiq.domain.privacy import PrivateNames
from ossiq.domain.update_plan import ConfigHold
from ossiq.messages import ERROR_UPGRADE_HOLD_NEEDS_REASON, ERROR_UPGRADE_HOLD_NOTHING
from ossiq.service.upgrade import store
from ossiq.service.upgrade.describe import applied_view, next_commands, pending_view
from ossiq.service.upgrade.env import Planned, UpgradeEnv
from ossiq.service.upgrade.models import (
    APPLIED,
    INSTALLED,
    CommandRun,
    StepPackage,
    StepStatus,
    UpgradeSession,
    UpgradeStep,
)
from ossiq.service.upgrade.preview import changelog_withheld
from ossiq.service.upgrade.queue import step_plan, sync_step, version_bump
from ossiq.service.upgrade.runner import run_command
from ossiq.service.upgrade.view import Outcome, UpgradeView
from ossiq.settings import Settings
from ossiq.sources.project_config import append_hold, find_project_config, load_private_names

ROLLBACK_NOTE = "Code you changed to fit the new version is still in your working tree."
UNFINISHED_NOTES = {
    StepStatus.INTERRUPTED: "OSS IQ did not finish changing this step's packages, so they may be half installed. "
    "Roll the step back to try again, or skip it.",
    StepStatus.AWAITING_TEST: "The step is installed, but its tests did not finish. "
    "Run test, or roll the step back or skip it.",
}
# Why `continue` and `finish` refuse a step.
NOT_KEPT_NOTES = {
    **UNFINISHED_NOTES,
    StepStatus.AWAITING_REFACTOR: "The tests are failing. Fix the code and run test, or roll the step back or skip it.",
}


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


def moves_of(step: UpgradeStep) -> list[tuple[str, str]]:
    """What a preview showed: each move and its target. A changed flag on a move is not a new thing to review."""
    return [(package.move_key, package.target) for package in step.packages] + [
        ("remove-override", key) for key in step.removes_overrides
    ]


def step_snapshot(step: UpgradeStep) -> str:
    return f"step-{step.number}"


def save_status(root: Path, session: UpgradeSession, step: UpgradeStep, status: StepStatus) -> None:
    """Save how far the step has got before going on, so a command that is stopped leaves the truth behind.

    A step still saved as pending once its packages moved would look like one the plan no longer recommends.
    """
    store.save(root, session.with_step(dataclasses.replace(step, status=status, last_run=None)))


def status(env: UpgradeEnv, path: str) -> UpgradeView:
    """Show the current step: its preview while pending, its test result once applied; with the whole queue."""
    root = Path(path)
    session = store.load(root)
    step = session.current
    view = (
        pending_view(env, root, session)
        if step is None or step.status is StepStatus.PENDING
        else applied_view(session, message=UNFINISHED_NOTES.get(step.status))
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


def web_links(settings: Settings, path: str) -> tuple[tuple[StepPackage, str], ...]:
    """Where to read the current step's changelogs on the web; nothing is fetched to get there.

    A private package gets no link: changelog IQ does not know it.

    Args:
        settings: Run settings, which find the project's private packages.
        path: The project root.

    Raises:
        UpgradeSessionError: No step is open.
    """
    session = store.load(Path(path))
    step = require_step(session, StepStatus.PENDING, *APPLIED)
    private = private_names_of(settings, Path(path), session.package_manager)

    return tuple(
        (p, web_url(session.registry, p.registry_name, p.current, p.target))
        for p in step.changelog_packages
        if not changelog_withheld(private, p)
    )


def install_step(root: Path, session: UpgradeSession, step: UpgradeStep, planned: Planned) -> ApplicationError | None:
    """Snapshot the step's files and install what it moves; a refused install puts the files back.

    Args:
        root: The project directory.
        session: The session the step belongs to.
        step: The step to install.
        planned: The fresh plan the step was synced with.

    Returns:
        None once installed; else the package manager's refusal, with the project as it was.
    """
    sources, _, plan = planned
    manager = sources.packages_manager
    # The snapshot comes first: a step saved as interrupted must have one to go back to.
    store.snapshot(root, step_snapshot(step), session.snapshot_files, manager.installed_set())
    save_status(root, session, step, StepStatus.INTERRUPTED)
    try:
        manager.execute_update(step_plan(plan, step.packages, step.removes_overrides))
    except (PackageManagerExecutionError, PackageManagerUpdateIncomplete) as exc:
        undo_step(root, session, step, manager)
        return exc
    if session.test_command:
        save_status(root, session, step, StepStatus.AWAITING_TEST)
    return None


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

    if env.on_line is not None:
        env.on_line("Installing...")
    refusal = install_step(root, session, step, planned)
    if refusal is not None:
        return pending_view(
            env, root, session, planned, message=f"The install was refused. {refusal.render()}", attention=True
        )

    run = run_command(session.test_command, root, env.on_line, live=env.live) if session.test_command else None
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
    step = require_step(session, *INSTALLED)
    if not session.test_command:
        raise UpgradeSessionError(
            "This session has no test command.",
            hint="Start the session with --test-command, or set upgrade.test-command in .ossiq.yaml.",
        )
    return record_run(root, session, step, run_command(session.test_command, root, env.on_line, live=env.live))


def undo_step(root: Path, session: UpgradeSession, step: UpgradeStep, manager: AbstractPackageManagerApi) -> None:
    """Put the step's files back and make the installed packages match them."""
    snapshot = step_snapshot(step)
    save_status(root, session, step, StepStatus.INTERRUPTED)
    # The snapshot stays, so an undo that fails here or before the session is saved can run again.
    store.restore(root, snapshot, session.snapshot_files)
    manager.sync_environment(store.installed_set(root, snapshot))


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

    A step that is half done, untested or failing cannot be kept: it is shown again with what it needs.
    """
    root = Path(path)
    session = store.load(root)
    step = session.current
    if step is None or step.status is StepStatus.PENDING:
        return pending_view(env, root, session)
    if note := NOT_KEPT_NOTES.get(step.status):
        return applied_view(session, message=note, attention=True)
    store.drop_snapshot(root, step_snapshot(step))
    session = session.with_step(dataclasses.replace(step, status=StepStatus.COMPLETED))
    return pending_view(env, root, session, message=f"Step {step.number} done.")


def finish(env: UpgradeEnv, path: str) -> UpgradeView:
    """Stop here and keep what is installed. An applied step with passing tests counts as kept."""
    root = Path(path)
    session = store.load(root)
    step = session.current
    if step is not None and (note := NOT_KEPT_NOTES.get(step.status)):
        return applied_view(session, message=note, attention=True)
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
    # A step not kept has a snapshot once its install began: it was interrupted, or put back, maybe not all the way.
    changed = any(
        s.status in (StepStatus.COMPLETED, *APPLIED) or store.has_snapshot(root, step_snapshot(s))
        for s in session.steps
    )
    store.restore(root, store.START, session.snapshot_files)
    if changed:
        find_manager(env.settings, root, session.package_manager).sync_environment(
            store.installed_set(root, store.START)
        )
    store.end(root)
    return UpgradeView(
        Outcome.ABORTED, session, None, message=f"Session aborted. The project files are as they were. {ROLLBACK_NOTE}"
    )
