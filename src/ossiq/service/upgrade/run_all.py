"""Every open step in turn without stopping: the loop behind `ossiq upgrade all`."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from pathlib import Path

from ossiq.domain.exceptions import PackageManagerExecutionError
from ossiq.service.upgrade import store
from ossiq.service.upgrade.describe import END_COMMANDS, next_commands
from ossiq.service.upgrade.engine import install_step, require_step, step_snapshot, undo_step
from ossiq.service.upgrade.env import Planned, UpgradeEnv
from ossiq.service.upgrade.models import CommandRun, StepStatus, UpgradeSession, UpgradeStep
from ossiq.service.upgrade.queue import NOTHING_LEFT_NOTES, sync_step, version_bump
from ossiq.service.upgrade.runner import run_command
from ossiq.service.upgrade.view import Outcome, UpgradeView


def replan_note(session: UpgradeSession, fresh: UpgradeStep) -> str | None:
    """Why a step that was planned again may not run: it holds a move to acknowledge that nobody confirmed.

    `run_all` is confirmed once, at the start, with every move that widens a declared range or carries
    a known break. Planning again may change a step's versions, and `run_all` takes those, unless a
    move that needs acknowledging now stands at a version that was not in what was confirmed: a new
    widening, a new known break, or a new target for one already confirmed.

    Args:
        session: The session, whose pending steps are still as they were queued and confirmed. A confirmed
            move may join an earlier step than the one it was queued in.
        fresh: The step to run, synced with a fresh plan.

    Returns:
        A note that says why the step is skipped; None when the step may run.
    """
    pending = [step for step in session.steps if step.status is StepStatus.PENDING]
    confirmed = {(p.move_key, p.target) for step in pending for p in step.packages if p.needs_ack}
    unseen = [p for p in fresh.packages if p.needs_ack and (p.move_key, p.target) not in confirmed]
    if not unseen:
        return None
    moves = ", ".join(f"{p.name} → {p.target}" for p in unseen)
    return f"the new plan adds a move to review ({moves}): it widens a declared range or carries a known break"


def run_step(
    env: UpgradeEnv, root: Path, session: UpgradeSession, step: UpgradeStep, planned: Planned
) -> UpgradeSession:
    """Run one pending step as *planned* has it now: install, test, then keep it or put it back and skip it.

    Whatever goes wrong with the step costs only the step: its files are restored and the reason is the
    note it is skipped with. Only a failure to put the files back stops the run.

    Returns:
        The session, saved, with the step completed or skipped.
    """

    def settle(
        done: UpgradeStep, status: StepStatus, note: str | None = None, run: CommandRun | None = None
    ) -> UpgradeSession:
        settled = session.with_step(dataclasses.replace(done, status=status, note=note or done.note, last_run=run))
        store.save(root, settled)
        return settled

    sources, _, plan = planned
    fresh = sync_step(step, plan, version_bump(sources))
    if fresh.status is StepStatus.SKIPPED:
        return settle(fresh, StepStatus.SKIPPED)
    if note := replan_note(session, fresh):
        return settle(fresh, StepStatus.SKIPPED, note)

    refusal = install_step(root, session, fresh, planned)
    if refusal is not None:
        return settle(fresh, StepStatus.SKIPPED, f"install refused: {str(refusal).splitlines()[0]}")
    run = run_command(session.test_command, root, env.on_line) if session.test_command else None
    if run is not None and run.exit_code != 0:
        undo_step(root, session, fresh, sources.packages_manager)
        return settle(fresh, StepStatus.SKIPPED, f"tests failed (exit {run.exit_code}); rolled back", run)
    store.drop_snapshot(root, step_snapshot(fresh))
    return settle(fresh, StepStatus.COMPLETED, run=run)


def run_all(
    env: UpgradeEnv,
    path: str,
    *,
    planned: Planned | None = None,
    end_session: bool = False,
    on_step: Callable[[UpgradeStep], None] | None = None,
) -> UpgradeView:
    """Run every open step in turn without stopping: install, test, keep it or roll it back and skip it.

    The loop behind `ossiq upgrade all`. It works on the session `open_session` saved, so `status`,
    `finish` and `abort` work on what it leaves, whether it ends or is interrupted.

    Args:
        env: Planning, output and settings.
        path: The project directory.
        planned: The plan the session was just queued from, for the first step; every later step plans again.
        end_session: Also end the session, keeping what is installed; otherwise it stays open for
            `finish` or `abort`.
        on_step: Called with a step as it starts (pending) and again as it ends (completed or skipped), so the
            caller can say where the run is.

    Returns:
        A COMPLETED view, or a FINISHED one with *end_session*, that lists every step with its note. It needs
        attention when a step was skipped for a reason: failing tests, a refused install or a move to review.
        A step that an earlier step already made unnecessary does not count. When the package manager fails
        where a step cannot be put back, the run stops there: an IN_PROGRESS view that needs attention, with
        the step left INTERRUPTED for `rollback`, `skip` or `abort`.

    Raises:
        UpgradeSessionError: A step is already applied; `ossiq upgrade status` says what to do with it.
    """
    root = Path(path)
    session = store.load(root)
    while (step := session.current) is not None:
        require_step(session, StepStatus.PENDING)
        if on_step:
            on_step(step)
        try:
            session = run_step(env, root, session, step, planned or env.plan(session.options))
            planned = None  # the step changed the project
        except PackageManagerExecutionError as exc:
            # The files are back as they were, but the installed packages may not match them, and the next
            # step would install over that. The user decides: `rollback`, `skip` and `abort` each try again.
            session = store.load(root)
            message = (
                f"The run stopped at step {step.number}. The project files are as they were before it, "
                f"but the installed packages may not match them. {exc.render()}"
            )
            return UpgradeView(
                Outcome.IN_PROGRESS,
                session,
                None,
                commands=next_commands(session, session.current or step),
                message=message,
                attention=True,
                lists_steps=True,
            )
        if on_step:
            on_step(next(each for each in session.steps if each.number == step.number))

    left = [each for each in session.steps if each.status is StepStatus.SKIPPED]
    resolved = sum(1 for each in left if each.note in NOTHING_LEFT_NOTES)
    skipped = len(left) - resolved
    parts = [
        f"{sum(1 for each in session.steps if each.status is StepStatus.COMPLETED)} of {len(session.steps)} steps kept"
    ]
    if resolved:
        parts.append(f"{resolved} no longer needed")
    if skipped:
        parts.append(f"{skipped} skipped")
    message = ", ".join(parts) + "."
    if not session.test_command:
        message += " No test command was set, so nothing was checked."
    if end_session:
        store.end(root)
        return UpgradeView(Outcome.FINISHED, session, None, message=message, attention=bool(skipped), lists_steps=True)
    return UpgradeView(
        Outcome.COMPLETED,
        session,
        None,
        commands=END_COMMANDS,
        message=message,
        attention=bool(skipped),
        lists_steps=True,
    )
