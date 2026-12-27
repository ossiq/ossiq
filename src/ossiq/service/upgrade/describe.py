"""Describe where a session stands: the view a subcommand returns, with the commands that fit it."""

from __future__ import annotations

from pathlib import Path

from ossiq.service.upgrade import store
from ossiq.service.upgrade.env import Planned, UpgradeEnv
from ossiq.service.upgrade.models import StepStatus, UpgradeSession, UpgradeStep
from ossiq.service.upgrade.preview import build_preview
from ossiq.service.upgrade.queue import sync_step, version_bump
from ossiq.service.upgrade.view import Outcome, UpgradeView

PENDING_COMMANDS = ("changelog", "apply", "skip", "finish", "abort")
END_COMMANDS = ("finish", "abort")
FAILING_COMMANDS = ("test", "rollback", "skip", "abort")
PASSING_COMMANDS = ("test", "rollback", "continue", "skip", "finish", "abort")
INTERRUPTED_COMMANDS = ("rollback", "skip", "abort")
OPEN_COMMANDS = {
    StepStatus.PENDING: PENDING_COMMANDS,
    StepStatus.INTERRUPTED: INTERRUPTED_COMMANDS,
    StepStatus.AWAITING_TEST: FAILING_COMMANDS,
    StepStatus.AWAITING_REVIEW: PASSING_COMMANDS,
    StepStatus.AWAITING_REFACTOR: FAILING_COMMANDS,
}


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
    commands = OPEN_COMMANDS[step.status]
    return commands if session.test_command else tuple(c for c in commands if c != "test")
