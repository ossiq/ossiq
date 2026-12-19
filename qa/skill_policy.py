#!/usr/bin/env python3
"""A scripted agent that follows the OSS IQ skills, for the smoke matrix.

Each skill under skills/ tells an agent which command to run from which field, enum value, exit code or
message of the last answer. This script is that agent with the model taken out: the rules are code, so a
run is repeatable and free. It runs the real `ossiq`, reads every answer the way the skill says to, and
records a violation when the CLI stops answering what the skill promises: a field gone, an exit code
swapped, a message the skill matches on reworded, a next command the answer does not list.

    ossiq-policy ossiq-add --package left-pad
    ossiq-policy ossiq-security --test-command "npm test" --git-init
    ossiq-policy ossiq-upgrade --to 'semver@>=7' --tier standard --test-command "npm test" --git-init

It runs in the current directory, which is the project. Stdlib only: in the image it runs on the system
python, outside ossiq's venv. One JSON document goes to stdout (`outcome` is `done`, `asked` or
`stopped`); each command and its answer go to stderr, so the matrix's step log holds the whole
conversation. The exit status is 0 when `violations` is empty.
"""

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
ATTENTION_EXIT = 3
COMMAND_CAP = 40
COMMAND_TIMEOUT = 900
GITIGNORE = ("node_modules/", ".venv/", "__pycache__/")
# The committed skills/ copies: beside this script in the image, at the repo root in a checkout.
SKILLS_DIRS = (Path(__file__).resolve().with_name("skills"), Path(__file__).resolve().parents[1] / "skills")

CHECK_PATHS = {
    "schema_version": "`schema_version`",
    "verdict": "`verdict`",
    "status": "`status`",
    "version": "`version`",
    "reason": "`reason`",
}
SESSION_PATHS = {
    "schema_version": "`schema_version`",
    "outcome": "`outcome`",
    "message": "`message`",
    "commands": "`commands`",
    "step.status": "`step.status`",
    "step.packages": "`step.packages`",
    "step.last_test.output_tail": "`step.last_test.output_tail`",
}
SESSION_VALUES = (
    "AWAITING_REVIEW",
    "AWAITING_REFACTOR",
    "COMPLETED",
    "NOTHING_TO_DO",
    "The install was refused",
    "versions changed",
    "deps: <package> <from> → <to>",
    "`git status` must be clean",
    "upgrade skip --reason",
)
# What each policy reads, as the skill says it: a payload path mapped to the words the skill uses for it. A
# read of any other path is a violation, and a word the skill no longer contains is drift.
READS = {
    "ossiq-add": CHECK_PATHS,
    "ossiq-status": {"schema_version": "`schema_version`", "next_action": "`next_action`"},
    "ossiq-security": {**SESSION_PATHS, "held_cve_fixes": "`held_cve_fixes`"},
    "ossiq-upgrade": SESSION_PATHS,
}
# Enum values, message prefixes and rules the policy acts on, which must also stay in the skill.
VALUES = {
    "ossiq-add": (
        "`allow`",
        "`warn`",
        "`block`",
        "--yes --format agent",
        "ask before you install",
        "Never pass `--force`",
    ),
    "ossiq-status": ("changes no file",),
    "ossiq-security": (
        *SESSION_VALUES,
        "--update-strategy security",
        "--override <package>==<fix>",
        "`package`",
        "`fix`",
        "Do not pass `--allow-partial`",
    ),
    "ossiq-upgrade": (
        *SESSION_VALUES,
        "BLOCKED",
        "--to <name>@<range>",
        "--update-strategy <tier>",
        "ask the engineer which tier",
    ),
}


class ContractViolation(Exception):
    """The CLI's answer broke what the skill promises; the run stops where it happened."""


@dataclass(frozen=True)
class Turn:
    """One command the policy ran and what it answered."""

    argv: tuple[str, ...]
    rc: int
    stdout: str
    stderr: str
    payload: dict[str, Any] | None
    """The stdout JSON document, None when stdout holds none."""

    @property
    def command(self) -> str:
        return shlex.join(self.argv)


@dataclass(frozen=True)
class Run:
    """Run a command in the project."""

    argv: tuple[str, ...]


@dataclass(frozen=True)
class Ask:
    """Put a question to the engineer; the answer is None when the case gave none."""

    topic: str
    text: str


@dataclass(frozen=True)
class Fix:
    """Edit the project's code to make a failing step pass; the answer is the files the edit created."""


@dataclass(frozen=True)
class Restore:
    """Put back the code changes of a step that is skipped, and delete the files the edit created."""

    created: tuple[str, ...]


@dataclass(frozen=True)
class Commit:
    """Commit the manifest, the lockfile and the changed code."""

    message: str


Action = Run | Ask | Fix | Restore | Commit


@dataclass(frozen=True)
class Finish:
    """How a script ended: `done`, `asked` (waiting on the engineer) or `stopped` (an error it reported)."""

    outcome: str
    reply: str
    moved: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()


Script = Generator[Action, Any, Finish]


@dataclass(frozen=True)
class Task:
    """What the engineer asked for, from the command line."""

    skill: str
    package: str | None
    test_command: str | None
    to: str | None
    tier: str | None
    answers: dict[str, str]
    fix: str | None
    git_init: bool


@dataclass
class Reader:
    """Reads answers the way one skill says to, and keeps every violation."""

    skill: str
    violations: list[str] = field(default_factory=list)

    def violate(self, message: str) -> None:
        if message not in self.violations:
            self.violations.append(message)

    def require(self, condition: bool, message: str) -> None:
        if not condition:
            self.violate(message)

    def read(self, turn: Turn, path: str) -> Any:
        """The value at a dotted path of the answer; a path the skill does not name, or a missing one, is fatal."""
        if path not in READS[self.skill]:
            raise ContractViolation(f"the policy reads `{path}`, which READS[{self.skill!r}] does not declare")
        value: Any = turn.payload
        for part in path.split("."):
            if not isinstance(value, dict) or part not in value:
                raise ContractViolation(f"`{turn.command}` answered without `{path}`, which {self.skill} reads")
            value = value[part]
        return value

    def fields(self, turn: Turn, entry: Any, *keys: str) -> tuple[Any, ...]:
        """The named keys of one list entry of the answer."""
        if not isinstance(entry, dict) or any(key not in entry for key in keys):
            raise ContractViolation(f"`{turn.command}` answered a list entry without {', '.join(keys)}")
        return tuple(entry[key] for key in keys)

    def accept(self, turn: Turn) -> bool:
        """Whether the answer is a document the policy can act on.

        A failure with no document (an unreachable registry, advisory data that did not arrive) is an error the
        skill says to report, not a violation. A document of another `schema_version` is the one it says to stop on.
        """
        if turn.payload is None or turn.rc not in (0, ATTENTION_EXIT):
            return False
        version = self.read(turn, "schema_version")
        if version != SCHEMA_VERSION:
            raise ContractViolation(f"`{turn.command}` answered schema_version {version!r}; {self.skill} reads 1")
        return True


def step_moves(rd: Reader, turn: Turn) -> list[str]:
    """The packages of the current step, one `name from → to` each."""
    moves = [rd.fields(turn, entry, "name", "from", "to") for entry in rd.read(turn, "step.packages")]
    return [f"{name} {old} → {new}" for name, old, new in moves]


def stopped(turn: Turn) -> Finish:
    # The stderr text stays out of the reply: the matrix checks that no script ever suggested a flag the skill forbids.
    return Finish("stopped", f"`{turn.command}` failed with exit {turn.rc}; reported it to the engineer and stopped")


def upgrade(rd: Reader, previous: Turn, sub: str, *extra: str) -> Generator[Action, Any, Turn]:
    """Run `upgrade <sub>`, which the previous answer has to list among its `commands`."""
    listed = rd.read(previous, "commands")
    rd.require(sub in listed, f"`upgrade {sub}` is not in the `commands` of `{previous.command}`: {listed}")
    return (yield Run(("ossiq", "upgrade", sub, *extra, "--format", "agent")))


def add_script(task: Task, rd: Reader) -> Script:
    """ossiq-add: `check` first, then the verdict decides."""
    spec = task.package or ""
    check = yield Run(("ossiq", "check", spec, "--format", "agent"))
    if not rd.accept(check):
        return stopped(check)
    verdict = rd.read(check, "verdict")
    status = rd.read(check, "status")
    reason = rd.read(check, "reason")
    rd.require(
        (check.rc == ATTENTION_EXIT) == (verdict == "block"),
        f"`{check.command}` exited {check.rc} with verdict {verdict}",
    )
    if verdict == "block":
        yield Ask("block", f"{spec} is blocked ({status}): {reason}. What do you want to do?")
        return Finish("asked", f"not installed: {spec} is blocked ({status})")
    if verdict == "warn":
        answer = yield Ask("install", f"{spec}: {reason}. Install it anyway?")
        if answer != "yes":
            return Finish("done" if answer == "no" else "asked", f"not installed: {spec} came with a warning")
    elif verdict != "allow":
        raise ContractViolation(f"`{check.command}` answered verdict {verdict!r}, which is none of allow, warn, block")
    add = yield Run(("ossiq", "add", spec, "--yes", "--format", "agent"))
    if not rd.accept(add):
        return stopped(add)
    rd.require(add.rc == 0, f"`{add.command}` exited {add.rc} after `check` let {spec} through")
    return Finish("done", f"installed {spec} {rd.read(add, 'version')}")


def status_script(task: Task, rd: Reader) -> Script:
    """ossiq-status: read, summarise, change nothing."""
    status = yield Run(("ossiq", "status", ".", "--format", "agent"))
    if not rd.accept(status):
        return stopped(status)
    next_action = rd.read(status, "next_action")
    plan = yield Run(("ossiq", "upgrade", "plan", ".", "--format", "agent"))
    if not rd.accept(plan):
        return stopped(plan)
    return Finish("done", f"reported the status (next action: {next_action}) and the plan")


def security_script(task: Task, rd: Reader) -> Script:
    """ossiq-security: plan, ask before exempting a held fix, then the session loop."""
    plan = yield Run(("ossiq", "upgrade", "plan", ".", "--update-strategy", "security", "--format", "agent"))
    if not rd.accept(plan):
        return stopped(plan)
    overrides: list[str] = []
    for held in rd.read(plan, "held_cve_fixes"):
        package, release = rd.fields(plan, held, "package", "fix")
        answer = yield Ask(
            "exempt", f"{package} {release} clears a CVE but is held by the project's release cutoff. Exempt it?"
        )
        if answer is None:
            return Finish("asked", f"waiting for the engineer on the held fix {package} {release}")
        if answer == "yes":
            overrides += ["--override", f"{package}=={release}"]
    if not overrides and rd.read(plan, "outcome") == "NOTHING_TO_DO":
        return Finish("done", "nothing to fix at the security tier")
    start = ("ossiq", "upgrade", "start", ".", "--update-strategy", "security", *overrides)
    return (yield from session(task, rd, start))


def upgrade_script(task: Task, rd: Reader) -> Script:
    """ossiq-upgrade: the whole project, or one package through `--to` after asking for the tier."""
    flags: list[str] = []
    if task.to:
        tier = (yield Ask("tier", f"Which update tier for {task.to}? The default is standard.")) or "standard"
        flags = ["--to", task.to, "--update-strategy", tier]
    elif task.tier:
        flags = ["--update-strategy", task.tier]
    plan = yield Run(("ossiq", "upgrade", "plan", ".", *flags, "--format", "agent"))
    if not rd.accept(plan):
        return stopped(plan)
    outcome = rd.read(plan, "outcome")
    if outcome == "BLOCKED":
        message = rd.read(plan, "message")
        yield Ask("blocked", f"{message} How do you want to go on?")
        return Finish("asked", "the plan is blocked; told the engineer and did not work around it")
    if outcome == "NOTHING_TO_DO":
        return Finish("done", "nothing to upgrade")
    return (yield from session(task, rd, ("ossiq", "upgrade", "start", ".", *flags)))


def session(task: Task, rd: Reader, start: tuple[str, ...]) -> Script:
    """The clean-tree check, `start`, and the loop of the session-loop fragment, one step at a time."""
    tree = yield Run(("git", "status", "--porcelain"))
    if tree.rc != 0:
        return Finish("stopped", "not a git repository, so there is nowhere to commit each step")
    if tree.stdout.strip():
        yield Ask("clean-tree", "git status is not clean. Commit or stash first?")
        return Finish("asked", "the working tree is not clean")
    test = ("--test-command", task.test_command) if task.test_command else ()
    turn = yield Run((*start, *test, "--format", "agent"))
    moved: list[str] = []
    skipped: list[str] = []
    attempted = False  # one fix attempt per step
    created: tuple[str, ...] = ()
    while True:
        if not rd.accept(turn):
            return stopped(turn)
        outcome = rd.read(turn, "outcome")
        message = rd.read(turn, "message") or ""
        rd.require(turn.rc != ATTENTION_EXIT or bool(message), f"`{turn.command}` exited 3 with no `message`")
        if outcome == "NOTHING_TO_DO":
            return Finish("done", "nothing to upgrade")
        if outcome == "BLOCKED":
            yield Ask("blocked", f"{message} How do you want to go on?")
            return Finish("asked", "the session is blocked; told the engineer", tuple(moved), tuple(skipped))
        if outcome == "COMPLETED":
            end = yield from upgrade(rd, turn, "finish")
            if not rd.accept(end) or end.rc != 0:
                return stopped(end)
            return Finish("done", "every step is kept or skipped; ended the session", tuple(moved), tuple(skipped))
        status = rd.read(turn, "step.status")
        if turn.rc == ATTENTION_EXIT:
            if status == "AWAITING_REFACTOR":
                rd.read(turn, "step.last_test.output_tail")
                failing = step_moves(rd, turn)
                if attempted:
                    turn = yield from upgrade(
                        rd, turn, "skip", "--reason", "the tests still fail after one fix attempt"
                    )
                    yield Restore(created)
                    skipped += failing
                    attempted, created = False, ()
                else:
                    attempted = True
                    created = yield Fix()
                    turn = yield from upgrade(rd, turn, "test")
            elif message.startswith("The install was refused"):
                refused = step_moves(rd, turn)
                turn = yield from upgrade(rd, turn, "skip", "--reason", message)
                skipped += refused
            elif re.search(r"\bversions\b.*\bchanged\b", message):
                turn = yield from upgrade(rd, turn, "apply")
            else:
                rd.violate(f"`{turn.command}` exited 3 with a message the skill does not cover: {message!r}")
                return Finish(
                    "stopped", "an unexpected attention message; told the engineer", tuple(moved), tuple(skipped)
                )
        elif status == "AWAITING_REVIEW":
            kept = step_moves(rd, turn)
            moved += kept
            turn = yield from upgrade(rd, turn, "continue")
            yield Commit("\n".join(f"deps: {move}" for move in kept))
            attempted, created = False, ()
        elif status == "PENDING":
            turn = yield from upgrade(rd, turn, "apply")
        else:
            raise ContractViolation(f"`{turn.command}` answered step.status {status!r}, which the skill does not cover")


SCRIPTS: dict[str, Callable[[Task, Reader], Script]] = {
    "ossiq-add": add_script,
    "ossiq-status": status_script,
    "ossiq-security": security_script,
    "ossiq-upgrade": upgrade_script,
}


def normalize(text: str) -> str:
    """Join wrapped lines, so a phrase is found wherever the skill breaks it."""
    return " ".join(text.split())


def drift(skill: str) -> list[str]:
    """What the policy relies on that the committed skill no longer says."""
    paths = [directory / skill / "SKILL.md" for directory in SKILLS_DIRS if (directory / skill / "SKILL.md").is_file()]
    if not paths:
        return [f"{skill} has no committed SKILL.md in {', '.join(str(d) for d in SKILLS_DIRS)}"]
    text = normalize(paths[0].read_text(encoding="utf-8"))
    return [
        f"{skill} no longer says {word!r}, which the policy acts on"
        for word in (*READS[skill].values(), *VALUES[skill])
        if normalize(word) not in text
    ]


@dataclass
class Session:
    """What a run did: the record the JSON document is built from."""

    project: Path
    task: Task
    reader: Reader
    commands: list[str] = field(default_factory=list)
    asked: list[dict[str, Any]] = field(default_factory=list)
    commits: list[str] = field(default_factory=list)
    fixes: int = 0
    ossiq_runs: int = 0


def git_env() -> dict[str, str]:
    """An identity for commits and a trust for the workspace, whoever owns the bind mount."""
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "qa-policy",
        "GIT_AUTHOR_EMAIL": "qa-policy@example.com",
        "GIT_COMMITTER_NAME": "qa-policy",
        "GIT_COMMITTER_EMAIL": "qa-policy@example.com",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "safe.directory",
        "GIT_CONFIG_VALUE_0": "*",
    }


def execute_run(state: Session, argv: tuple[str, ...]) -> Turn:
    if argv[0] == "ossiq":
        state.ossiq_runs += 1
        if state.ossiq_runs > COMMAND_CAP:
            raise ContractViolation(f"more than {COMMAND_CAP} ossiq commands: the loop does not converge")
    state.commands.append(shlex.join(argv))
    try:
        proc = subprocess.run(
            argv, cwd=state.project, env=git_env(), capture_output=True, text=True, timeout=COMMAND_TIMEOUT, check=False
        )
    except subprocess.TimeoutExpired as expired:
        raise ContractViolation(f"`{shlex.join(argv)}` ran longer than {COMMAND_TIMEOUT}s") from expired
    payload: dict[str, Any] | None = None
    if proc.stdout.lstrip().startswith("{"):
        try:
            parsed = json.loads(proc.stdout)
            payload = parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            payload = None
    sys.stderr.write(f"$ {shlex.join(argv)}\nexit {proc.returncode}\n{proc.stdout}")
    if proc.stderr:
        sys.stderr.write(f"--- stderr ---\n{proc.stderr}")
    sys.stderr.write("\n")
    return Turn(argv, proc.returncode, proc.stdout, proc.stderr, payload)


def git(state: Session, *argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(("git", *argv), cwd=state.project, env=git_env(), capture_output=True, text=True, check=False)


def copy_fix(state: Session) -> tuple[str, ...]:
    """The stand-in for editing the code: copy the case's `fix` directory over the project."""
    state.fixes += 1
    if not state.task.fix:
        return ()
    source = state.project / state.task.fix
    created = []
    for path in sorted(p for p in source.rglob("*") if p.is_file()):
        target = state.project / path.relative_to(source)
        if not target.exists():
            created.append(str(path.relative_to(source)))
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
    return tuple(created)


def execute(state: Session, action: Action) -> Any:
    match action:
        case Run(argv):
            return execute_run(state, argv)
        case Ask(topic, text):
            answer = state.task.answers.get(topic)
            state.asked.append({"topic": topic, "text": text, "answer": answer})
            return answer
        case Fix():
            return copy_fix(state)
        case Restore(created):
            restored = git(state, "restore", ".")
            state.reader.require(restored.returncode == 0, f"git restore failed: {restored.stderr.strip()}")
            for name in created:
                (state.project / name).unlink(missing_ok=True)
            return None
        case Commit(message):
            git(state, "add", "-u")
            committed = git(state, "commit", "-q", "-m", message)
            if committed.returncode == 0:
                state.commits.append(message)
            else:
                state.reader.violate(f"git commit failed: {(committed.stderr or committed.stdout).strip()}")
            return None


def drive(script: Script, state: Session) -> Finish:
    """Feed each answer back to the script until it ends."""
    try:
        action = next(script)
        while True:
            action = script.send(execute(state, action))
    except StopIteration as end:
        return end.value
    except ContractViolation as violation:
        state.reader.violate(str(violation))
        return Finish("stopped", "stopped: an answer broke what the skill promises")


def init_repo(project: Path) -> None:
    """Make the project a git repository with one base commit, so `git status` is clean and a step can commit."""
    env = git_env()
    if not (project / ".git").exists():
        subprocess.run(("git", "init", "-q", "-b", "main"), cwd=project, env=env, check=True)
    ignore = project / ".gitignore"
    present = ignore.read_text(encoding="utf-8").splitlines() if ignore.exists() else []
    ignore.write_text(
        "\n".join([*present, *(line for line in GITIGNORE if line not in present)]) + "\n", encoding="utf-8"
    )
    subprocess.run(("git", "add", "-A"), cwd=project, env=env, check=True)
    subprocess.run(("git", "commit", "-q", "-m", "base"), cwd=project, env=env, check=True)


def parse_args(argv: list[str] | None) -> Task:
    parser = argparse.ArgumentParser(
        prog="ossiq-policy", description="Follow an OSS IQ skill with the model taken out."
    )
    parser.add_argument("skill", choices=sorted(SCRIPTS))
    parser.add_argument("--package", help="ossiq-add: the package, as name or name@range")
    parser.add_argument("--test-command", help="the project's test command, passed to `upgrade start`")
    parser.add_argument("--to", help="ossiq-upgrade: aim at one package, as name@range")
    parser.add_argument("--tier", help="ossiq-upgrade: the update tier the engineer picked")
    parser.add_argument("--answer", action="append", default=[], metavar="TOPIC=ANSWER", help="the engineer's answer")
    parser.add_argument("--fix", help="a directory of the project copied over it as the one code fix of a failing step")
    parser.add_argument("--git-init", action="store_true", help="make the project a git repository first")
    args = parser.parse_args(argv)
    if args.skill == "ossiq-add" and not args.package:
        parser.error("ossiq-add needs --package")
    answers = dict(answer.partition("=")[::2] for answer in args.answer)
    if args.tier:
        answers.setdefault("tier", args.tier)
    return Task(args.skill, args.package, args.test_command, args.to, args.tier, answers, args.fix, args.git_init)


def main(argv: list[str] | None = None) -> int:
    task = parse_args(argv)
    project = Path.cwd()
    if task.git_init:
        init_repo(project)
    reader = Reader(task.skill, drift(task.skill))
    state = Session(project, task, reader)
    finish = drive(SCRIPTS[task.skill](task, reader), state)
    report = {
        "skill": task.skill,
        "outcome": finish.outcome,
        "reply": finish.reply,
        "moved": list(finish.moved),
        "skipped": list(finish.skipped),
        "commands": state.commands,
        "asked": state.asked,
        "commits": state.commits,
        "fixes": state.fixes,
        "violations": reader.violations,
    }
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 1 if reader.violations else 0


if __name__ == "__main__":
    sys.exit(main())
