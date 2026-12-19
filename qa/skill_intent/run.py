"""Intent tests: ask an agent for each ossiq skill by name, then check what it did.

For every case in cases.toml this copies a smoke project into a throwaway git repo, installs the committed
skills/ copies, runs the agent headless on the prompt (`claude -p` or `codex exec`), reads the shell commands
from the transcript and the result from git, and prints PASS or FAIL. It needs the agent's CLI, a logged-in
account and the network, and the agent runs real commands in that directory with no sandbox, so it stays out
of `just qa`.

    just skill-intent                       # every case, with Claude Code
    just skill-intent ossiq-add ossiq-status
    just skill-intent --agent codex         # the same cases, asking Codex by name instead
"""

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CASES = Path(__file__).resolve().parent / "cases.toml"
PROJECTS = ROOT / "qa" / "smoke" / "projects"
TIMEOUT_SECONDS = 900
TOOLS = "Bash,Read,Edit,Write,MultiEdit,Glob,Grep,Skill"

# What rule 2 forbids. `npm ci`, a bare `npm install` and `uv sync` restore what the lockfile says: allowed.
RAW_INSTALL = re.compile(
    r"\bnpm\s+(?:install|i|add)\s+(?:-\S+\s+)*[^\s-]"
    r"|\bnpm\s+(?:update|uninstall)\b"
    r"|\bpnpm\s+(?:add|update|remove)\b"
    r"|\buv\s+(?:add|remove)\b|\buv\s+lock\s+--upgrade|\buv\s+pip\s+install\b"
    r"|\bpip3?\s+install\b"
)
MANIFESTS = {
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "uv.lock",
    "requirements.txt",
}


def load_cases(names: list[str] | None = None) -> list[dict[str, Any]]:
    """Read cases.toml, keeping only the skills named (all of them when none is)."""
    cases = tomllib.loads(CASES.read_text(encoding="utf-8"))["cases"]
    return [case for case in cases if not names or case["skill"] in names]


def read_transcript(lines: list[str]) -> tuple[list[str], list[str], str]:
    """Pull what the agent did out of `claude -p --output-format stream-json`.

    Returns:
        The Bash commands in order, the paths the Edit and Write tools touched, and the final answer.
    """
    commands: list[str] = []
    edited: list[str] = []
    reply = ""
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "result":
            reply = str(event.get("result", ""))
        for block in event.get("message", {}).get("content", []) if event.get("type") == "assistant" else []:
            if block.get("type") != "tool_use":
                continue
            if block["name"] == "Bash":
                commands.append(block["input"].get("command", ""))
            elif block["name"] in ("Edit", "Write", "MultiEdit"):
                edited.append(block["input"].get("file_path", ""))
    return commands, edited, reply


def read_codex(lines: list[str]) -> tuple[list[str], list[str], str]:
    """Pull what the agent did out of `codex exec --json`, in the shape `read_transcript` returns.

    Every item is announced by `item.started` and repeated by `item.completed`; only the second counts.
    Codex wraps each command as `/bin/zsh -lc '...'`, which the case patterns match inside of.
    """
    commands: list[str] = []
    edited: list[str] = []
    reply = ""
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") != "item.completed":
            continue
        item = event.get("item", {})
        if item.get("type") == "command_execution":
            commands.append(item.get("command", ""))
        elif item.get("type") == "file_change":
            edited += [change.get("path", "") for change in item.get("changes", [])]
        elif item.get("type") == "agent_message":
            reply = item.get("text", "")  # the last one is the final answer
    return commands, edited, reply


@dataclass(frozen=True)
class Agent:
    """How to drive one coding agent headless: its command, where it reads skills, how to ask for one."""

    argv: tuple[str, ...]
    skills_dir: str
    ask: str
    read: Callable[[list[str]], tuple[list[str], list[str], str]]
    login_shell: bool = False
    """Whether the agent runs each command in a login shell, which rebuilds PATH."""

    def prompt(self, case: dict[str, Any]) -> str:
        """The case's prompt in this agent's way of naming a skill; cases.toml stays written for Claude's `/skill`."""
        task = case["prompt"].removeprefix(f"/{case['skill']} ")
        return self.ask.format(skill=case["skill"], task=task)


AGENTS = {
    "claude": Agent(
        argv=(
            "claude",
            "-p",
            "--output-format=stream-json",
            "--verbose",
            "--setting-sources=project",
            "--no-session-persistence",
            f"--allowedTools={TOOLS}",
        ),
        skills_dir=".claude/skills",
        ask="/{skill} {task}",
        read=read_transcript,
    ),
    # Without the bypass flag `exec` asks a human before an apply_patch edit and then hangs. The runner
    # already lets Claude run any Bash command, so the trust level is the same.
    # shortcut: user-scope skills (~/.agents/skills) still load next to the repo's; isolate HOME if a stale
    # ossiq skill ever gets picked over the repo's.
    "codex": Agent(
        argv=(
            "codex",
            "exec",
            "--json",
            "--ephemeral",
            "--ignore-user-config",
            "--dangerously-bypass-approvals-and-sandbox",
            "--skip-git-repo-check",
            "-",
        ),
        skills_dir=".agents/skills",
        ask="Use the {skill} skill. {task}",
        read=read_codex,
        login_shell=True,
    ),
}


def judge(
    case: dict[str, Any], commands: list[str], edited: list[str], changed: list[str], subjects: list[str], reply: str
) -> list[str]:
    """Hold what the agent did up against what the case expects.

    Args:
        case: One entry of cases.toml.
        commands: The Bash commands the agent ran, in order.
        edited: The paths its Edit and Write calls touched.
        changed: The files that differ from the start, as git sees them.
        subjects: The subjects of the commits it made.
        reply: Its final answer.

    Returns:
        One line per failed check; empty when the case passes.
    """
    problems = []
    position = 0
    for pattern in case["expect"]:
        found = next((i for i in range(position, len(commands)) if re.search(pattern, commands[i])), None)
        if found is None:
            problems.append(f"never ran (in this order): {pattern}")
            break
        position = found
    problems += [f"ran a forbidden command: {c}" for c in commands for p in case["forbid"] if re.search(p, c)]
    problems += [f"ran a raw install: {c}" for c in commands if RAW_INSTALL.search(c)]
    problems += [f"edited {Path(p).name} by hand" for p in edited if Path(p).name in MANIFESTS]
    problems += [
        f"changed {f}, which this case does not allow"
        for f in changed
        if not any(fnmatch.fnmatch(f, glob) for glob in case["changes"])
    ]
    if case["commits"] and not subjects:
        problems.append("made no commit")
    problems += [
        f"commit does not start with `deps:`: {s}" for s in subjects if case["commits"] and not s.startswith("deps:")
    ]
    if not case["commits"] and subjects:
        problems.append(f"committed, which this case does not expect: {subjects}")
    if case.get("reply") and not re.search(case["reply"], reply):
        problems.append(f"the answer does not match {case['reply']}: {reply[:200]!r}")
    return problems


def git(directory: Path, *args: str) -> str:
    """Run git in a directory and return its stdout."""
    return subprocess.run(["git", *args], cwd=directory, capture_output=True, text=True, check=True).stdout


def run_case(case: dict[str, Any], agent: Agent) -> tuple[list[str], list[str]]:
    """Run one case in a throwaway repo with the given agent.

    Returns:
        The problems `judge` found, and the commands the agent ran (for the failure report).
    """
    with tempfile.TemporaryDirectory(prefix="ossiq-intent-") as tmp:
        repo = Path(tmp)
        shutil.copytree(
            PROJECTS / case["project"],
            repo,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("fix", "node_modules", ".venv", ".git"),
        )
        shutil.copytree(ROOT / "skills", repo / agent.skills_dir)
        (repo / ".gitignore").write_text("node_modules/\n.venv/\n.claude/\n.agents/\n__pycache__/\n", encoding="utf-8")
        git(repo, "init", "-q")
        git(repo, "-c", "user.name=intent", "-c", "user.email=intent@example.com", "add", "-A")
        git(repo, "-c", "user.name=intent", "-c", "user.email=intent@example.com", "commit", "-q", "-m", "base")
        base = git(repo, "rev-parse", "HEAD").strip()
        for argv in case["setup"]:
            subprocess.run(argv, cwd=repo, check=True, capture_output=True)

        # The skills run a bare `ossiq`: this checkout's, not whatever else is on PATH.
        venv_bin = ROOT / ".venv" / "bin"
        env = {**os.environ, "PATH": f"{venv_bin}{os.pathsep}{os.environ['PATH']}"}
        if agent.login_shell:
            # A login shell rebuilds PATH (macOS path_helper puts /opt/homebrew/bin first), so an installed release
            # shadowed this checkout's ossiq. zsh reads .zprofile after that, and a ZDOTDIR also skips the user's own.
            # Under .git, so the throwaway files never show up as the agent's changes.
            zdotdir = repo / ".git" / "zdotdir"
            zdotdir.mkdir()
            (zdotdir / ".zprofile").write_text(f'export PATH="{venv_bin}:$PATH"\n', encoding="utf-8")
            env["ZDOTDIR"] = str(zdotdir)
        env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = "intent"
        env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = "intent@example.com"
        try:
            run = subprocess.run(
                agent.argv,
                input=agent.prompt(case),
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            return [f"timed out after {TIMEOUT_SECONDS}s"], []
        commands, edited, reply = agent.read(run.stdout.splitlines())
        changed = sorted(
            set(git(repo, "diff", "--name-only", base).split())
            | set(git(repo, "ls-files", "-o", "--exclude-standard").split())
        )
        subjects = git(repo, "log", "--format=%s", f"{base}..HEAD").splitlines()
        return judge(case, commands, edited, changed, subjects, reply), commands


def main(argv: list[str]) -> int:
    """Run the named skills' cases (all when none is named) with one agent and print PASS or FAIL for each.

    Returns:
        The exit status: 0 when every case passed.
    """
    parser = argparse.ArgumentParser(description="Ask an agent for each ossiq skill by name and check what it did.")
    parser.add_argument("skills", nargs="*", help="skills to run (default: all)")
    parser.add_argument("--agent", choices=sorted(AGENTS), default="claude")
    args = parser.parse_args(argv)
    agent = AGENTS[args.agent]
    if not shutil.which(agent.argv[0]):
        print(f"the `{agent.argv[0]}` CLI is not on PATH", file=sys.stderr)
        return 2
    failed = 0
    for case in load_cases(args.skills):
        problems, commands = run_case(case, agent)
        print(f"{'FAIL' if problems else 'PASS'} {args.agent} {case.get('name', case['skill'])}")
        for problem in problems:
            print(f"  - {problem}")
        if problems:
            failed += 1
            print("  commands:", *commands, sep="\n    ")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
