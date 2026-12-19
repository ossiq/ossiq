"""Tests for hook.py: what the agent hook refuses, and the answer it gives each agent."""

import io
import json
import subprocess
import sys

import pytest

from ossiq import hook
from ossiq.hook import (
    ADD_REASON,
    CHANGE_REASON,
    LOCKFILE_REASON,
    REMOVE_REASON,
    UNREADABLE_REASON,
    blocked_command,
    blocked_edit,
    judge,
    patched,
)

MANIFEST = json.dumps({"scripts": {"test": "jest"}, "dependencies": {"lodash": "^4.0.0"}}, indent=2)
PYPROJECT = '[project]\nname = "demo"\ndependencies = [\n    "requests>=2",\n]\n'


@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ("npm install left-pad", ADD_REASON),
        ("npm i -D typescript", ADD_REASON),
        ("npm --prefix web add react", ADD_REASON),
        ("CI=1 sudo /usr/bin/npm install lodash", ADD_REASON),
        ("cd app && pnpm add -D vite", ADD_REASON),
        ("pnpm install lodash", ADD_REASON),
        ("echo done\nuv add requests", ADD_REASON),
        ("uv pip install requests", ADD_REASON),
        ("uv pip install git+https://github.com/a/b", ADD_REASON),
        ("npm update", CHANGE_REASON),
        ("pnpm update --latest", CHANGE_REASON),
        ("pnpm -r up --latest", CHANGE_REASON),
        ("pnpm -w add lodash", ADD_REASON),
        ("npx npm-check-updates -u", CHANGE_REASON),
        ("ncu --upgrade", CHANGE_REASON),
        ("uv lock --upgrade-package=requests", CHANGE_REASON),
        ("uv sync -U", CHANGE_REASON),
        ("npm uninstall lodash", REMOVE_REASON),
        ("uv remove requests", REMOVE_REASON),
        ("npm install lodash 2>&1 | tail -20", ADD_REASON),
    ],
)
def test_commands_that_change_dependencies_are_refused(command: str, reason: str) -> None:
    assert blocked_command(command) == reason


@pytest.mark.parametrize(
    "command",
    [
        "npm ci",
        "npm install",
        "npm install 2>&1 | tail -20",
        "pnpm install 2>/dev/null",
        "npm install --omit dev",
        "npm install --audit false --loglevel error",
        "uv pip install --python-version 3.12 -r requirements.txt",
        "pnpm install --frozen-lockfile",
        "uv sync --all-extras",
        "uv lock",
        "npm install -g serve",
        "npm test",
        "npm run update",
        "npx npm-check-updates",
        "uv run pytest",
        "uv pip install -e .",
        "uv pip install -r requirements.txt",
        "pip install requests",
        "yarn add react",
        'git commit -m "deps: npm install lodash"',
        "cat <<EOF > notes.md\nnpm install lodash\nEOF",
        "echo 'unbalanced",
        "",
    ],
)
def test_restores_scripts_and_other_managers_pass(command: str) -> None:
    assert blocked_command(command) is None


@pytest.mark.parametrize(
    ("path", "before", "after", "reason"),
    [
        ("package-lock.json", "{}", "{}", LOCKFILE_REASON),
        ("x/uv.lock", None, "", LOCKFILE_REASON),
        ("package.json", MANIFEST, MANIFEST.replace("jest", "vitest"), None),
        ("package.json", MANIFEST, MANIFEST.replace("^4.0.0", "^5.0.0"), CHANGE_REASON),
        ("package.json", MANIFEST, "{ not json", UNREADABLE_REASON),
        ("package.json", None, MANIFEST, None),
        ("pyproject.toml", PYPROJECT, PYPROJECT + "[tool.ruff]\nline-length = 100\n", None),
        ("pyproject.toml", PYPROJECT, PYPROJECT.replace("requests>=2", "requests>=3"), CHANGE_REASON),
        ("pyproject.toml", PYPROJECT, PYPROJECT + '[tool.uv.sources]\nrequests = { path = "../r" }\n', CHANGE_REASON),
        ("README.md", "a", "b", None),
    ],
)
def test_an_edit_is_refused_only_when_it_changes_what_gets_installed(path, before, after, reason) -> None:
    assert blocked_edit(path, before, after) == reason


@pytest.fixture
def project(tmp_path):
    (tmp_path / "package.json").write_text(MANIFEST, encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    return tmp_path


def payload(project, tool: str, **args) -> dict:
    return {"cwd": str(project), "tool_name": tool, "tool_input": args}


def test_claude_edit_and_write_are_judged_against_the_file_on_disk(project) -> None:
    path = str(project / "package.json")

    assert judge(payload(project, "Edit", file_path=path, old_string="^4.0.0", new_string="^5.0.0")) == CHANGE_REASON
    assert judge(payload(project, "Edit", file_path=path, old_string="jest", new_string="vitest")) is None
    assert judge(payload(project, "Write", file_path=path, content="{}")) == CHANGE_REASON
    assert judge(payload(project, "Edit", file_path=path, old_string="absent", new_string="x")) == UNREADABLE_REASON


def test_a_manifest_no_session_can_change_is_left_alone(tmp_path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "package.json").write_text(MANIFEST, encoding="utf-8")
    (tmp_path / "yarn.lock").write_text("", encoding="utf-8")

    assert judge(payload(tmp_path, "Write", file_path="package.json", content="{}")) is None


def test_a_workspace_manifest_is_covered_by_the_root_lockfile(project) -> None:
    package = project / "packages" / "a"
    package.mkdir(parents=True)
    (package / "package.json").write_text(MANIFEST, encoding="utf-8")

    assert judge(payload(project, "Write", file_path="packages/a/package.json", content="{}")) == CHANGE_REASON


def test_codex_patch_hunks_are_applied_before_judging(project) -> None:
    def patch(old: str, new: str) -> str:
        return f"*** Begin Patch\n*** Update File: package.json\n@@\n-    {old}\n+    {new}\n*** End Patch"

    scripts = patch('"test": "jest"', '"test": "vitest"')
    deps = patch('"lodash": "^4.0.0"', '"lodash": "^5.0.0"')
    stale = patch('"lodash": "^1.0.0"', '"lodash": "^5.0.0"')

    assert judge(payload(project, "apply_patch", command=scripts)) is None
    assert judge(payload(project, "apply_patch", command=deps)) == CHANGE_REASON
    assert judge(payload(project, "apply_patch", command=stale)) == UNREADABLE_REASON
    lockfile = "*** Begin Patch\n*** Delete File: package-lock.json\n*** End Patch"
    assert judge(payload(project, "apply_patch", command=lockfile)) == LOCKFILE_REASON


def test_a_patch_hunk_can_add_lines_after_a_header_or_at_the_end() -> None:
    assert patched("a\nb\nc\n", ["@@ a", "+x"]) == "a\nx\nb\nc\n"
    assert patched("a\n", ["@@", "+b"]) == "a\nb\n"
    assert patched("a\n", ["@@ zzz", "+b"]) is None


def test_copilot_args_arrive_as_a_json_string(project) -> None:
    args = json.dumps({"path": str(project / "package.json"), "old_str": "^4.0.0", "new_str": "^5.0.0"})

    assert judge({"toolName": "edit", "toolArgs": args, "cwd": str(project)}) == CHANGE_REASON
    assert judge({"toolName": "bash", "toolArgs": json.dumps({"command": "npm i x"})}) == ADD_REASON
    assert judge({"toolName": "view", "toolArgs": "{}"}) is None


def run_hook(agent: str, stdin: str, monkeypatch, capsys) -> str:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    assert hook.main(["--agent", agent]) == 0
    return capsys.readouterr().out


@pytest.mark.parametrize(
    ("agent", "expected"),
    [
        (
            "claude",
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": ADD_REASON,
                }
            },
        ),
        ("copilot", {"permissionDecision": "deny", "permissionDecisionReason": ADD_REASON}),
    ],
)
def test_each_agent_gets_its_own_deny_shape(agent, expected, monkeypatch, capsys) -> None:
    stdin = json.dumps({"tool_name": "Bash", "tool_input": {"command": "npm install x"}})

    assert json.loads(run_hook(agent, stdin, monkeypatch, capsys)) == expected


@pytest.mark.parametrize("stdin", ["", "not json", "[]", '{"tool_name": "Bash", "tool_input": "{"}'])
def test_a_payload_it_cannot_read_passes(stdin, monkeypatch, capsys) -> None:
    assert run_hook("claude", stdin, monkeypatch, capsys) == ""


def test_the_console_entry_answers_the_hook_without_loading_the_cli() -> None:
    probe = (
        "import sys, io; sys.argv = ['ossiq', 'hook']\n"
        "sys.stdin = io.StringIO('{}')\n"
        "from ossiq.__main__ import main\n"
        "try: main()\n"
        "except SystemExit: pass\n"
        "print(sorted(m for m in sys.modules if m.startswith('ossiq') or m == 'typer'))\n"
    )

    result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=True)

    assert result.stdout.strip() == "['ossiq', 'ossiq.__main__', 'ossiq.hook']"
