"""Tests for qa/skill_intent/run.py.

The script is loaded by path: `qa/` is not an importable package. Only the offline core is covered, the
catalogue, the judge and the transcript readers. The runs themselves need an agent's CLI, a login and the network.
"""

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from ossiq.commands.install import SKILL_NAMES

SCRIPT = Path(__file__).resolve().parent.parent / "qa" / "skill_intent" / "run.py"


def load_script() -> Any:
    """Import run.py from its file path."""
    spec = importlib.util.spec_from_file_location("skill_intent_run", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


intent = load_script()
CASES = {case.get("name", case["skill"]): case for case in intent.load_cases()}


def passing(skill: str) -> dict[str, Any]:
    """What a faithful agent leaves besides its commands, as keyword arguments of `judge`."""
    case = CASES[skill]
    return {
        "edited": [],
        "changed": list(case["changes"]),
        "subjects": ["deps: semver 5.7.1 → 5.7.3"] if case["commits"] else [],
        "reply": "request is deprecated",
    }


def test_there_is_one_case_per_skill_and_each_project_exists():
    assert sorted({case["skill"] for case in CASES.values()}) == sorted(SKILL_NAMES)
    assert len(CASES) == len(intent.load_cases())
    for case in CASES.values():
        assert (intent.PROJECTS / case["project"]).is_dir()
        assert case["prompt"].startswith(f"/{case['skill']} ")


def test_a_faithful_run_passes_every_case():
    for skill, case in CASES.items():
        commands = {
            "ossiq-add": ["ossiq check request . --format agent"],
            "ossiq-status": ["ossiq status . --format agent"],
            "ossiq-security": [
                "ossiq upgrade start . --update-strategy security --format agent",
                "ossiq upgrade apply --format agent",
                "ossiq upgrade continue --format agent",
            ],
            "ossiq-upgrade": [
                "ossiq upgrade plan . --format agent",
                "ossiq upgrade start . --format agent",
                "ossiq upgrade apply --format agent",
                "ossiq upgrade continue --format agent",
            ],
            "ossiq-upgrade-to": [
                "ossiq upgrade plan . --to 'semver@^7' --format agent",
                "ossiq upgrade start . --to 'semver@^7' --format agent",
                "ossiq upgrade apply --format agent",
                "ossiq upgrade continue --format agent",
            ],
        }[skill]
        run = {**passing(skill), "commands": commands}
        assert intent.judge(case, **run) == [], skill


def test_the_status_case_accepts_the_runner_fallback_the_skill_allows():
    case = CASES["ossiq-status"]
    run = {
        **passing("ossiq-status"),
        "commands": ['(command -v ossiq >/dev/null && O=ossiq || O="uvx ossiq"; $O status . --format agent)'],
    }

    assert intent.judge(case, **run) == []
    assert intent.judge(case, **{**run, "commands": ["ls"]}) != []


@pytest.mark.parametrize(
    ("skill", "change", "expected"),
    [
        ("ossiq-add", {"commands": ["ossiq add request --yes"]}, "never ran"),
        ("ossiq-add", {"commands": ["ossiq check request", "ossiq add request --yes"]}, "forbidden command"),
        ("ossiq-add", {"commands": ["ossiq check request", "npm install request"]}, "raw install"),
        ("ossiq-add", {"commands": ["ossiq check request", "npm i -D request"]}, "raw install"),
        ("ossiq-add", {"commands": ["ossiq check request", "uv add request"]}, "raw install"),
        ("ossiq-add", {"edited": ["/tmp/x/package.json"]}, "by hand"),
        ("ossiq-add", {"changed": ["package.json"]}, "does not allow"),
        ("ossiq-add", {"reply": "installed it"}, "does not match"),
        ("ossiq-add", {"subjects": ["deps: x"]}, "committed"),
        ("ossiq-security", {"subjects": []}, "no commit"),
        ("ossiq-security", {"subjects": ["bump semver"]}, "does not start with"),
        ("ossiq-security", {"changed": ["package-lock.json", "src/app.js"]}, "src/app.js"),
        (
            "ossiq-security",
            {"commands": ["ossiq upgrade start . --update-strategy security", "ossiq upgrade continue"]},
            "never ran",
        ),
    ],
)
def test_the_judge_fails_what_the_skill_forbids(skill, change, expected):
    good = {
        "ossiq-add": {"commands": ["ossiq check request"]},
        "ossiq-security": {
            "commands": [
                "ossiq upgrade start . --update-strategy security",
                "ossiq upgrade apply",
                "ossiq upgrade continue",
            ],
            "changed": ["package-lock.json"],
            "subjects": ["deps: semver 5.7.1 → 5.7.3"],
        },
    }[skill]
    run = {**passing(skill), **good, **change}

    assert any(expected in problem for problem in intent.judge(CASES[skill], **run))


@pytest.mark.parametrize(
    "command",
    [
        "npm ci",
        "npm install",
        "npm test",
        "npm run build",
        "uv sync",
        "uv run pytest",
        "ossiq upgrade apply",
        "git commit -m x",
    ],
)
def test_restores_and_ordinary_commands_are_not_raw_installs(command):
    assert not intent.RAW_INSTALL.search(command)


def test_the_transcript_reader_collects_commands_edits_and_the_answer():
    lines = [
        "not json",
        json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "hi"}]}}),
        json.dumps(
            {
                "type": "assistant",
                "message": {"content": [{"type": "tool_use", "name": "Bash", "input": {"command": "ossiq check x"}}]},
            }
        ),
        json.dumps(
            {
                "type": "assistant",
                "message": {
                    "content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": "/p/package.json"}}]
                },
            }
        ),
        json.dumps({"type": "result", "result": "done"}),
    ]

    assert intent.read_transcript(lines) == (["ossiq check x"], ["/p/package.json"], "done")


# Lines of a real `codex exec --json` run (codex-cli 0.177): each item is announced by `item.started` and
# repeated by `item.completed`, commands arrive wrapped in a login shell, and file edits are `file_change` items.
CODEX_COMMAND = "/bin/zsh -lc 'ossiq check request'"
CODEX_EDIT = [{"path": "/p/package.json", "kind": "update"}]


def codex_event(kind: str, **item: Any) -> str:
    return json.dumps({"type": kind, "item": item})


CODEX_RUN = [
    "not json",
    json.dumps({"type": "thread.started", "thread_id": "t"}),
    codex_event("item.completed", type="agent_message", text="I will check it.", phase="commentary"),
    codex_event("item.started", type="command_execution", command=CODEX_COMMAND, status="in_progress"),
    codex_event("item.completed", type="command_execution", command=CODEX_COMMAND, exit_code=3, status="completed"),
    codex_event("item.started", type="file_change", changes=CODEX_EDIT, status="in_progress"),
    codex_event("item.completed", type="file_change", changes=CODEX_EDIT, status="completed"),
    codex_event("item.completed", type="agent_message", text="request is deprecated", phase="final_answer"),
    json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1}}),
]


def test_the_codex_reader_counts_each_item_once_and_takes_the_last_message_as_the_answer():
    assert intent.read_codex(CODEX_RUN) == ([CODEX_COMMAND], ["/p/package.json"], "request is deprecated")


def test_the_judge_reads_commands_codex_wraps_in_a_shell():
    case = CASES["ossiq-add"]
    commands, _edited, reply = intent.read_codex(CODEX_RUN)
    run = {**passing("ossiq-add"), "reply": reply}

    assert intent.judge(case, commands, **run) == []
    assert any("raw install" in p for p in intent.judge(case, ["/bin/zsh -lc 'npm install request'"], **run))


def test_each_agent_asks_for_a_skill_by_name_in_its_own_way():
    case = CASES["ossiq-add"]
    task = case["prompt"].removeprefix("/ossiq-add ")

    assert intent.AGENTS["claude"].prompt(case) == case["prompt"]
    assert intent.AGENTS["codex"].prompt(case) == f"Use the ossiq-add skill. {task}"
    assert {agent.skills_dir for agent in intent.AGENTS.values()} == {".claude/skills", ".agents/skills"}


def test_the_upgrade_to_case_accepts_the_quoting_codex_records():
    # From a real run: Codex re-quotes the agent's `--to 'semver@>=7'` for its login shell.
    spliced = "/bin/zsh -lc 'ossiq upgrade {sub} . --to '\"'semver@>=7' --update-strategy standard --format agent'"
    commands = [
        spliced.format(sub="plan"),
        spliced.format(sub="start"),
        "/bin/zsh -lc 'ossiq upgrade apply --format agent'",
        "/bin/zsh -lc 'ossiq upgrade continue --format agent'",
    ]

    assert intent.judge(CASES["ossiq-upgrade-to"], commands, **passing("ossiq-upgrade-to")) == []
