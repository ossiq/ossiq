"""Tests for the `install skills` command."""

import json
import re
import shlex
import shutil
import subprocess
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest
from typer.main import get_command
from typer.testing import CliRunner

from ossiq.cli import app
from ossiq.commands import install
from ossiq.commands.install import SKILL_FRAGMENTS, SKILL_NAMES, Invocation, Runner
from ossiq.service.upgrade.models import APPLIED

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SKILLS = {name: f"# {name}\nbody\n" for name in SKILL_NAMES}
SERVER = ["/usr/local/bin/ossiq", "mcp"]
CLAUDE_ADD = ["/agents/claude", "mcp", "add", "--scope", "user", "ossiq", "--"]
CLAUDE_REMOVE = ["/agents/claude", "mcp", "remove", "--scope", "user", "ossiq"]
CODEX_ADD = ["/agents/codex", "mcp", "add", "ossiq", "--"]
OLD_TOKEN_ENTRY = {"command": "ossiq", "args": ["mcp"], "env": {"OSSIQ_GITHUB_TOKEN": "ghp_old_secret"}}

NPX_CACHE = PurePosixPath("/Users/dev/.npm/_npx/96e567c458e7803e/node_modules/@ossiq/cli-darwin-arm64/bin/ossiq/ossiq")
NPM_GLOBAL = PurePosixPath(
    "/opt/homebrew/lib/node_modules/@ossiq/cli/node_modules/@ossiq/cli-darwin-arm64/bin/ossiq/ossiq"
)
NPM_LOCAL = PurePosixPath("/home/dev/app/node_modules/@ossiq/cli-linux-x64/bin/ossiq/ossiq")
PNPM = PurePosixPath(
    "/home/dev/app/node_modules/.pnpm/@ossiq+cli-linux-x64@0.1.14/node_modules/@ossiq/cli-linux-x64/bin/ossiq/ossiq"
)
NPM_WINDOWS = PureWindowsPath(
    r"C:\Users\dev\AppData\Roaming\npm\node_modules\@ossiq\cli\node_modules\@ossiq\cli-win32-x64\bin\ossiq\ossiq.exe"
)


def use_home(tmp_path, monkeypatch):
    monkeypatch.setattr(install.Path, "home", classmethod(lambda cls: tmp_path))


def which_finds(monkeypatch, **found: str):
    monkeypatch.setattr(install.shutil, "which", lambda name: found.get(name))


@pytest.fixture(autouse=True)
def agent_cli(monkeypatch):
    """Find `claude` and `codex` under /agents and record what they are asked, so no test edits the real configs."""
    real_which = shutil.which
    monkeypatch.setattr(
        install.shutil, "which", lambda name: f"/agents/{name}" if name in ("claude", "codex") else real_which(name)
    )
    calls: list[list[str]] = []

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(install.subprocess, "run", run)
    return calls


@pytest.mark.parametrize("executable", [NPX_CACHE, NPM_GLOBAL, NPM_LOCAL, PNPM, NPM_WINDOWS])
def test_a_binary_from_any_npm_layout_runs_through_npx(executable):
    assert install.is_npm_binary(executable)
    assert install.detect_runner(executable, frozen=True, uvx_available=True) is Runner.NPX


@pytest.mark.parametrize(
    "executable",
    [PurePosixPath("/usr/local/bin/ossiq"), PurePosixPath("/home/dev/app/node_modules/other/bin/ossiq/ossiq")],
)
def test_a_standalone_binary_runs_as_bare_ossiq(executable):
    assert not install.is_npm_binary(executable)
    assert install.detect_runner(executable, frozen=True, uvx_available=True) is Runner.OSSIQ


def test_a_python_install_runs_through_uvx_when_uv_is_there():
    python = PurePosixPath("/Users/dev/.cache/uv/archive-v0/MFvk8Fo1OonRHFTC/bin/python")
    assert install.detect_runner(python, frozen=False, uvx_available=True) is Runner.UVX
    assert install.detect_runner(python, frozen=False, uvx_available=False) is Runner.OSSIQ


def test_uvx_invocation_keeps_the_path_entry_rather_than_its_symlink_target(tmp_path, monkeypatch):
    target = tmp_path / "Cellar" / "uv" / "0.12.10" / "bin" / "uvx"
    target.parent.mkdir(parents=True)
    target.touch()
    link = tmp_path / "bin" / "uvx"
    link.parent.mkdir()
    link.symlink_to(target)
    which_finds(monkeypatch, uvx=str(link))

    invocation = install.resolve_invocation(Runner.UVX)

    assert invocation.skill_command == "uvx ossiq"
    assert invocation.mcp_server() == [str(link), "ossiq", "mcp"]


def test_npx_invocation(monkeypatch):
    which_finds(monkeypatch, npx="/usr/local/bin/npx")
    monkeypatch.setattr(install.sys, "platform", "linux")

    invocation = install.resolve_invocation(Runner.NPX)

    assert invocation.skill_command == "npx --yes @ossiq/cli"
    assert invocation.mcp_server() == ["/usr/local/bin/npx", "--yes", "@ossiq/cli", "mcp"]


def test_npx_invocation_on_windows_goes_through_cmd(monkeypatch):
    which_finds(monkeypatch, npx=r"C:\Program Files\nodejs\npx.cmd")
    monkeypatch.setattr(install.sys, "platform", "win32")

    server = install.resolve_invocation(Runner.NPX).mcp_server()

    assert server == ["cmd", "/c", "npx", "--yes", "@ossiq/cli", "mcp"]


def test_runners_missing_from_path_are_written_by_name(monkeypatch):
    which_finds(monkeypatch)
    monkeypatch.setattr(install.sys, "platform", "linux")

    assert install.resolve_invocation(Runner.UVX).mcp_command == "uvx"
    assert install.resolve_invocation(Runner.NPX).mcp_command == "npx"


def test_bare_ossiq_starts_the_server_from_the_absolute_binary(tmp_path, monkeypatch):
    binary = tmp_path / "ossiq"
    binary.touch()
    which_finds(monkeypatch, ossiq=str(binary))

    assert install.resolve_invocation(Runner.OSSIQ) == Invocation("ossiq", str(binary.resolve()), ("mcp",))


def test_a_dev_checkout_overrides_the_runner():
    invocation = install.resolve_invocation(Runner.NPX, "/src/ossiq")

    assert invocation.skill_command == "uvx --from /src/ossiq --no-cache ossiq"
    # `--project`, not `--directory`: the server keeps the agent's folder as its default project_path.
    assert invocation.mcp_server() == ["uv", "run", "--project", "/src/ossiq", "ossiq", "mcp"]


def test_install_claude_writes_skills_and_registers_the_server_in_user_scope(tmp_path, agent_cli):
    assert install.install_claude(tmp_path, SKILLS, SERVER) == ["registered the ossiq MCP server with claude"]

    for name, content in SKILLS.items():
        assert (tmp_path / ".claude" / "skills" / name / "SKILL.md").read_text(encoding="utf-8") == content
    # `claude mcp add` refuses a name it holds, so a re-run takes the old entry out first.
    assert agent_cli == [CLAUDE_REMOVE, [*CLAUDE_ADD, *SERVER]]
    assert not (tmp_path / ".claude" / "mcp.json").exists()


def test_install_codex_writes_skills_and_registers_the_server(tmp_path, agent_cli):
    assert install.install_codex(tmp_path, SKILLS, SERVER) == ["registered the ossiq MCP server with codex"]

    for name, content in SKILLS.items():
        assert (tmp_path / ".codex" / "skills" / name / "SKILL.md").read_text(encoding="utf-8") == content
    assert agent_cli == [[*CODEX_ADD, *SERVER]]
    assert not (tmp_path / ".codex" / "mcp.json").exists()


def test_an_agent_missing_from_path_gets_the_command_to_run_instead(tmp_path, monkeypatch, agent_cli):
    which_finds(monkeypatch)

    notes = install.install_claude(tmp_path, SKILLS, SERVER) + install.install_codex(tmp_path, SKILLS, SERVER)

    assert agent_cli == []
    assert notes == [
        "claude is not on PATH, so the MCP server is not registered; once it is, run: "
        "claude mcp add --scope user ossiq -- /usr/local/bin/ossiq mcp",
        "codex is not on PATH, so the MCP server is not registered; once it is, run: "
        "codex mcp add ossiq -- /usr/local/bin/ossiq mcp",
    ]
    assert (tmp_path / ".claude" / "skills" / "ossiq-add" / "SKILL.md").exists()


@pytest.mark.parametrize("tool", ["claude", "codex"])
def test_the_entry_earlier_releases_wrote_to_mcp_json_is_removed_and_other_servers_stay(tmp_path, tool):
    path = tmp_path / f".{tool}" / "mcp.json"
    path.parent.mkdir(parents=True)
    servers = {"other": {"command": "other"}, "ossiq": {"command": "ossiq", "args": ["mcp"]}}
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")

    install.INSTALLERS[tool](tmp_path, SKILLS, SERVER)

    assert json.loads(path.read_text(encoding="utf-8")) == {"mcpServers": {"other": {"command": "other"}}}


def test_an_mcp_json_left_empty_is_deleted_and_its_old_token_reported(tmp_path):
    for tool in ("claude", "codex"):
        path = tmp_path / f".{tool}" / "mcp.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"mcpServers": {"ossiq": OLD_TOKEN_ENTRY}}), encoding="utf-8")

        notes = install.INSTALLERS[tool](tmp_path, SKILLS, SERVER)

        assert notes[-1] == f"removed the GitHub token an earlier install stored in {path}"
        assert not path.exists()


def test_the_agent_refusing_the_server_fails_the_install(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    refused = subprocess.CompletedProcess([], 1, "", "Invalid scope\n")
    monkeypatch.setattr(install.subprocess, "run", lambda argv, **kwargs: refused)

    result = CliRunner().invoke(app, ["install", "skills", "claude"])

    assert result.exit_code == 1
    assert "claude did not register the ossiq MCP server: Invalid scope" in result.stderr


def test_install_copilot_writes_skills(tmp_path):
    assert install.install_copilot(tmp_path, SKILLS, SERVER) == []
    for name, content in SKILLS.items():
        assert (tmp_path / ".copilot" / "skills" / name / "SKILL.md").read_text(encoding="utf-8") == content
    assert not (tmp_path / ".copilot" / "copilot-instructions.md").exists()


def test_install_copilot_removes_the_instructions_block_an_earlier_install_wrote(tmp_path):
    path = tmp_path / ".copilot" / "copilot-instructions.md"
    path.parent.mkdir(parents=True)
    old_block = f"{install.COPILOT_START}\n# the old single skill\n{install.COPILOT_END}"
    path.write_text(f"# My custom instructions\n\n{old_block}\n", encoding="utf-8")

    install.install_copilot(tmp_path, SKILLS, SERVER)
    install.install_copilot(tmp_path, SKILLS, SERVER)

    assert path.read_text(encoding="utf-8") == "# My custom instructions\n"


def test_install_copilot_deletes_an_instructions_file_that_held_only_the_block(tmp_path):
    path = tmp_path / ".copilot" / "copilot-instructions.md"
    path.parent.mkdir(parents=True)
    path.write_text(f"{install.COPILOT_START}\nold\n{install.COPILOT_END}\n", encoding="utf-8")

    install.install_copilot(tmp_path, SKILLS, SERVER)

    assert not path.exists()


def test_a_second_install_rewrites_the_skills(tmp_path):
    install.install_claude(tmp_path, SKILLS, SERVER)
    install.install_claude(tmp_path, {name: "updated\n" for name in SKILL_NAMES}, SERVER)

    assert (tmp_path / ".claude" / "skills" / "ossiq-add" / "SKILL.md").read_text(encoding="utf-8") == "updated\n"


def test_the_single_skill_of_earlier_releases_is_removed(tmp_path):
    legacy = tmp_path / ".claude" / "skills" / "ossiq"
    legacy.mkdir(parents=True)
    (legacy / "SKILL.md").write_text("---\nname: ossiq-dependency-check\n---\n", encoding="utf-8")

    install.install_claude(tmp_path, SKILLS, SERVER)

    assert not legacy.exists()


def test_a_folder_named_ossiq_that_is_not_ours_stays(tmp_path):
    mine = tmp_path / ".claude" / "skills" / "ossiq"
    mine.mkdir(parents=True)
    (mine / "SKILL.md").write_text("---\nname: my-own\n---\n", encoding="utf-8")

    install.install_claude(tmp_path, SKILLS, SERVER)

    assert (mine / "SKILL.md").read_text(encoding="utf-8") == "---\nname: my-own\n---\n"


def test_files_beside_the_single_skill_of_earlier_releases_keep_its_folder(tmp_path):
    legacy = tmp_path / ".claude" / "skills" / "ossiq"
    legacy.mkdir(parents=True)
    (legacy / "SKILL.md").write_text("---\nname: ossiq-dependency-check\n---\n", encoding="utf-8")
    (legacy / "notes.md").write_text("mine\n", encoding="utf-8")

    install.install_claude(tmp_path, SKILLS, SERVER)

    assert not (legacy / "SKILL.md").exists()
    assert (legacy / "notes.md").read_text(encoding="utf-8") == "mine\n"


def test_skills_command_unknown_tool_exits_nonzero():
    runner = CliRunner()
    result = runner.invoke(app, ["install", "skills", "bogus"])
    assert result.exit_code == 1


def test_skills_command_installs_single_tool(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    runner = CliRunner()
    result = runner.invoke(app, ["install", "skills", "claude"])
    assert result.exit_code == 0
    assert (tmp_path / ".claude" / "skills" / "ossiq-add" / "SKILL.md").exists()
    assert not (tmp_path / ".codex").exists()
    assert "ossiq-add, ossiq-status, ossiq-security, ossiq-upgrade" in result.stdout
    assert "Ask for a skill by name" in result.stdout


def test_skills_command_default_installs_all_tools(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    runner = CliRunner()
    result = runner.invoke(app, ["install", "skills"])
    assert result.exit_code == 0
    for tool in (".claude", ".codex", ".copilot"):
        for name in SKILL_NAMES:
            assert (tmp_path / tool / "skills" / name / "SKILL.md").exists()


def test_skills_command_does_not_ask_for_a_token(tmp_path, monkeypatch, agent_cli):
    use_home(tmp_path, monkeypatch)
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude"])  # no input: a prompt would abort

    assert result.exit_code == 0
    assert "GitHub token (leave blank" not in result.output
    assert "registered the ossiq MCP server with claude" in result.stdout
    assert not {"-e", "--env"} & set(agent_cli[-1])


def test_skills_command_scrubs_an_old_token_and_says_so(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    path = tmp_path / ".claude" / "mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"mcpServers": {"ossiq": OLD_TOKEN_ENTRY}}), encoding="utf-8")
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude"])

    assert not path.exists()
    assert f"removed the GitHub token an earlier install stored in {path}" in result.stdout


def test_skills_command_never_edits_the_legacy_config_file(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    legacy = tmp_path / ".ossiq" / "config"
    legacy.parent.mkdir(parents=True)
    legacy.write_text("OSSIQ_GITHUB_TOKEN=ghp_legacy\n", encoding="utf-8")
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude"])

    assert result.exit_code == 0, result.output
    assert legacy.read_text(encoding="utf-8") == "OSSIQ_GITHUB_TOKEN=ghp_legacy\n"


def skill_sources() -> dict[str, str]:
    """Every bundled source under data/skills/, keyed by `<folder>/<file>`."""
    return {
        **{f"{name}/SKILL.md": install.read_skill_source(name, "SKILL.md") for name in SKILL_NAMES},
        **{f"shared/{name}.md": install.read_skill_source("shared", f"{name}.md") for name in SKILL_FRAGMENTS},
    }


def normalize(text: str) -> str:
    """Join wrapped lines, so a phrase can be matched wherever the source breaks it."""
    return " ".join(text.split())


@pytest.fixture(scope="module")
def rendered() -> dict[str, str]:
    return install.render_skills("ossiq")


# What each skill must say. A fragment's heading is the proof that it was pasted in.
FRAGMENT_HEADINGS = {
    "no_raw_installs": "## Dependencies change only through OSS IQ",
    "session_loop": "## The session loop",
}
FRAGMENTS_OF = {
    "ossiq-add": {"no_raw_installs"},
    "ossiq-status": set(),
    "ossiq-security": {"no_raw_installs", "session_loop"},
    "ossiq-upgrade": {"no_raw_installs", "session_loop"},
}
RULES_OF = {
    "ossiq-add": [
        "run the gate and follow its verdict",
        "Never pass `--force`",
        "ask before you install",
        # `status` cannot name a block that .ossiq.yaml caused.
        "Tell the engineer the `reason`, which says why",
    ],
    "ossiq-status": ["changes no file", "never report them as free of CVEs"],
    "ossiq-security": [
        "--update-strategy security",
        "Ask the engineer before you exempt one",
        "--override <package>==<fix>",
        "Do not pass `--allow-partial`",
        "never call the project free of CVEs",
    ],
    "ossiq-upgrade": ["ask the engineer which tier", "--to <name>@<range>", "BLOCKED"],
}


@pytest.mark.parametrize("name", SKILL_NAMES)
def test_each_rendered_skill_is_named_after_its_folder_and_leaves_no_placeholder(rendered, name):
    assert rendered[name].startswith(f"---\nname: {name}\n")
    assert "{{" not in rendered[name]


@pytest.mark.parametrize("name", SKILL_NAMES)
def test_each_skill_carries_exactly_the_shared_rules_it_needs(rendered, name):
    for fragment, heading in FRAGMENT_HEADINGS.items():
        assert (heading in rendered[name]) == (fragment in FRAGMENTS_OF[name])


@pytest.mark.parametrize("name", SKILL_NAMES)
def test_each_skill_states_its_own_rules(rendered, name):
    text = normalize(rendered[name])
    for rule in RULES_OF[name]:
        assert rule in text


@pytest.mark.parametrize("name", ["ossiq-security", "ossiq-upgrade"])
def test_the_session_loop_names_every_state_that_waits_for_the_agent(rendered, name):
    assert [status for status in APPLIED if f"`{status}`" not in rendered[name]] == []


@pytest.mark.parametrize("name", SKILL_NAMES)
def test_a_skill_stays_short_enough_to_load_for_one_intent(rendered, name):
    assert len(rendered[name].splitlines()) <= 100


def test_every_skill_source_runs_ossiq_through_the_placeholder():
    for path, content in skill_sources().items():
        # A bare `ossiq <subcommand>` fails for anyone who runs ossiq through uvx or npx, and a literal
        # uvx would send npm users to a runner they may not have.
        assert not re.search(r"(`|^)ossiq ", content, re.MULTILINE), path
        assert "uvx" not in content, path


def ossiq_command_lines(text: str) -> list[str]:
    """Every `ossiq …` command a skill spells out, whether in a code block or between backticks."""
    return re.findall(r"(?:^|`)(ossiq [^`\n]*)", text, re.MULTILINE)


def unknown_words(line: str) -> list[str]:
    """The subcommands and options of an `ossiq …` line that the CLI does not have."""
    command = get_command(app)
    unknown = []
    for token in shlex.split(line)[1:]:
        subcommands = getattr(command, "commands", None)
        if token.startswith("--"):
            known = {opt for param in command.params for opt in (*param.opts, *param.secondary_opts)}
            if token.split("=")[0] not in known:
                unknown.append(token)
        elif subcommands is not None:  # still in a command group: the next word must name a subcommand
            if token in subcommands:
                command = subcommands[token]
            else:
                unknown.append(token)
                break  # what follows belongs to a command that does not exist
    return unknown


@pytest.mark.parametrize("name", SKILL_NAMES)
def test_every_command_a_skill_names_exists_in_the_cli(rendered, name):
    lines = ossiq_command_lines(rendered[name])
    assert lines
    assert {line: unknown_words(line) for line in lines if unknown_words(line)} == {}


def test_the_checker_catches_a_made_up_flag_and_a_made_up_subcommand():
    assert unknown_words("ossiq upgrade start --toward foo@5") == ["--toward"]
    assert unknown_words("ossiq upgrade begin <project_path>") == ["begin"]
    assert unknown_words("ossiq upgrade start <project_path> --update-strategy security") == []


def test_the_committed_skills_sh_copies_equal_the_render():
    expected = install.render_skills("ossiq", install.SKILLS_SH_NOTE)
    committed = PROJECT_ROOT / "skills"

    assert sorted(path.name for path in committed.iterdir()) == sorted(expected), "run `just skills-render`"
    for name, content in expected.items():
        assert (committed / name / "SKILL.md").read_text(encoding="utf-8") == content, (
            f"run `just skills-render`: {name}"
        )


def test_a_skill_installed_for_npx_runs_every_command_through_npx(rendered):
    npx = install.render_skills("npx --yes @ossiq/cli")

    assert "npx --yes @ossiq/cli check <package>[@range] --format agent" in npx["ossiq-add"]
    assert "npx --yes @ossiq/cli upgrade plan <project_path> --format agent" in npx["ossiq-status"]
    assert all(install.SKILL_COMMAND_PLACEHOLDER not in text for text in npx.values())
    assert "npx" not in rendered["ossiq-add"]


def test_render_skill_pastes_the_fragments_before_it_fills_the_command():
    text = install.render_skill("{{no_raw_installs}}\n{{path_note}}", "npx --yes @ossiq/cli", note="NOTE")

    assert "`npx --yes @ossiq/cli add`" in text
    assert text.endswith("NOTE")
    assert "{{" not in text


def test_skills_command_via_npx_writes_npx_commands_and_entry(tmp_path, monkeypatch, agent_cli):
    use_home(tmp_path, monkeypatch)
    which_finds(monkeypatch, npx="/usr/local/bin/npx", claude="/agents/claude")
    monkeypatch.setattr(install.sys, "platform", "linux")
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude", "--via", "npx"])

    assert result.exit_code == 0
    skill = (tmp_path / ".claude" / "skills" / "ossiq-status" / "SKILL.md").read_text(encoding="utf-8")
    assert "npx --yes @ossiq/cli status <project_path> --format agent" in skill
    assert agent_cli[-1] == [*CLAUDE_ADD, "/usr/local/bin/npx", "--yes", "@ossiq/cli", "mcp"]
    assert "the skills run ossiq as: npx --yes @ossiq/cli" in result.stdout


def test_skills_command_detects_a_binary_installed_from_npm(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    monkeypatch.setattr(install.sys, "frozen", True, raising=False)
    monkeypatch.setattr(install.sys, "executable", str(NPX_CACHE))
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude"])

    assert result.exit_code == 0
    skill = (tmp_path / ".claude" / "skills" / "ossiq-add" / "SKILL.md").read_text(encoding="utf-8")
    assert "npx --yes @ossiq/cli check <package>" in skill


def test_skills_command_rejects_via_together_with_dev(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude", "--via", "npx", "--dev", "/src/ossiq"])

    assert result.exit_code == 1
    assert "cannot be combined" in result.stderr
    assert not (tmp_path / ".claude").exists()


def test_install_hooks_registers_each_agent_once_and_keeps_other_hooks(tmp_path):
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    other = {"matcher": "Bash", "hooks": [{"type": "command", "command": "./mine.sh"}]}
    settings.write_text(json.dumps({"permissions": {"allow": []}, "hooks": {"PreToolUse": [other]}}))
    runner = CliRunner()

    for _ in range(2):
        result = runner.invoke(app, ["install", "hooks", "all", str(tmp_path), "--via", "ossiq"])
        assert result.exit_code == 0, result.output

    claude = json.loads(settings.read_text())
    commands = [h["command"] for group in claude["hooks"]["PreToolUse"] for h in group["hooks"]]
    assert commands == ["./mine.sh", "ossiq hook --agent claude"]
    assert claude["permissions"] == {"allow": []}
    codex = json.loads((tmp_path / ".codex" / "hooks.json").read_text())
    assert [h["command"] for group in codex["hooks"]["PreToolUse"] for h in group["hooks"]] == [
        "ossiq hook --agent codex"
    ]
    assert codex["hooks"]["PreToolUse"][0]["hooks"][0]["statusMessage"] == "OSS IQ dependency check"
    copilot = json.loads((tmp_path / ".github" / "hooks" / "ossiq.json").read_text())
    assert copilot["hooks"]["preToolUse"][0]["bash"] == "ossiq hook --agent copilot"
    assert "/hooks" in result.output


def test_install_hooks_from_a_dev_checkout_never_rebuilds_it(tmp_path):
    result = CliRunner().invoke(app, ["install", "hooks", "claude", str(tmp_path), "--dev", "/src/ossiq"])

    assert result.exit_code == 0, result.output
    settings = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    (group,) = settings["hooks"]["PreToolUse"]
    assert group["hooks"][0]["command"] == "uv run --project /src/ossiq ossiq hook --agent claude"


def test_install_hooks_refuses_an_unknown_agent(tmp_path):
    result = CliRunner().invoke(app, ["install", "hooks", "cursor", str(tmp_path)])

    assert result.exit_code == 1
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("tool", "remove"),
    [("claude", CLAUDE_REMOVE), ("codex", ["/agents/codex", "mcp", "remove", "ossiq"])],
)
def test_uninstall_takes_out_the_skills_and_the_server(tmp_path, agent_cli, tool, remove):
    install.INSTALLERS[tool](tmp_path, SKILLS, SERVER)
    agent_cli.clear()
    skills_dir = tmp_path / f".{tool}" / "skills"

    notes = install.UNINSTALLERS[tool](tmp_path)

    assert agent_cli == [remove]
    assert list(skills_dir.iterdir()) == []
    assert notes == [f"removed from {skills_dir}: {', '.join(SKILL_NAMES)}", f"{tool}: removed the ossiq MCP server"]


@pytest.mark.parametrize("tool", ["claude", "codex"])
def test_uninstall_clears_what_earlier_releases_left(tmp_path, tool):
    legacy = tmp_path / f".{tool}" / "skills" / "ossiq"
    legacy.mkdir(parents=True)
    (legacy / "SKILL.md").write_text("---\nname: ossiq-dependency-check\n---\n", encoding="utf-8")
    config = tmp_path / f".{tool}" / "mcp.json"
    servers = {"other": {"command": "other"}, "ossiq": OLD_TOKEN_ENTRY}
    config.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")

    notes = install.UNINSTALLERS[tool](tmp_path)

    assert not legacy.exists()
    assert json.loads(config.read_text(encoding="utf-8")) == {"mcpServers": {"other": {"command": "other"}}}
    assert notes[0].endswith(": ossiq")
    assert notes[-1] == f"removed the GitHub token an earlier install stored in {config}"


def test_uninstall_keeps_what_the_user_made(tmp_path):
    skills_dir = tmp_path / ".claude" / "skills"
    (skills_dir / "ossiq").mkdir(parents=True)
    (skills_dir / "ossiq" / "SKILL.md").write_text("---\nname: my-own\n---\n", encoding="utf-8")
    install.install_claude(tmp_path, SKILLS, SERVER)
    (skills_dir / "ossiq-add" / "notes.md").write_text("mine\n", encoding="utf-8")

    install.uninstall_claude(tmp_path)

    left = sorted(path.relative_to(skills_dir).as_posix() for path in skills_dir.rglob("*.md"))
    assert left == ["ossiq-add/notes.md", "ossiq/SKILL.md"]


def test_uninstall_drops_a_linked_skill_folder_and_keeps_what_it_points_at(tmp_path):
    source = tmp_path / "checkout" / "ossiq-add"
    source.mkdir(parents=True)
    (source / "SKILL.md").write_text("committed\n", encoding="utf-8")
    link = tmp_path / ".claude" / "skills" / "ossiq-add"
    link.parent.mkdir(parents=True)
    link.symlink_to(source)

    install.uninstall_claude(tmp_path)

    assert not link.is_symlink()
    assert (source / "SKILL.md").read_text(encoding="utf-8") == "committed\n"


def test_uninstall_with_no_agent_on_path_names_the_command_to_run(tmp_path, monkeypatch, agent_cli):
    which_finds(monkeypatch)

    notes = install.uninstall_claude(tmp_path)

    assert agent_cli == []
    assert notes == [
        f"no ossiq skills in {tmp_path / '.claude' / 'skills'}",
        "claude is not on PATH, so the MCP server is not removed; once it is, run: "
        "claude mcp remove --scope user ossiq",
    ]


def test_an_agent_that_removes_nothing_is_quoted_and_is_no_failure(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    refused = subprocess.CompletedProcess([], 1, "", 'No MCP server named "ossiq" in user scope\n')
    monkeypatch.setattr(install.subprocess, "run", lambda argv, **kwargs: refused)

    result = CliRunner().invoke(app, ["uninstall", "skills", "claude"])

    assert result.exit_code == 0
    assert 'claude removed no ossiq MCP server: No MCP server named "ossiq" in user scope' in result.stdout


def test_uninstall_copilot_removes_the_skills_and_the_old_instructions_block(tmp_path):
    install.install_copilot(tmp_path, SKILLS, SERVER)
    path = tmp_path / ".copilot" / "copilot-instructions.md"
    path.write_text(f"# Mine\n\n{install.COPILOT_START}\nold\n{install.COPILOT_END}\n", encoding="utf-8")

    notes = install.uninstall_copilot(tmp_path)

    assert path.read_text(encoding="utf-8") == "# Mine\n"
    assert list((tmp_path / ".copilot" / "skills").iterdir()) == []
    assert notes[-1] == "removed the ossiq block from copilot-instructions.md"


def test_uninstall_skills_defaults_to_all_tools(tmp_path, monkeypatch, agent_cli):
    use_home(tmp_path, monkeypatch)
    runner = CliRunner()
    runner.invoke(app, ["install", "skills"])
    agent_cli.clear()

    result = runner.invoke(app, ["uninstall", "skills"])

    assert result.exit_code == 0, result.output
    assert list(tmp_path.glob(".*/skills/*")) == []
    assert [call[0] for call in agent_cli] == ["/agents/claude", "/agents/codex"]


@pytest.mark.parametrize("command", ["skills", "hooks"])
def test_uninstall_refuses_an_unknown_tool(tmp_path, monkeypatch, agent_cli, command):
    use_home(tmp_path, monkeypatch)

    result = CliRunner().invoke(app, ["uninstall", command, "cursor"])

    assert result.exit_code == 1
    assert "Unknown tool 'cursor'" in result.stderr
    assert agent_cli == []


def test_uninstall_hooks_removes_only_what_install_added(tmp_path):
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    # Another tool's `hook --agent` command, so the marker alone must not decide.
    other = {"matcher": "Bash", "hooks": [{"type": "command", "command": "other hook --agent claude"}]}
    before = {"permissions": {"allow": []}, "hooks": {"PreToolUse": [other]}}
    settings.write_text(json.dumps(before), encoding="utf-8")
    runner = CliRunner()
    runner.invoke(app, ["install", "hooks", "all", str(tmp_path), "--via", "ossiq"])

    first = runner.invoke(app, ["uninstall", "hooks", "all", str(tmp_path)])
    second = runner.invoke(app, ["uninstall", "hooks", "all", str(tmp_path)])

    assert first.exit_code == second.exit_code == 0
    assert json.loads(settings.read_text(encoding="utf-8")) == before
    assert not (tmp_path / ".codex" / "hooks.json").exists()
    assert not (tmp_path / ".github" / "hooks" / "ossiq.json").exists()
    assert "removed the ossiq hook for codex" in first.output
    assert "no ossiq hook for claude" in second.output
