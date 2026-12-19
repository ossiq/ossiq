"""Tests for the `install skills` command."""

import json
import re
import shlex
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest
from typer.main import get_command
from typer.testing import CliRunner

from ossiq.cli import app
from ossiq.commands import install
from ossiq.commands.install import SKILL_FRAGMENTS, SKILL_NAMES, Invocation, Runner

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SKILLS = {name: f"# {name}\nbody\n" for name in SKILL_NAMES}
MCP_ENTRY = {"command": "/usr/local/bin/ossiq", "args": ["mcp"]}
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
    assert invocation.mcp_entry() == {"command": str(link), "args": ["ossiq", "mcp"]}


def test_npx_invocation(monkeypatch):
    which_finds(monkeypatch, npx="/usr/local/bin/npx")
    monkeypatch.setattr(install.sys, "platform", "linux")

    invocation = install.resolve_invocation(Runner.NPX)

    assert invocation.skill_command == "npx --yes @ossiq/cli"
    assert invocation.mcp_entry() == {"command": "/usr/local/bin/npx", "args": ["--yes", "@ossiq/cli", "mcp"]}


def test_npx_invocation_on_windows_goes_through_cmd(monkeypatch):
    which_finds(monkeypatch, npx=r"C:\Program Files\nodejs\npx.cmd")
    monkeypatch.setattr(install.sys, "platform", "win32")

    entry = install.resolve_invocation(Runner.NPX).mcp_entry()

    assert entry == {"command": "cmd", "args": ["/c", "npx", "--yes", "@ossiq/cli", "mcp"]}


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
    assert invocation.mcp_entry() == {"command": "uv", "args": ["run", "--directory", "/src/ossiq", "ossiq", "mcp"]}


def test_merge_mcp_config_creates_new_file(tmp_path):
    path = tmp_path / "mcp.json"
    assert install.merge_mcp_config(path, MCP_ENTRY) is False
    config = json.loads(path.read_text(encoding="utf-8"))
    assert config["mcpServers"]["ossiq"] == MCP_ENTRY


def test_merge_mcp_config_preserves_existing_entries(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {"other": {"command": "other"}}}), encoding="utf-8")
    install.merge_mcp_config(path, MCP_ENTRY)
    config = json.loads(path.read_text(encoding="utf-8"))
    assert config["mcpServers"]["other"] == {"command": "other"}
    assert config["mcpServers"]["ossiq"] == MCP_ENTRY


@pytest.mark.parametrize("dev_path", [None, "/dev/checkout"])
@pytest.mark.parametrize("runner", list(Runner))
def test_the_mcp_entry_never_carries_a_token(runner, dev_path):
    assert "env" not in install.resolve_invocation(runner, dev_path).mcp_entry()


def test_merge_mcp_config_scrubs_a_token_an_earlier_install_stored(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {"ossiq": OLD_TOKEN_ENTRY}}), encoding="utf-8")

    assert install.merge_mcp_config(path, MCP_ENTRY) is True

    text = path.read_text(encoding="utf-8")
    assert "ghp_old_secret" not in text
    assert "env" not in json.loads(text)["mcpServers"]["ossiq"]


def test_install_claude_writes_skills_and_mcp(tmp_path):
    assert install.install_claude(tmp_path, SKILLS, MCP_ENTRY) is None
    for name, content in SKILLS.items():
        assert (tmp_path / ".claude" / "skills" / name / "SKILL.md").read_text(encoding="utf-8") == content
    config = json.loads((tmp_path / ".claude" / "mcp.json").read_text(encoding="utf-8"))
    assert config["mcpServers"]["ossiq"] == MCP_ENTRY


def test_install_codex_writes_skills_and_mcp(tmp_path):
    assert install.install_codex(tmp_path, SKILLS, MCP_ENTRY) is None
    for name, content in SKILLS.items():
        assert (tmp_path / ".codex" / "skills" / name / "SKILL.md").read_text(encoding="utf-8") == content
    config = json.loads((tmp_path / ".codex" / "mcp.json").read_text(encoding="utf-8"))
    assert config["mcpServers"]["ossiq"] == MCP_ENTRY


def test_installers_report_which_file_they_scrubbed(tmp_path):
    for tool, relative in (("claude", ".claude/mcp.json"), ("codex", ".codex/mcp.json")):
        path = tmp_path / relative
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"mcpServers": {"ossiq": OLD_TOKEN_ENTRY}}), encoding="utf-8")

        assert install.INSTALLERS[tool](tmp_path, SKILLS, MCP_ENTRY) == path


def test_install_copilot_writes_skills(tmp_path):
    assert install.install_copilot(tmp_path, SKILLS, MCP_ENTRY) is None
    for name, content in SKILLS.items():
        assert (tmp_path / ".copilot" / "skills" / name / "SKILL.md").read_text(encoding="utf-8") == content
    assert not (tmp_path / ".copilot" / "copilot-instructions.md").exists()


def test_install_copilot_removes_the_instructions_block_an_earlier_install_wrote(tmp_path):
    path = tmp_path / ".copilot" / "copilot-instructions.md"
    path.parent.mkdir(parents=True)
    old_block = f"{install.COPILOT_START}\n# the old single skill\n{install.COPILOT_END}"
    path.write_text(f"# My custom instructions\n\n{old_block}\n", encoding="utf-8")

    install.install_copilot(tmp_path, SKILLS, MCP_ENTRY)
    install.install_copilot(tmp_path, SKILLS, MCP_ENTRY)

    assert path.read_text(encoding="utf-8") == "# My custom instructions\n"


def test_install_copilot_deletes_an_instructions_file_that_held_only_the_block(tmp_path):
    path = tmp_path / ".copilot" / "copilot-instructions.md"
    path.parent.mkdir(parents=True)
    path.write_text(f"{install.COPILOT_START}\nold\n{install.COPILOT_END}\n", encoding="utf-8")

    install.install_copilot(tmp_path, SKILLS, MCP_ENTRY)

    assert not path.exists()


def test_a_second_install_rewrites_the_skills(tmp_path):
    install.install_claude(tmp_path, SKILLS, MCP_ENTRY)
    install.install_claude(tmp_path, {name: "updated\n" for name in SKILL_NAMES}, MCP_ENTRY)

    assert (tmp_path / ".claude" / "skills" / "ossiq-add" / "SKILL.md").read_text(encoding="utf-8") == "updated\n"


def test_the_single_skill_of_earlier_releases_is_removed(tmp_path):
    legacy = tmp_path / ".claude" / "skills" / "ossiq"
    legacy.mkdir(parents=True)
    (legacy / "SKILL.md").write_text("---\nname: ossiq-dependency-check\n---\n", encoding="utf-8")

    install.install_claude(tmp_path, SKILLS, MCP_ENTRY)

    assert not legacy.exists()


def test_a_folder_named_ossiq_that_is_not_ours_stays(tmp_path):
    mine = tmp_path / ".claude" / "skills" / "ossiq"
    mine.mkdir(parents=True)
    (mine / "SKILL.md").write_text("---\nname: my-own\n---\n", encoding="utf-8")

    install.install_claude(tmp_path, SKILLS, MCP_ENTRY)

    assert (mine / "SKILL.md").read_text(encoding="utf-8") == "---\nname: my-own\n---\n"


def test_files_beside_the_single_skill_of_earlier_releases_keep_its_folder(tmp_path):
    legacy = tmp_path / ".claude" / "skills" / "ossiq"
    legacy.mkdir(parents=True)
    (legacy / "SKILL.md").write_text("---\nname: ossiq-dependency-check\n---\n", encoding="utf-8")
    (legacy / "notes.md").write_text("mine\n", encoding="utf-8")

    install.install_claude(tmp_path, SKILLS, MCP_ENTRY)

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


def test_skills_command_does_not_ask_for_a_token(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude"])  # no input: a prompt would abort

    assert result.exit_code == 0
    assert "GitHub token (leave blank" not in result.output
    config = json.loads((tmp_path / ".claude" / "mcp.json").read_text(encoding="utf-8"))
    assert "env" not in config["mcpServers"]["ossiq"]


def test_skills_command_points_at_the_login(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude"])

    assert "ossiq auth login" in result.stdout


def test_skills_command_no_longer_stores_a_token_passed_on_the_command_line(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude", "--github-token", "ghp_abc"])

    assert result.exit_code == 0
    assert "no longer stored" in result.stderr
    config_text = (tmp_path / ".claude" / "mcp.json").read_text(encoding="utf-8")
    assert "ghp_abc" not in config_text
    assert not list(tmp_path.rglob("config"))  # no config file written anywhere under home


def test_skills_command_scrubs_an_old_token_and_says_so(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    path = tmp_path / ".claude" / "mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"mcpServers": {"ossiq": OLD_TOKEN_ENTRY}}), encoding="utf-8")
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude"])

    assert "ghp_old_secret" not in path.read_text(encoding="utf-8")
    assert f"removed the GitHub token an earlier install stored in {path}" in result.stdout


def test_skills_command_never_edits_the_legacy_config_file(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    legacy = tmp_path / ".ossiq" / "config"
    legacy.parent.mkdir(parents=True)
    legacy.write_text("OSSIQ_GITHUB_TOKEN=ghp_legacy\n", encoding="utf-8")
    runner = CliRunner()

    runner.invoke(app, ["install", "skills", "claude", "--github-token", "ghp_abc"])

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
    "github_login": "## When OSS IQ asks for a GitHub login",
}
FRAGMENTS_OF = {
    # `check` and `add` never start a GitHub login, so ossiq-add has no use for the login steps.
    "ossiq-add": {"no_raw_installs"},
    "ossiq-status": {"github_login"},
    "ossiq-security": {"no_raw_installs", "session_loop", "github_login"},
    "ossiq-upgrade": {"no_raw_installs", "session_loop", "github_login"},
}
RULES_OF = {
    "ossiq-add": ["run the gate and follow its verdict", "Never pass `--force`", "ask before you install"],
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


def test_skills_command_via_npx_writes_npx_commands_and_entry(tmp_path, monkeypatch):
    use_home(tmp_path, monkeypatch)
    which_finds(monkeypatch, npx="/usr/local/bin/npx")
    monkeypatch.setattr(install.sys, "platform", "linux")
    runner = CliRunner()

    result = runner.invoke(app, ["install", "skills", "claude", "--via", "npx"])

    assert result.exit_code == 0
    skill = (tmp_path / ".claude" / "skills" / "ossiq-status" / "SKILL.md").read_text(encoding="utf-8")
    assert "npx --yes @ossiq/cli status <project_path> --format agent" in skill
    config = json.loads((tmp_path / ".claude" / "mcp.json").read_text(encoding="utf-8"))
    assert config["mcpServers"]["ossiq"] == {"command": "/usr/local/bin/npx", "args": ["--yes", "@ossiq/cli", "mcp"]}
    assert "the skills run ossiq as: npx --yes @ossiq/cli" in result.stdout
    assert "npx --yes @ossiq/cli auth login" in result.stdout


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
    copilot = json.loads((tmp_path / ".github" / "hooks" / "ossiq.json").read_text())
    assert copilot["hooks"]["preToolUse"][0]["bash"] == "ossiq hook --agent copilot"
    assert "/hooks" in result.output


def test_install_hooks_refuses_an_unknown_agent(tmp_path):
    result = CliRunner().invoke(app, ["install", "hooks", "cursor", str(tmp_path)])

    assert result.exit_code == 1
    assert list(tmp_path.iterdir()) == []
