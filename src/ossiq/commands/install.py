"""Install and uninstall the ossiq skills, MCP server and hooks for AI coding tools."""

import json
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum
from importlib.resources import files
from pathlib import Path, PurePath
from typing import Annotated, Any

import typer

install_app = typer.Typer(name="install", help="Install ossiq integrations for AI coding tools.")
uninstall_app = typer.Typer(name="uninstall", help="Remove ossiq integrations from AI coding tools.")

COPILOT_START = "<!-- ossiq-skill:start -->"
COPILOT_END = "<!-- ossiq-skill:end -->"
TOKEN_ENV_KEY = "OSSIQ_GITHUB_TOKEN"


SKILL_COMMAND_PLACEHOLDER = "{{ossiq}}"
SKILL_NOTE_PLACEHOLDER = "{{path_note}}"
SKILL_NAMES = ("ossiq-add", "ossiq-status", "ossiq-security", "ossiq-upgrade")
# Paragraphs shared by several skills, kept in data/skills/shared/ and pasted in as `{{<name>}}`.
SKILL_FRAGMENTS = ("no_raw_installs", "session_loop")
# The committed skills.sh copies run a bare `ossiq`, which an engineer may not have on PATH.
SKILLS_SH_NOTE = " Not on PATH? Use `uvx ossiq` in its place."
# The single skill earlier releases wrote to `skills/ossiq/`; it names itself, so we never delete a user's folder.
LEGACY_SKILL_MARKER = "name: ossiq-dependency-check"
NPM_PACKAGE = "@ossiq/cli"
HOOK_MATCHER = "Bash|Edit|Write"
# Every OSS IQ hook entry holds this, however the command in front of it is spelled.
HOOK_MARKER = " hook --agent "
# The check is instant, but a first `uvx` or `npx` run downloads ossiq, and Codex lets a timed-out call through.
HOOK_TIMEOUT_SECONDS = 60
CLAUDE_MCP_REMOVE = ("claude", "mcp", "remove", "--scope", "user", "ossiq")
CODEX_MCP_REMOVE = ("codex", "mcp", "remove", "ossiq")


class Runner(StrEnum):
    """How the installed skill and MCP server start ossiq."""

    UVX = "uvx"
    NPX = "npx"
    OSSIQ = "ossiq"


@dataclass(frozen=True)
class Invocation:
    """The command the skill text runs, and the command that starts the MCP server."""

    skill_command: str
    mcp_command: str
    mcp_args: tuple[str, ...]

    def mcp_server(self) -> list[str]:
        """Return the command line that starts the MCP server, program first."""
        return [self.mcp_command, *self.mcp_args]


def is_npm_binary(executable: PurePath) -> bool:
    """Tell whether a frozen executable was unpacked from an npm platform package.

    Every npm layout (npx cache, global, local, pnpm) keeps the binary under
    `node_modules/@ossiq/cli-<target>/`, the names `packaging/npm/build_npm_packages.py` publishes.
    """
    parts = executable.parts
    return any(
        parts[index : index + 2] == ("node_modules", "@ossiq") and parts[index + 2].startswith("cli-")
        for index in range(len(parts) - 2)
    )


def detect_runner(executable: PurePath, frozen: bool, uvx_available: bool) -> Runner:
    """Pick the runner for the channel the running ossiq was installed from.

    A persistent install still gets its channel's runner, which works from any directory; `uvx`
    already prefers a copy installed with `uv tool install`.

    Args:
        executable: `sys.executable` of the running process.
        frozen: Whether this is the PyInstaller binary rather than a Python install.
        uvx_available: Whether `uvx` is on PATH.
    """
    if frozen:
        return Runner.NPX if is_npm_binary(executable) else Runner.OSSIQ
    return Runner.UVX if uvx_available else Runner.OSSIQ


def resolve_ossiq_binary() -> str:
    """Return an absolute path to the running ossiq executable.

    Agent harnesses routinely spawn MCP servers from non-interactive subshells with a
    sanitised PATH, so a bare ``ossiq`` command is not reliably resolvable. Prefer an
    absolute path, falling back to the bare name only when one cannot be determined.
    """
    found = shutil.which("ossiq")
    if found:
        return str(Path(found).resolve())

    argv0 = Path(sys.argv[0])
    if argv0.name.startswith("ossiq") and argv0.exists():
        return str(argv0.resolve())

    return "ossiq"


def resolve_invocation(runner: Runner, dev_path: str | None = None) -> Invocation:
    """Build the one invocation that both the skill text and the MCP entry use.

    `uvx` and `npx` are stored as the PATH entry `shutil.which` finds, not its symlink target:
    Homebrew's target is a versioned Cellar directory that the next upgrade deletes.

    Args:
        runner: The channel to run ossiq through; ignored when `dev_path` is given.
        dev_path: A local ossiq checkout to run instead of a release.
    """
    if dev_path:
        return Invocation(
            skill_command=f"uvx --from {dev_path} --no-cache ossiq",
            mcp_command="uv",
            # Not `--directory`: the server must start in the agent's folder, its default project_path.
            mcp_args=("run", "--project", dev_path, "ossiq", "mcp"),
        )
    if runner is Runner.UVX:
        return Invocation("uvx ossiq", shutil.which("uvx") or "uvx", ("ossiq", "mcp"))
    if runner is Runner.NPX:
        skill_command = f"npx --yes {NPM_PACKAGE}"
        if sys.platform == "win32":
            # Node refuses to spawn a .cmd shim such as npx.cmd without a shell.
            return Invocation(skill_command, "cmd", ("/c", "npx", "--yes", NPM_PACKAGE, "mcp"))
        return Invocation(skill_command, shutil.which("npx") or "npx", ("--yes", NPM_PACKAGE, "mcp"))
    return Invocation("ossiq", resolve_ossiq_binary(), ("mcp",))


def render_skill(content: str, command: str, note: str = "") -> str:
    """Fill the shared fragments, the path note and the command that runs ossiq into a skill's text.

    Args:
        content: A skill source, with `{{<fragment>}}`, `{{path_note}}` and `{{ossiq}}` placeholders.
        command: What runs ossiq in every command line.
        note: Text for `{{path_note}}`; empty unless the copy is committed for skills.sh.
    """
    # Fragments go first: they hold `{{ossiq}}` too.
    for name in SKILL_FRAGMENTS:
        content = content.replace("{{" + name + "}}", read_skill_source("shared", f"{name}.md").rstrip("\n"))
    return content.replace(SKILL_NOTE_PLACEHOLDER, note).replace(SKILL_COMMAND_PLACEHOLDER, command)


def read_skill_source(*parts: str) -> str:
    """Read a bundled skill source from `ossiq/data/skills/`, e.g. `("ossiq-add", "SKILL.md")`."""
    return files("ossiq.data").joinpath("skills", *parts).read_text(encoding="utf-8")


def render_skills(command: str, note: str = "") -> dict[str, str]:
    """Render the four skills, keyed by folder name.

    Args:
        command: What runs ossiq in every command line.
        note: Text for `{{path_note}}`; see `render_skill`.
    """
    return {name: render_skill(read_skill_source(name, "SKILL.md"), command, note) for name in SKILL_NAMES}


def write_skill_file(skill_dir: Path, content: str) -> None:
    """Write SKILL.md into one skill's folder."""
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(content, encoding="utf-8")


def write_skills(skills_dir: Path, skills: dict[str, str]) -> None:
    """Write each skill into its own folder of a tool's skills directory, and remove the earlier single one."""
    remove_legacy_skill(skills_dir)
    for name, content in skills.items():
        write_skill_file(skills_dir / name, content)


def remove_skill_file(skill_dir: Path) -> bool:
    """Delete a skill's SKILL.md, and its folder when nothing else is in it.

    Returns:
        Whether there was a skill to remove.
    """
    # A linked folder (skills.sh, a checkout) goes as a link: what it points at is not ours to delete.
    if skill_dir.is_symlink():
        skill_dir.unlink()
        return True
    skill_file = skill_dir / "SKILL.md"
    if not skill_file.is_file():
        return False
    skill_file.unlink()
    with suppress(OSError):  # files the user put beside it keep the folder
        skill_dir.rmdir()
    return True


def remove_legacy_skill(skills_dir: Path) -> bool:
    """Remove the single `ossiq` skill of earlier releases.

    Only when its SKILL.md still names itself `ossiq-dependency-check`: a folder of the same name that
    someone else made is left alone.

    Returns:
        Whether it was there.
    """
    legacy = skills_dir / "ossiq" / "SKILL.md"
    if not (legacy.is_file() and LEGACY_SKILL_MARKER in legacy.read_text(encoding="utf-8")):
        return False
    return remove_skill_file(legacy.parent)


def remove_skills(skills_dir: Path) -> str:
    """Remove every OSS IQ skill from a tool's skills directory.

    Returns:
        The line that tells the user what happened.
    """
    removed = ["ossiq"] if remove_legacy_skill(skills_dir) else []
    removed += [name for name in SKILL_NAMES if remove_skill_file(skills_dir / name)]
    if not removed:
        return f"no ossiq skills in {skills_dir}"
    return f"removed from {skills_dir}: {', '.join(removed)}"


def remove_legacy_mcp_entry(path: Path) -> list[str]:
    """Take the ossiq server out of the mcp.json that earlier releases wrote, keeping every other entry.

    Neither Claude Code nor Codex reads that file. A file left holding nothing is deleted.

    Returns:
        A line to show the user when the entry held a GitHub token that an earlier version stored under its `env`.
    """
    if not path.exists():
        return []
    config = json.loads(path.read_text(encoding="utf-8"))
    entry = config.get("mcpServers", {}).pop("ossiq", None)
    if entry is None:
        return []
    if config == {"mcpServers": {}}:
        path.unlink()
    else:
        path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    if TOKEN_ENV_KEY not in (entry.get("env") or {}):
        return []
    return [f"removed the GitHub token an earlier install stored in {path}"]


def register_mcp_server(add: list[str], remove: list[str] | None = None) -> str:
    """Register the ossiq MCP server through the agent's own CLI, which owns the config file it goes in.

    Args:
        add: The agent's command that adds the server, its program name first.
        remove: The command to run first, for an agent whose `add` refuses a name it already holds.

    Returns:
        The line that tells the user what happened.

    Raises:
        typer.Exit: The agent refused the server.
    """
    agent = add[0]
    binary = shutil.which(agent)
    if binary is None:
        return f"{agent} is not on PATH, so the MCP server is not registered; once it is, run: {shlex.join(add)}"
    if remove:
        subprocess.run([binary, *remove[1:]], capture_output=True, check=False)  # fails when there is none
    result = subprocess.run([binary, *add[1:]], capture_output=True, text=True, check=False)
    if result.returncode:
        reason = (result.stderr or result.stdout).strip()
        typer.echo(f"{agent} did not register the ossiq MCP server: {reason}", err=True)
        raise typer.Exit(1)
    return f"registered the ossiq MCP server with {agent}"


def unregister_mcp_server(remove: tuple[str, ...]) -> str:
    """Remove the ossiq MCP server through the agent's own CLI.

    Args:
        remove: The agent's command that removes the server, its program name first.

    Returns:
        The line that tells the user what happened. A refusal is no error: there may be nothing to remove.
    """
    agent = remove[0]
    binary = shutil.which(agent)
    if binary is None:
        return f"{agent} is not on PATH, so the MCP server is not removed; once it is, run: {shlex.join(remove)}"
    result = subprocess.run([binary, *remove[1:]], capture_output=True, text=True, check=False)
    if result.returncode:
        return f"{agent} removed no ossiq MCP server: {(result.stderr or result.stdout).strip()}"
    # `codex mcp remove` exits 0 with nothing to remove too, so only its own words say what happened.
    return f"{agent}: {result.stdout.strip() or 'removed the ossiq MCP server'}"


def install_claude(home: Path, skills: dict[str, str], server: list[str]) -> list[str]:
    """Install the skills, and the MCP server in Claude Code's user scope (`mcpServers` in ~/.claude.json).

    Returns:
        The lines to show the user.
    """
    write_skills(home / ".claude" / "skills", skills)
    add = ["claude", "mcp", "add", "--scope", "user", "ossiq", "--", *server]
    notes = [register_mcp_server(add, list(CLAUDE_MCP_REMOVE))]
    return notes + remove_legacy_mcp_entry(home / ".claude" / "mcp.json")


def install_codex(home: Path, skills: dict[str, str], server: list[str]) -> list[str]:
    """Install the skills, and the MCP server in Codex's `[mcp_servers.ossiq]` (~/.codex/config.toml).

    Returns:
        The lines to show the user.
    """
    write_skills(home / ".codex" / "skills", skills)
    notes = [register_mcp_server(["codex", "mcp", "add", "ossiq", "--", *server])]  # `add` replaces an entry
    return notes + remove_legacy_mcp_entry(home / ".codex" / "mcp.json")


def install_copilot(home: Path, skills: dict[str, str], server: list[str]) -> list[str]:
    """Install the skills into GitHub Copilot's skills directory.

    Copilot has no stdio MCP registry of its own, so only skills are written, and there is nothing
    to report.
    """
    write_skills(home / ".copilot" / "skills", skills)
    remove_copilot_instructions_block(home)
    return []


def remove_copilot_instructions_block(home: Path) -> bool:
    """Take out the block earlier releases put into `copilot-instructions.md`.

    It carries the old single skill, which would contradict the new ones.

    Returns:
        Whether there was a block.
    """
    path = home / ".copilot" / "copilot-instructions.md"
    if not path.exists():
        return False
    text = path.read_text(encoding="utf-8")
    block = re.compile(re.escape(COPILOT_START) + r".*?" + re.escape(COPILOT_END) + r"\n*", re.DOTALL)
    cleaned = block.sub("", text).rstrip()
    if cleaned == text.rstrip():
        return False
    if cleaned:
        path.write_text(cleaned + "\n", encoding="utf-8")
    else:  # nothing else in the file means we created it: don't leave an empty one behind
        path.unlink()
    return True


INSTALLERS = {"claude": install_claude, "codex": install_codex, "copilot": install_copilot}


def uninstall_claude(home: Path) -> list[str]:
    """Remove the skills, and the MCP server from Claude Code's user scope.

    Returns:
        The lines to show the user.
    """
    notes = [remove_skills(home / ".claude" / "skills"), unregister_mcp_server(CLAUDE_MCP_REMOVE)]
    return notes + remove_legacy_mcp_entry(home / ".claude" / "mcp.json")


def uninstall_codex(home: Path) -> list[str]:
    """Remove the skills, and the MCP server from Codex's config.

    Returns:
        The lines to show the user.
    """
    notes = [remove_skills(home / ".codex" / "skills"), unregister_mcp_server(CODEX_MCP_REMOVE)]
    return notes + remove_legacy_mcp_entry(home / ".codex" / "mcp.json")


def uninstall_copilot(home: Path) -> list[str]:
    """Remove the skills from GitHub Copilot, and the instructions block of earlier releases.

    Returns:
        The lines to show the user.
    """
    notes = [remove_skills(home / ".copilot" / "skills")]
    if remove_copilot_instructions_block(home):
        notes.append("removed the ossiq block from copilot-instructions.md")
    return notes


UNINSTALLERS = {"claude": uninstall_claude, "codex": uninstall_codex, "copilot": uninstall_copilot}


def resolve_targets(tool: str, registry: Mapping[str, object]) -> list[str]:
    """Expand the TOOL argument of an install or uninstall command.

    Args:
        tool: A tool's name, or `all`.
        registry: The command's per-tool functions, keyed by name.

    Raises:
        typer.Exit: The name is not in the registry.
    """
    if tool == "all":
        return list(registry)
    if tool not in registry:
        typer.echo(f"Unknown tool '{tool}'. Choose from: {', '.join(registry)}, all", err=True)
        raise typer.Exit(1)
    return [tool]


@install_app.command("skills")
def skills(
    tool: Annotated[str, typer.Argument(help="Tool to install for: claude|codex|copilot|all")] = "all",
    dev: Annotated[
        str | None,
        typer.Option("--dev", help="Path to local ossiq source for development (skips PyPI)"),
    ] = None,
    via: Annotated[
        Runner | None,
        typer.Option(
            "--via",
            help="How the skill and MCP server run ossiq: uvx, npx, or a bare `ossiq` on PATH "
            "(default: the channel this command was run from)",
        ),
    ] = None,
) -> None:
    """Install the four ossiq skills and the local MCP server for AI coding tools.

    The skills are ossiq-add, ossiq-status, ossiq-security and ossiq-upgrade.
    """
    targets = resolve_targets(tool, INSTALLERS)
    if via and dev:
        typer.echo("--via and --dev cannot be combined: --dev always runs your checkout through uv.", err=True)
        raise typer.Exit(1)

    runner = via or detect_runner(Path(sys.executable), getattr(sys, "frozen", False), shutil.which("uvx") is not None)
    invocation = resolve_invocation(runner, dev)
    rendered = render_skills(invocation.skill_command)
    home = Path.home()

    for name in targets:
        notes = INSTALLERS[name](home, rendered, invocation.mcp_server())
        typer.echo(f"installed ossiq skills for {name}: {', '.join(SKILL_NAMES)}")
        for note in notes:
            typer.echo(note)
    typer.echo(f"the skills run ossiq as: {invocation.skill_command}")
    typer.echo(
        "\nAsk for a skill by name to be sure it is used (/ossiq-add in Claude Code, or 'use the ossiq-add skill').\n"
        "Whether an agent picks one up on its own depends on its model."
    )


@uninstall_app.command("skills")
def uninstall_skills(
    tool: Annotated[str, typer.Argument(help="Tool to remove from: claude|codex|copilot|all")] = "all",
) -> None:
    """Remove the ossiq skills and the MCP server from AI coding tools."""
    for name in resolve_targets(tool, UNINSTALLERS):
        for note in UNINSTALLERS[name](Path.home()):
            typer.echo(note)


def strip_hook_entries(groups: list[dict[str, Any]]) -> int:
    """Drop the OSS IQ entries from a list of hook groups, in place, and any group that leaves empty.

    Returns:
        How many entries were dropped.
    """
    removed = 0
    for group in groups:
        entries = group.get("hooks", [])
        # The name too: another tool may well have a `hook --agent` command of its own.
        group["hooks"] = [
            entry
            for entry in entries
            if not (HOOK_MARKER in entry.get("command", "") and "ossiq" in entry.get("command", ""))
        ]
        removed += len(entries) - len(group["hooks"])
    groups[:] = [group for group in groups if group["hooks"]]
    return removed


def merge_hook_config(path: Path, matcher: str, command: str) -> None:
    """Register the OSS IQ pre-tool hook in a Claude Code or Codex settings file, keeping every other hook.

    An earlier OSS IQ entry is replaced, so installing twice leaves one.
    """
    config = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    groups = config.setdefault("hooks", {}).setdefault("PreToolUse", [])
    strip_hook_entries(groups)
    entry = {
        "type": "command",
        "command": command,
        "timeout": HOOK_TIMEOUT_SECONDS,
        # Codex's /hooks list has no other name for a hook: without this it reads "Unnamed hook".
        "statusMessage": "OSS IQ dependency check",
    }
    groups.append({"matcher": matcher, "hooks": [entry]})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


def remove_hook_config(path: Path) -> bool:
    """Take the OSS IQ pre-tool hook out of a Claude Code or Codex settings file, keeping everything else.

    A file left holding nothing is deleted.

    Returns:
        Whether there was an OSS IQ entry to remove.
    """
    if not path.exists():
        return False
    config = json.loads(path.read_text(encoding="utf-8"))
    groups = config.get("hooks", {}).get("PreToolUse", [])
    if not strip_hook_entries(groups):
        return False
    if not groups:
        del config["hooks"]["PreToolUse"]
    if not config["hooks"]:
        del config["hooks"]
    if config:
        path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    else:
        path.unlink()
    return True


def install_claude_hook(project: Path, command: str) -> Path:
    path = project / ".claude" / "settings.json"
    merge_hook_config(path, HOOK_MATCHER, command)
    return path


def install_codex_hook(project: Path, command: str) -> Path:
    # `Edit` and `Write` are Codex's aliases for `apply_patch`.
    path = project / ".codex" / "hooks.json"
    merge_hook_config(path, HOOK_MATCHER, command)
    return path


def install_copilot_hook(project: Path, command: str) -> Path:
    """Write OSS IQ's own hook file, which Copilot reads beside the others in `.github/hooks/`."""
    path = project / ".github" / "hooks" / "ossiq.json"
    entry = {"type": "command", "bash": command, "powershell": command, "timeoutSec": HOOK_TIMEOUT_SECONDS}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "hooks": {"preToolUse": [entry]}}, indent=2) + "\n", encoding="utf-8")
    return path


HOOK_INSTALLERS = {"claude": install_claude_hook, "codex": install_codex_hook, "copilot": install_copilot_hook}


def uninstall_claude_hook(project: Path) -> Path | None:
    path = project / ".claude" / "settings.json"
    return path if remove_hook_config(path) else None


def uninstall_codex_hook(project: Path) -> Path | None:
    path = project / ".codex" / "hooks.json"
    return path if remove_hook_config(path) else None


def uninstall_copilot_hook(project: Path) -> Path | None:
    """Delete OSS IQ's own hook file; the others in `.github/hooks/` stay."""
    path = project / ".github" / "hooks" / "ossiq.json"
    if not path.exists():
        return None
    path.unlink()
    return path


HOOK_UNINSTALLERS = {"claude": uninstall_claude_hook, "codex": uninstall_codex_hook, "copilot": uninstall_copilot_hook}


@install_app.command("hooks")
def hooks(
    tool: Annotated[str, typer.Argument(help="Agent to install for: claude|codex|copilot|all")] = "all",
    project_path: Annotated[str, typer.Argument(help="The project whose agents get the hook")] = ".",
    dev: Annotated[
        str | None,
        typer.Option("--dev", help="Path to local ossiq source for development (skips PyPI)"),
    ] = None,
    via: Annotated[
        Runner | None,
        typer.Option("--via", help="How the hook runs ossiq: uvx, npx, or a bare `ossiq` on PATH"),
    ] = None,
) -> None:
    """Install the agent hook that denies raw package-manager commands and manifest edits in a project.

    It points the agent to `ossiq add` and `ossiq upgrade` instead, and covers npm, pnpm and uv.
    """
    targets = resolve_targets(tool, HOOK_INSTALLERS)
    if via and dev:
        typer.echo("--via and --dev cannot be combined: --dev always runs your checkout through uv.", err=True)
        raise typer.Exit(1)
    runner = via or detect_runner(Path(sys.executable), getattr(sys, "frozen", False), shutil.which("uvx") is not None)
    # A hook runs before every command, against a timeout: a checkout must not rebuild each time, as skills do.
    command = f"uv run --project {shlex.quote(dev)} ossiq" if dev else resolve_invocation(runner).skill_command
    for name in targets:
        path = HOOK_INSTALLERS[name](Path(project_path), f"{command} hook --agent {name}")
        typer.echo(f"installed the ossiq hook for {name}: {path}")
    if "codex" in targets:
        typer.echo("\nCodex runs a project hook only after you trust it: open Codex in this project and run /hooks.")


@uninstall_app.command("hooks")
def uninstall_hooks(
    tool: Annotated[str, typer.Argument(help="Agent to remove from: claude|codex|copilot|all")] = "all",
    project_path: Annotated[str, typer.Argument(help="The project whose agents lose the hook")] = ".",
) -> None:
    """Remove the ossiq agent hook from a project, keeping every other hook."""
    for name in resolve_targets(tool, HOOK_UNINSTALLERS):
        path = HOOK_UNINSTALLERS[name](Path(project_path))
        typer.echo(
            f"removed the ossiq hook for {name}: {path}" if path else f"no ossiq hook for {name} in {project_path}"
        )
