"""Install the ossiq skills, MCP server and hooks for AI coding tools."""

import json
import re
import shutil
import sys
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum
from importlib.resources import files
from pathlib import Path, PurePath
from typing import Annotated

import typer

install_app = typer.Typer(name="install", help="Install ossiq integrations for AI coding tools.")

COPILOT_START = "<!-- ossiq-skill:start -->"
COPILOT_END = "<!-- ossiq-skill:end -->"
TOKEN_ENV_KEY = "OSSIQ_GITHUB_TOKEN"


SKILL_COMMAND_PLACEHOLDER = "{{ossiq}}"
SKILL_NOTE_PLACEHOLDER = "{{path_note}}"
SKILL_NAMES = ("ossiq-add", "ossiq-status", "ossiq-security", "ossiq-upgrade")
# Paragraphs shared by several skills, kept in data/skills/shared/ and pasted in as `{{<name>}}`.
SKILL_FRAGMENTS = ("no_raw_installs", "session_loop", "github_login")
# The committed skills.sh copies run a bare `ossiq`, which an engineer may not have on PATH.
SKILLS_SH_NOTE = " Not on PATH? Use `uvx ossiq` in its place."
# The single skill earlier releases wrote to `skills/ossiq/`; it names itself, so we never delete a user's folder.
LEGACY_SKILL_MARKER = "name: ossiq-dependency-check"
NPM_PACKAGE = "@ossiq/cli"
HOOK_MATCHER = "Bash|Edit|Write"
# Every OSS IQ hook entry holds this, however the command in front of it is spelled.
HOOK_MARKER = " hook --agent "
HOOK_TIMEOUT_SECONDS = 10

McpEntry = dict[str, str | list[str]]


class Runner(StrEnum):
    """How the installed skill and MCP server start ossiq."""

    UVX = "uvx"
    NPX = "npx"
    OSSIQ = "ossiq"


@dataclass(frozen=True)
class Invocation:
    """The command the skill text runs, and the MCP entry that starts the server."""

    skill_command: str
    mcp_command: str
    mcp_args: tuple[str, ...]

    def mcp_entry(self) -> McpEntry:
        """Return the entry as it is stored under `mcpServers` in mcp.json."""
        return {"command": self.mcp_command, "args": list(self.mcp_args)}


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
            mcp_args=("run", "--directory", dev_path, "ossiq", "mcp"),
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
    """Write each skill into its own folder of a tool's skills directory.

    The single `ossiq` skill of earlier releases is removed, but only when its SKILL.md still names itself
    `ossiq-dependency-check`: a folder of the same name that someone else made is left alone.
    """
    legacy = skills_dir / "ossiq" / "SKILL.md"
    if legacy.is_file() and LEGACY_SKILL_MARKER in legacy.read_text(encoding="utf-8"):
        legacy.unlink()
        with suppress(OSError):  # files the user put beside it keep the folder
            legacy.parent.rmdir()
    for name, content in skills.items():
        write_skill_file(skills_dir / name, content)


def merge_mcp_config(path: Path, entry: McpEntry) -> bool:
    """Upsert the ossiq stdio MCP server into a tool's mcp.json, preserving other entries.

    The entry is rewritten whole, so a GitHub token that an earlier version stored under its `env`
    does not survive.

    Returns:
        Whether such a stored token was removed.
    """
    config = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    servers = config.setdefault("mcpServers", {})
    scrubbed = TOKEN_ENV_KEY in (servers.get("ossiq", {}).get("env") or {})
    servers["ossiq"] = entry
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return scrubbed


def install_claude(home: Path, skills: dict[str, str], mcp_entry: McpEntry) -> Path | None:
    """Install the skills and MCP server for Claude Code.

    Returns:
        The mcp.json that had a stored GitHub token removed, if any.
    """
    write_skills(home / ".claude" / "skills", skills)
    path = home / ".claude" / "mcp.json"
    return path if merge_mcp_config(path, mcp_entry) else None


def install_codex(home: Path, skills: dict[str, str], mcp_entry: McpEntry) -> Path | None:
    """Install the skills and MCP server for OpenAI Codex.

    Returns:
        The mcp.json that had a stored GitHub token removed, if any.
    """
    write_skills(home / ".codex" / "skills", skills)
    path = home / ".codex" / "mcp.json"
    return path if merge_mcp_config(path, mcp_entry) else None


def install_copilot(home: Path, skills: dict[str, str], mcp_entry: McpEntry) -> Path | None:
    """Install the skills into GitHub Copilot's skills directory.

    Copilot has no stdio MCP registry of its own, so only skills are written, and there is never a token
    to remove. The block earlier releases put into `copilot-instructions.md` is taken out: it carries the old
    single skill, which would contradict the new ones.
    """
    write_skills(home / ".copilot" / "skills", skills)
    path = home / ".copilot" / "copilot-instructions.md"
    if path.exists():
        text = path.read_text(encoding="utf-8")
        block = re.compile(re.escape(COPILOT_START) + r".*?" + re.escape(COPILOT_END) + r"\n*", re.DOTALL)
        cleaned = block.sub("", text).rstrip()
        if cleaned != text.rstrip():
            if cleaned:
                path.write_text(cleaned + "\n", encoding="utf-8")
            else:  # nothing else in the file means we created it: don't leave an empty one behind
                path.unlink()
    return None


INSTALLERS = {"claude": install_claude, "codex": install_codex, "copilot": install_copilot}


@install_app.command("skills")
def skills(
    tool: Annotated[str, typer.Argument(help="Tool to install for: claude|codex|copilot|all")] = "all",
    github_token: Annotated[
        str | None,
        typer.Option("--github-token", "-T", hidden=True, help="Deprecated: a token is no longer stored."),
    ] = None,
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

    The skills are ossiq-add, ossiq-status, ossiq-security and ossiq-upgrade. No GitHub token is asked
    for or stored; `ossiq auth login` logs in separately.
    """
    if tool != "all" and tool not in INSTALLERS:
        typer.echo(f"Unknown tool '{tool}'. Choose from: claude, codex, copilot, all", err=True)
        raise typer.Exit(1)
    if via and dev:
        typer.echo("--via and --dev cannot be combined: --dev always runs your checkout through uv.", err=True)
        raise typer.Exit(1)

    runner = via or detect_runner(Path(sys.executable), getattr(sys, "frozen", False), shutil.which("uvx") is not None)
    invocation = resolve_invocation(runner, dev)
    rendered = render_skills(invocation.skill_command)
    home = Path.home()
    targets = list(INSTALLERS) if tool == "all" else [tool]
    if github_token:
        typer.echo(
            f"--github-token is no longer stored anywhere. Run `{invocation.skill_command} auth login`, "
            "or set OSSIQ_GITHUB_TOKEN in the environment of the tool that starts the MCP server.",
            err=True,
        )

    for name in targets:
        scrubbed = INSTALLERS[name](home, rendered, invocation.mcp_entry())
        typer.echo(f"installed ossiq skills for {name}: {', '.join(SKILL_NAMES)}")
        if scrubbed is not None:
            typer.echo(f"removed the GitHub token an earlier install stored in {scrubbed}")
    typer.echo(f"the skills run ossiq as: {invocation.skill_command}")
    typer.echo(
        "\nAsk for a skill by name to be sure it is used (/ossiq-add in Claude Code, or 'use the ossiq-add skill').\n"
        "Whether an agent picks one up on its own depends on its model."
    )
    typer.echo(
        "\nTo raise the GitHub API limit from 60 to 5,000 requests/hour, log in once with:\n"
        f"  {invocation.skill_command} auth login"
    )


def merge_hook_config(path: Path, matcher: str, command: str) -> None:
    """Register the OSS IQ pre-tool hook in a Claude Code or Codex settings file, keeping every other hook.

    An earlier OSS IQ entry is replaced, so installing twice leaves one.
    """
    config = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    groups = config.setdefault("hooks", {}).setdefault("PreToolUse", [])
    for group in groups:
        group["hooks"] = [h for h in group.get("hooks", []) if HOOK_MARKER not in h.get("command", "")]
    groups[:] = [group for group in groups if group["hooks"]]
    entry = {"type": "command", "command": command, "timeout": HOOK_TIMEOUT_SECONDS}
    groups.append({"matcher": matcher, "hooks": [entry]})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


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
    if tool != "all" and tool not in HOOK_INSTALLERS:
        typer.echo(f"Unknown tool '{tool}'. Choose from: claude, codex, copilot, all", err=True)
        raise typer.Exit(1)
    if via and dev:
        typer.echo("--via and --dev cannot be combined: --dev always runs your checkout through uv.", err=True)
        raise typer.Exit(1)
    runner = via or detect_runner(Path(sys.executable), getattr(sys, "frozen", False), shutil.which("uvx") is not None)
    command = resolve_invocation(runner, dev).skill_command
    targets = list(HOOK_INSTALLERS) if tool == "all" else [tool]
    for name in targets:
        path = HOOK_INSTALLERS[name](Path(project_path), f"{command} hook --agent {name}")
        typer.echo(f"installed the ossiq hook for {name}: {path}")
    if "codex" in targets:
        typer.echo("\nCodex runs a project hook only after you trust it: open Codex in this project and run /hooks.")
