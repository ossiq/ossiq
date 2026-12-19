"""The agent hook: deny raw package-manager commands and hand edits of manifests and lockfiles.

An agent runs it before every command and edit, so it imports the standard library only; the console
entry point reaches it without loading the CLI. It is a guardrail that steers a forgetful agent to
`ossiq add` and `ossiq upgrade`, not a sandbox.
"""

import json
import re
import shlex
import sys
import tomllib
from pathlib import Path
from typing import Any

ADD_REASON = (
    "OSS IQ: add packages through the install gate. Run `ossiq check <pkg>` and follow its verdict, "
    "then `ossiq add <pkg> --yes`."
)
CHANGE_REASON = (
    "OSS IQ: change versions through a session. Run `ossiq upgrade plan`, then "
    "`ossiq upgrade start --test-command <tests>`; for one package add `--to <pkg>@<range>`."
)
REMOVE_REASON = "OSS IQ: removing a dependency is the engineer's call. Ask them to run this command."
LOCKFILE_REASON = "OSS IQ: never edit a lockfile by hand. " + CHANGE_REASON.removeprefix("OSS IQ: ")
UNREADABLE_REASON = "OSS IQ could not work out what this edit does to a manifest. " + CHANGE_REASON.removeprefix(
    "OSS IQ: "
)

LOCKFILES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "uv.lock"})
# A manifest is judged only when one of these sits beside it or above it, so yarn, pip and poetry pass.
MANIFEST_LOCKS = {
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"),
    "pyproject.toml": ("uv.lock",),
}

# Flags whose next word is their value, so it is not read as a subcommand or a package.
VALUE_FLAGS = frozenset(
    """--prefix -C --dir --directory --project --registry --userconfig --cache --cache-dir --config-file
    --workspace -w --filter -F --tag --omit --include --python -p -r --requirement -e --editable -c --constraint
    --index-url -i --extra-index-url --index --target --loglevel --reporter --audit-level --python-version
    --python-platform --only-binary --no-binary --link-mode""".split()
)
# In pnpm these are --recursive and --workspace-root, which take no value, unlike pip's `-r FILE` and npm's `-w NAME`.
PNPM_SWITCHES = frozenset({"-r", "-w"})
NPM_INSTALL = frozenset({"install", "i", "add", "in", "ins", "inst", "insta", "instal", "isntall"})
NPM_UPDATE = frozenset({"update", "up", "upgrade", "udpate"})
NPM_REMOVE = frozenset({"uninstall", "un", "remove", "rm", "r", "unlink"})
UV_UPGRADE = ("--upgrade", "-U", "--upgrade-package", "-P")

HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?^\s*\2\s*$", re.DOTALL | re.MULTILINE)


def commands_in(command: str) -> list[list[str]]:
    """Split a shell line into the word lists of the commands it runs."""
    # shortcut: subshells, eval and aliases get through; the hook is a guardrail, not a sandbox.
    lexer = shlex.shlex(HEREDOC.sub("", command), posix=True, punctuation_chars="();<>|&\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    found: list[list[str]] = [[]]
    for token in lexer:
        if token and set(token) <= set("();<>|&\n"):
            # The `2` of `2>&1` is a file descriptor, not an argument such as a package name.
            if token[0] in "<>" and found[-1] and found[-1][-1].isdigit():
                found[-1].pop()
            found.append([])
        else:
            found[-1].append(token)
    return [words for words in found if words]


def positionals(words: list[str], value_flags: frozenset[str] = VALUE_FLAGS) -> list[str]:
    """The words that are neither flags nor a flag's value."""
    kept: list[str] = []
    skip = False
    for word in words:
        if skip:
            skip = False
        elif word.startswith("-"):
            skip = word in value_flags
        elif word not in ("true", "false"):  # the value of a switch, as in `--audit false`
            kept.append(word)
    return kept


def is_local_path(word: str) -> bool:
    return word == "." or word.startswith(("./", "../", "/", "~", ".[")) or word.endswith((".whl", ".tar.gz"))


def judge_words(words: list[str]) -> str | None:
    """Why one command is refused, or None."""
    while words and ("=" in words[0].split("/")[0] or words[0] in ("sudo", "env", "time", "command", "corepack")):
        words = words[1:]
    if not words:
        return None
    program, rest = Path(words[0]).name, words[1:]
    if program in ("npx", "pnpx", "bunx", "ncu", "npm-check-updates"):
        ncu = program in ("ncu", "npm-check-updates") or any(
            w == "ncu" or w.startswith("npm-check-updates") for w in rest
        )
        return CHANGE_REASON if ncu and {"-u", "--upgrade"} & set(rest) else None
    if program not in ("npm", "pnpm", "uv") or {"-g", "--global"} & set(rest):
        return None
    args = positionals(rest, VALUE_FLAGS - PNPM_SWITCHES if program == "pnpm" else VALUE_FLAGS)
    if not args:
        return None
    verb, packages = args[0], args[1:]
    if program == "uv":
        return judge_uv(verb, packages, rest)
    if verb in NPM_UPDATE:
        return CHANGE_REASON
    if verb in NPM_REMOVE:
        return REMOVE_REASON
    # A bare `install` restores what the lockfile says; with a package it changes the manifest.
    if verb in NPM_INSTALL and (packages or (program == "pnpm" and verb == "add")):
        return ADD_REASON
    return None


def judge_uv(verb: str, args: list[str], words: list[str]) -> str | None:
    """Why a `uv` command is refused, or None."""
    if verb == "add":
        return ADD_REASON
    if verb == "remove":
        return REMOVE_REASON
    if verb in ("lock", "sync") and any(word.split("=")[0] in UV_UPGRADE for word in words):
        return CHANGE_REASON
    if verb == "pip" and args[:1] == ["install"] and any(not is_local_path(word) for word in args[1:]):
        return ADD_REASON
    return None


def blocked_command(command: str) -> str | None:
    """Why a shell command line is refused, or None when nothing in it changes dependencies.

    Restores (`npm ci`, a bare `npm install`, `uv sync`), global installs and scripts are allowed.
    """
    try:
        found = commands_in(command)
    except ValueError:  # an unbalanced quote: the shell will refuse it too
        return None
    return next(filter(None, map(judge_words, found)), None)


def dependency_tables(name: str, text: str) -> list[Any]:
    """The parts of a manifest that decide what gets installed.

    Raises:
        ValueError: The text is not valid JSON or TOML.
    """
    if name == "package.json":
        data = json.loads(text)
        tables = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides")
        return [data.get(key) for key in (*tables, "resolutions")] + [(data.get("pnpm") or {}).get("overrides")]
    data = tomllib.loads(text)
    project = data.get("project") or {}
    uv = (data.get("tool") or {}).get("uv") or {}
    keys = ("dev-dependencies", "sources", "override-dependencies", "constraint-dependencies")
    return [
        project.get("dependencies"),
        project.get("optional-dependencies"),
        data.get("dependency-groups"),
        *(uv.get(key) for key in keys),
    ]


def blocked_edit(path: str, before: str | None, after: str) -> str | None:
    """Why writing `after` over `before` at `path` is refused, or None.

    A lockfile is always refused. A manifest is refused when a dependency table changes or the result
    will not parse; a new manifest is allowed, so an agent can still set a project up.
    """
    name = Path(path).name
    if name in LOCKFILES:
        return LOCKFILE_REASON
    if name not in MANIFEST_LOCKS or before is None:
        return None
    try:
        new = dependency_tables(name, after)
    except (ValueError, AttributeError):
        return UNREADABLE_REASON
    try:
        old = dependency_tables(name, before)
    except (ValueError, AttributeError):  # already broken by hand: fixing it is not ours to stop
        return None
    return CHANGE_REASON if new != old else None


def governed(file: Path) -> bool:
    """Whether OSS IQ can change this manifest: an npm, pnpm or uv lockfile is beside or above it."""
    for directory in (file.parent, *file.parent.parents):
        if any((directory / lock).exists() for lock in MANIFEST_LOCKS[file.name]):
            return True
        if (directory / ".git").exists():
            break
    return False


def judge_file(file: Path, before: str | None, after: str | None) -> str | None:
    """Judge one file's edit; `after` is None when the edit could not be reconstructed."""
    if file.name in LOCKFILES:
        return LOCKFILE_REASON
    if file.name not in MANIFEST_LOCKS or not governed(file):
        return None
    if after is None:
        return UNREADABLE_REASON if before is not None else None
    return blocked_edit(file.name, before, after)


def patched(before: str, body: list[str]) -> str | None:
    """Apply one file's `apply_patch` hunks to `before`; None when a hunk does not match."""
    lines = before.split("\n")
    at = 0
    hunks: list[tuple[str, list[str]]] = []
    for line in body:
        if line.startswith("@@"):
            hunks.append((line[2:].strip(), []))
        elif not line.startswith("***"):
            if not hunks:
                hunks.append(("", []))
            hunks[-1][1].append(line)
    for header, hunk in hunks:
        if header:
            at = next((i + 1 for i in range(at, len(lines)) if header in lines[i]), None)
            if at is None:
                return None
        old = [line[1:] for line in hunk if line[:1] in (" ", "-", "")]
        new = [line[1:] for line in hunk if line[:1] in (" ", "+", "")]
        if not old:  # a pure addition goes after the header line, or else at the end
            start = at if header else len(lines) - (lines[-1] == "")
        else:
            start = next((i for i in range(at, len(lines) - len(old) + 1) if lines[i : i + len(old)] == old), None)
            if start is None:
                return None
        lines[start : start + len(old)] = new
        at = start + len(new)
    return "\n".join(lines)


def blocked_patch(patch: str, cwd: Path) -> str | None:
    """Why a Codex `apply_patch` is refused: the first of its files that is."""
    files: list[tuple[str, str, list[str]]] = []
    for line in patch.splitlines():
        action, _, path = line.removeprefix("*** ").partition(": ")
        if line.startswith("*** ") and action in ("Add File", "Update File", "Delete File"):
            files.append((action, path.strip(), []))
        elif line.startswith("*** Move to: ") and files:
            files.append(("Add File", path.strip(), []))
        elif files and line != "*** End Patch":
            files[-1][2].append(line)
    for action, path, body in files:
        file = cwd / path
        before = file.read_text(encoding="utf-8") if file.is_file() else None
        if action == "Add File":
            after = "\n".join(line[1:] for line in body if line.startswith("+"))
        elif action == "Delete File":
            after = None
        else:
            after = patched(before, body) if before is not None else None
        if reason := judge_file(file, before, after):
            return reason
    return None


def judge(payload: dict[str, Any]) -> str | None:
    """Why the tool call an agent is about to make is refused, or None.

    Args:
        payload: The pre-tool payload, in Claude Code's and Codex's `tool_name`/`tool_input` shape or
            Copilot's `toolName`/`toolArgs`.
    """
    tool = str(payload.get("tool_name") or payload.get("toolName") or "").lower()
    args = payload.get("tool_input", payload.get("toolArgs")) or {}
    if isinstance(args, str):
        args = json.loads(args)
    cwd = Path(payload.get("cwd") or ".")
    if tool in ("bash", "shell", "powershell"):
        return blocked_command(args.get("command", ""))
    if tool == "apply_patch":
        return blocked_patch(args.get("command") or args.get("input") or "", cwd)
    path = args.get("file_path") or args.get("path") or args.get("filePath")
    if tool not in ("edit", "write", "create") or not path:
        return None
    file = cwd / path
    before = file.read_text(encoding="utf-8") if file.is_file() else None
    if tool != "edit":
        return judge_file(file, before, args.get("content", args.get("file_text")))
    old, new = args.get("old_string", args.get("old_str")), args.get("new_string", args.get("new_str"))
    after = None
    if before is not None and old is not None and new is not None and old in before:
        after = before.replace(old, new) if args.get("replace_all") else before.replace(old, new, 1)
    return judge_file(file, before, after)


def decision(agent: str, reason: str) -> dict[str, Any]:
    """The deny answer in the shape `agent` reads."""
    deny = {"permissionDecision": "deny", "permissionDecisionReason": reason}
    if agent == "copilot":
        return deny
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", **deny}}


def main(argv: list[str]) -> int:
    """Read a pre-tool payload on stdin and print a deny when the call is refused.

    A payload it cannot read passes: a broken hook must not stop an agent from working.

    Args:
        argv: The words after `hook`, such as `["--agent", "codex"]`.

    Returns:
        The exit code, always 0; the answer is on stdout.
    """
    agent = argv[argv.index("--agent") + 1] if "--agent" in argv[:-1] else "claude"
    try:
        reason = judge(json.load(sys.stdin))
    except (ValueError, TypeError, AttributeError, OSError):
        return 0
    if reason:
        print(json.dumps(decision(agent, reason)))
    return 0
