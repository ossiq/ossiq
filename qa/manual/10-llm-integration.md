# 10 — LLM Integration: `install skills` & MCP Server

Covers the AI-tool integration surface: the `install skills` command (skill file + MCP
registration for Claude Code / Codex / Copilot), the stdio MCP server, and the agent
JSON contract documented in `SKILL.md`.

Run from repo root. MCP `tools/call` and agent-format tests require network (registry lookups).

**Warning:** `install skills` writes to your real `~/.claude`, `~/.codex` and `~/.copilot`, and registers
the MCP server in your real `~/.claude.json` and `~/.codex/config.toml` through `claude mcp add` and
`codex mcp add`. For TC-L02–TC-L04, work in a scratch home instead (TC-L11 and TC-L12 do this themselves):

```bash
export HOME=$(mktemp -d) CODEX_HOME=$HOME/.codex
```

**Precondition:**

```bash
uv run hatch run ossiq install --help
uv run hatch run ossiq install skills --help
```

- [ ] `install --help` lists the `skills` subcommand
- [ ] `install skills --help` lists `--dev` and `--via`, and no `--github-token`

---

## TC-L01: `install skills` argument validation

```bash
uv run hatch run ossiq install skills bogus-tool
echo "exit: $?"
```

- [ ] Clean error naming valid choices (`claude, codex, copilot, all`); no traceback
- [ ] Exit code is non-zero

---

## TC-L02: `install skills claude --dev` writes the four skills and registers the MCP server

Needs `claude` and `codex` on `PATH`. Add a dummy server first, and write an `ossiq` entry into the
file earlier releases used:

```bash
claude mcp add --scope user dummy -- echo hi
mkdir -p ~/.claude && echo '{"mcpServers": {"ossiq": {"command": "ossiq", "args": ["mcp"]}}}' > ~/.claude/mcp.json
uv run hatch run ossiq install skills claude --dev "$(pwd)"
ls ~/.claude/skills
cat ~/.claude/skills/ossiq-add/SKILL.md | head -10
claude mcp get ossiq
claude mcp list
```

- [ ] `~/.claude/skills/` holds `ossiq-add`, `ossiq-status`, `ossiq-security` and `ossiq-upgrade`, each with a `SKILL.md` named after its folder
- [ ] A skill body references `uvx --from <repo-path> --no-cache ossiq` (dev path substituted, no `uvx --from ossiq`, no `{{...}}` placeholder left)
- [ ] An `ossiq-dependency-check` skill left in `~/.claude/skills/ossiq/` by an earlier release is gone; a folder named `ossiq` that holds another skill stays
- [ ] Prints `registered the ossiq MCP server with claude`
- [ ] `claude mcp get ossiq` shows `Scope: User config`, `Command: uv` and `Args: run --project <repo-path> ossiq mcp`
- [ ] `claude mcp list` still lists `dummy`
- [ ] `~/.claude/mcp.json` is gone (it held only the `ossiq` entry)
- [ ] Re-running the command is idempotent: it exits 0, and `claude mcp get ossiq` shows the same entry
- [ ] `uv run hatch run ossiq install skills codex --dev "$(pwd)"` prints `registered the ossiq MCP server with codex`;
      `codex mcp list` has an `ossiq` row with `uv` and `run --project <repo-path> ossiq mcp`; comments and other
      settings in `$CODEX_HOME/config.toml` are unchanged
- [ ] With `claude` off `PATH`, the command still writes the skills and prints
      `claude is not on PATH, so the MCP server is not registered; once it is, run: claude mcp add --scope user ossiq -- …`

---

## TC-L03: `install skills` stores no token

Write the entry an earlier release stored a token in, then install:

```bash
mkdir -p ~/.claude && echo '{"mcpServers": {"ossiq": {"command": "ossiq", "env": {"OSSIQ_GITHUB_TOKEN": "ghp_old"}}}}' > ~/.claude/mcp.json
uv run hatch run ossiq install skills claude --dev "$(pwd)"
claude mcp get ossiq
```

- [ ] The command asks for no token
- [ ] It prints `removed the GitHub token an earlier install stored in <home>/.claude/mcp.json`, and that file is gone
- [ ] `claude mcp get ossiq` shows no environment variables

---

## TC-L04: Copilot skills are idempotent and replace the old instructions block

```bash
uv run hatch run ossiq install skills copilot
uv run hatch run ossiq install skills copilot
ls ~/.copilot/skills
grep -c "ossiq-skill:start" ~/.copilot/copilot-instructions.md
```

- [ ] After two runs, `~/.copilot/skills/` holds the four skills once
- [ ] A `<!-- ossiq-skill:start -->` block from an earlier release (add one first) is gone from `copilot-instructions.md`, and the rest of the file is untouched

---

## TC-L05: MCP handshake — initialize & tools/list over stdio

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | uv run hatch run ossiq mcp
```

- [ ] Exactly two response lines (the notification gets no reply), each valid JSON
- [ ] Response 1: `serverInfo.name` is `ossiq`, `capabilities.tools` present
- [ ] Response 2: tools list contains the four tools `ossiq_check`, `ossiq_evaluate_dependency`,
      `ossiq_evaluate_updates` and `ossiq_update_context`
- [ ] Nothing except JSON-RPC on stdout (no progress/log lines)

---

## TC-L06: MCP `tools/call` — evaluate a dependency (network)

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ossiq_evaluate_dependency","arguments":{"package":"requests","project_path":"testdata/pypi/uv"}}}' \
  | uv run hatch run ossiq mcp
```

- [ ] Response 2 has `result.content[0].text` containing a JSON decision with `"operation": "add"`, `next_action` in install / install with caution / do not install, `recommended_version`, `cves`, `warnings`
- [ ] No `isError` on the result
- [ ] Unknown package (e.g. `definitely-not-a-real-pkg-xyz`) returns `isError: true` with a message — the server stays alive, no crash

---

## TC-L07: MCP `tools/call` — evaluate updates (network)

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ossiq_evaluate_updates","arguments":{"project_path":"testdata/pypi/version-constraint"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}' \
  | uv run hatch run ossiq mcp
```

- [ ] Response 2 decision JSON has `"operation": "update"`, a top-level `next_action`, and an `updates` array with `package`, `next_action`, `from`, `to` per entry
- [ ] Response 3 (unknown tool) has `isError: true`; server answered it rather than crashing

---

## TC-L08: Agent format CLI — the SKILL.md contract (network)

The skill instructs agents to call these when no MCP server is connected:

```bash
uv run hatch run ossiq info requests testdata/pypi/uv --format agent | python3 -m json.tool
uv run hatch run ossiq status testdata/pypi/version-constraint --format agent | python3 -m json.tool
```

- [ ] `info --format agent` output is valid JSON with `operation: "add"`, `next_action`, `recommended_version`, `reasons`, `cves`, `warnings` (matches the SKILL.md example)
- [ ] `status --format agent` output is valid JSON with `operation: "update"`, a top-level `next_action`, and an `updates` list where each entry has a `next_action`
- [ ] Output is pure JSON — no tables, spinners, or progress text mixed in

---

## TC-L09: Live agent smoke test (optional)

After TC-L02, in a fresh Claude Code session in any project:

- [ ] `/mcp` shows the `ossiq` server connected; its four tools are listed
- [ ] The four `ossiq-*` skills appear in the skills list
- [ ] Run `just skill-intent` (needs `claude`, a login and the network): all four cases print PASS

---

## TC-L11: The skill runs ossiq the way `install skills` ran

```bash
SCRATCH=$(mktemp -d)
HOME=$SCRATCH uv run ossiq install skills claude
grep -n -e "--format agent" $SCRATCH/.claude/skills/ossiq-*/SKILL.md
HOME=$SCRATCH claude mcp get ossiq
HOME=$SCRATCH uv run ossiq install skills claude --via npx
grep -n -e "--format agent" -e "uvx" $SCRATCH/.claude/skills/ossiq-*/SKILL.md
HOME=$SCRATCH claude mcp get ossiq
HOME=$SCRATCH uv run ossiq install skills claude --via ossiq
HOME=$SCRATCH claude mcp get ossiq
HOME=$SCRATCH uv run ossiq install skills claude --via npx --dev "$(pwd)"; echo "exit: $?"
```

- [ ] Default run prints `the skills run ossiq as: uvx ossiq`; every matched line reads `uvx ossiq …`;
      `claude mcp get ossiq` shows `Command: <path to uvx>` and `Args: ossiq mcp`
- [ ] `--via npx` prints `the skills run ossiq as: npx --yes @ossiq/cli`; every matched line reads
      `npx --yes @ossiq/cli …` and no line mentions `uvx`; `claude mcp get ossiq` shows
      `Command: <path to npx>` and `Args: --yes @ossiq/cli mcp`
- [ ] `--via ossiq` writes bare `ossiq …` commands, and `claude mcp get ossiq` shows the absolute path
      to the `ossiq` binary as `Command`
- [ ] `--via` together with `--dev` exits 1 with "cannot be combined" and changes nothing

---

## TC-L12: An npm install writes npx commands (released package, network)

Run after the release is approved on npm, on macOS, Linux and Windows if you can.

```bash
SCRATCH=$(mktemp -d)
HOME=$SCRATCH npx --yes @ossiq/cli@X.Y.Z install skills claude
grep -n -e "--format agent" -e "uvx" $SCRATCH/.claude/skills/ossiq-*/SKILL.md
HOME=$SCRATCH claude mcp get ossiq
```

- [ ] Prints `the skills run ossiq as: npx --yes @ossiq/cli`
- [ ] Every matched line reads `npx --yes @ossiq/cli …`; no line mentions `uvx`
- [ ] `claude mcp get ossiq` shows `<path to npx>` with `--yes @ossiq/cli mcp` (Windows: `cmd` with
      `/c npx --yes @ossiq/cli mcp`), not a path inside the `_npx` cache

---

## TC-L13: `uninstall` takes out what `install` wrote

```bash
SCRATCH=$(mktemp -d); mkdir $SCRATCH/.codex
scratch() { HOME=$SCRATCH CODEX_HOME=$SCRATCH/.codex "$@"; }
scratch uv run ossiq install skills
scratch uv run ossiq uninstall skills
scratch claude mcp get ossiq; scratch codex mcp list
ls $SCRATCH/.claude/skills $SCRATCH/.codex/skills $SCRATCH/.copilot/skills
scratch uv run ossiq uninstall skills; echo "exit: $?"
uv run ossiq install hooks all $SCRATCH/project
uv run ossiq uninstall hooks all $SCRATCH/project
find $SCRATCH/project -type f
```

- [ ] The first `uninstall skills` names the four skills it removed for each tool, and prints each
      agent's answer to `mcp remove`
- [ ] `claude mcp get ossiq` finds nothing, `codex mcp list` has no `ossiq` row, and the three skills
      folders are empty
- [ ] The second run prints `no ossiq skills in …` for each tool and exits 0
- [ ] `find` lists no file
