---
title: Getting Started
description: OSS IQ scores every package your project depends on - drift, CVEs, transitive impact, and maintainer activity - so you and your coding agents can decide what to add, what to update, and what to refactor out.
---

# Getting Started

**OSS IQ** helps developers and coding agents answer three questions about every package:

**Should I add it? Update it? Refactor it out?**

Before a new dependency lands, OSS IQ checks whether the package and version is healthy,
maintained, and appropriate for your project, keeping deprecated, outdated, or too-fresh
releases out. For the dependencies you already have, it shows when and how to upgrade,
verifies the upgrade is compatible with the rest of your tree, and supplies agents such as
**Claude** and **Codex** with the **validated context** they need to make the change safely.

This page takes you from nothing to a first scan, then through each way of working:
[coding agents](#coding-agents), [the CLI](#the-cli-workflow), and
[reports and exports](#reports-and-exports).

## Install OSS IQ

Run OSS IQ without installing it, from PyPI or from npm:

```bash
uvx ossiq --version          # PyPI, through uv
npx @ossiq/cli --version     # npm: a native binary, no Python needed
```

To install it permanently, pick one channel:

| Channel | Install | Needs |
|---|---|---|
| PyPI | `uv tool install ossiq` or `pipx install ossiq` | Python 3.12+ |
| npm | `npm install -g @ossiq/cli` | Node.js only |
| Docker | `docker pull ossiq/ossiq-cli` | Docker |

The npm package ships a self-contained binary for these platforms:

| OS | Architecture |
|---|---|
| macOS | arm64, x64 |
| Linux (glibc) | arm64, x64 |
| Windows | x64 |

On Windows on Arm and on musl-based Linux such as Alpine, install from PyPI.

The rest of this page writes `ossiq`. Without an install, type `uvx ossiq` or `npx @ossiq/cli`
instead.

## Log in to GitHub

OSS IQ reads repository activity from GitHub to judge maintenance health. A full scan needs
hundreds of API requests, and GitHub allows 60 an hour without a login and 5,000 with one.

1. Start the login:

   ```bash
   ossiq auth login
   ```

2. Open <https://github.com/login/device>, enter the code that the command prints, and approve
   **OSS IQ**.

The command confirms the login and exits. It keeps the token in your operating system's secret
store: macOS Keychain, Windows Credential Manager, or Secret Service on Linux. The token has no
scopes, expires after 8 hours, and refreshes by itself.

:::{note}
On macOS, the first run after each upgrade asks for Keychain access. Click **Always Allow**.
:::

CI runners and containers have no secret store, so set `OSSIQ_GITHUB_TOKEN` there instead.
[Log in to GitHub](how-to/github-login.md) covers CI, coding agents, logging out and
troubleshooting.

## Your first scan

Point `ossiq` at an existing Python or JavaScript project, and OSS IQ detects the manifest:

```bash
ossiq status path/to/your/project
```

Supported manifests are the ones your package manager already writes: for **npm**,
[package.json](https://docs.npmjs.com/cli/v7/configuring-npm/package-json) with
[package-lock.json](https://docs.npmjs.com/cli/v8/configuring-npm/package-lock-json); for
**pnpm**, `package.json` with `pnpm-lock.yaml`; for
**Python**, [pylock.toml](https://packaging.python.org/en/latest/specifications/pylock-toml/#pylock-toml-spec),
[uv.lock](https://docs.astral.sh/uv/concepts/projects/layout/#the-lockfile), or classic
[requirements.txt](https://pip.pypa.io/en/stable/reference/requirements-file-format/).
[npm and pnpm projects](reference/npm-and-pnpm.md) says how OSS IQ tells the two apart.

A project that installs from Artifactory, Nexus, GitHub Packages, GitLab or another mirror scans
against that registry with your package manager's login. See [Private registries](private-registries/index.md).

The report gives you a project-level risk score, then breaks it down per package into security
signals (vulnerabilities) and maintenance signals (activity, overhead, health):

<script src="https://asciinema.org/a/1268390.js" id="asciicast-1268390" async="true"></script>

Every table, column, and status marker in this report, including the *Transitive Recommendations*,
*Peer Constraint Status* and the unresolved-peer rows, is documented in
[Reference → Console and HTML reports](reference/reports.md).

## Coding agents

Give Claude Code, OpenAI Codex, or GitHub Copilot four skills, one per intent. They tell the agent to
change dependencies only through OSS IQ:

| Skill | Use it to |
|---|---|
| `ossiq-add` | Judge a new package before it is installed: `ossiq check`, then `ossiq add --yes` |
| `ossiq-status` | Review what is outdated or risky, without changing a file |
| `ossiq-security` | Fix known vulnerabilities only: one [upgrade step](how-to/upgrade-step-by-step.md) at a time, tested and committed |
| `ossiq-upgrade` | Update the whole project, or one direct package, one tested and committed step at a time |

`ossiq install skills` writes the skills and registers a local stdio MCP server (`ossiq mcp`):

```bash
# Install for all three tools
ossiq install skills

# Or target a single tool
ossiq install skills claude
ossiq install skills codex
ossiq install skills copilot
```

| Tool | Skill location | MCP server |
|---|---|---|
| Claude Code | `~/.claude/skills/ossiq-*/SKILL.md` | registered in `~/.claude/mcp.json` |
| OpenAI Codex | `~/.codex/skills/ossiq-*/SKILL.md` | registered in `~/.codex/mcp.json` |
| GitHub Copilot | `~/.copilot/skills/ossiq-*/SKILL.md` | - |

To get only the skills, for any agent that [skills.sh](https://skills.sh) supports, run
`npx skills add ossiq/ossiq`. Those copies run a bare `ossiq`, so it must be on your `PATH`.

### What to expect from a skill

| When | What happens |
|---|---|
| You ask for a skill by name: `/ossiq-add` in Claude Code, or "use the ossiq-add skill" | The agent follows it. OSS IQ tests each skill this way, in Claude Code and Codex. |
| The agent picks a skill from its description | Best effort. Whether an agent loads a skill unprompted depends on its model, not on OSS IQ. |
| You install the hook | Raw package-manager commands and manifest edits are denied, whether or not a skill loaded. |

The skills only advise: nothing stops an agent that ignores them from running `npm install`. To block
that, run `ossiq install hooks` in your project. It covers npm, pnpm and uv projects in Claude Code,
Codex and Copilot; see [Reference → `install hooks`](reference/commands.md#install-hooks).

The skills and the MCP server run OSS IQ the way you ran `install skills`:
`npx @ossiq/cli install skills` gives `npx` commands, and `uvx ossiq install skills` gives `uvx`
ones. To choose yourself, pass `--via uvx`, `--via npx` or `--via ossiq`; see
[How the skill runs OSS IQ](reference/commands.md#how-the-skill-runs-oss-iq).

The command stores no GitHub token. The MCP server uses your [GitHub login](#log-in-to-github);
without one, the agent shows you a login code and retries after you approve. Re-running
`install skills` is safe: it merges into existing config rather than overwriting it.

Once installed, the agent has four read-only tools:

| Tool | Answers |
|---|---|
| `ossiq_check` | May I add this package? Allow, warn or block, without scanning the project |
| `ossiq_evaluate_dependency` | Is this package healthy, installed or not, and at which version? |
| `ossiq_evaluate_updates` | Which existing dependencies should I bump, and in what order? |
| `ossiq_update_context` | What breaks if I move this package to a specific version, and is there a better one? |

`ossiq_check` returns the decision `ossiq check --format agent` prints: a `verdict` (`allow`, `warn` or
`block`), a `status` and a one-line `reason`. It reads only the package's own registry data, so it is fast
and never asks for a GitHub login.

`ossiq_evaluate_dependency` and `ossiq_evaluate_updates` return the same compact decision the CLI produces
with `--format agent`: a `next_action` per
package (`install`, `install with caution`, `do not install` when adding; `Update Immediately`,
`Check Release Notes`, `Check for the Fix`, `Consider alternative`, `Find alternative` when
updating), the recommended version, CVEs, and supply-chain warnings.

```bash
ossiq info requests --format agent
```

`ossiq_update_context` returns the `ossiq update-context` result instead: breaking changes, engine
compatibility, and a `comparison.verdict` that judges the target version against the recommended one.

For exactly which files are written, and how to run the integration from a local checkout with
`--dev`, see [Reference → `install skills`](reference/commands.md#install-skills).

## The CLI workflow

```bash
ossiq status              # dependency health for the whole project
ossiq status --full       # every package, every field
ossiq status --update-strategy security   # CVE-affected packages only
ossiq info sphinx         # one package: drift, CVEs, tree path, peer requirements
ossiq add requests        # quality-gated install of the recommended version
ossiq plan                # what the solver would change - read-only
ossiq apply               # execute the plan, with rollback on failure
```

Each takes an optional project path (default: `.`) and `--registry-type npm|pypi` to
disambiguate a polyglot repo.

### Package details

```bash
ossiq info vue
```

<script src="https://asciinema.org/a/pnSL0hEFwDmKkIrz.js" id="asciicast-pnSL0hEFwDmKkIrz" async="true"></script>

The section-by-section breakdown of this report - drift status, policy compliance,
recommendation rationale, peer requirements, and transitive CVEs - is in
[Reference → Console and HTML reports](reference/reports.md).

### Gated package add

`ossiq add` is a quality-gated alternative to running `uv add`, `npm install` or `pnpm add` directly.
Package managers install the newest version that satisfies your constraints; `ossiq add`
installs the **recommended** one. It runs the same analysis as `info`, shows drift status, CVEs,
transitive vulnerabilities, and maintainer signals before touching a file, and blocks packages
flagged as critically unhealthy unless you pass `--force`.

A package its registry has retired counts as critically unhealthy. `ossiq add left-pad` stops and
quotes npm's own note ("use String.prototype.padStart()"), which usually names the replacement.
The same holds for a package PyPI marks `deprecated`, `archived` or `quarantined`, and for a
deprecated release you request with `--version`. When you add a package that is otherwise live,
`ossiq add` never recommends one of its deprecated releases.

On npm and pnpm projects the install runs with `--ignore-scripts`, the same as `ossiq apply`, so
the new package cannot run code during the install. A package that needs a postinstall step (a
native build or a downloaded binary, as with esbuild, sharp or prisma) needs `npm rebuild <name>`
or `pnpm rebuild <name>` afterwards.

```bash
# Check health signals and install the recommended version
ossiq add requests

# Pin an exact version yourself (bypasses the solver recommendation)
ossiq add requests --version 2.31.0

# Override critical-warning blocks (use with care)
ossiq add requests --force
```

### Plan and apply updates

`ossiq plan` shows what the solver recommends without touching any files; `ossiq apply`
executes those changes and rolls them back if the install fails. Every flag is accepted by both,
so a `plan` is a faithful preview of the matching `apply`.

```bash
ossiq plan                    # read-only preview
ossiq apply                   # prompts for confirmation
ossiq apply --update-strategy security --yes  # patch CVE-affected packages only, unattended
```

<script src="https://asciinema.org/a/1268391.js" id="asciicast-1268391" async="true"></script>

`--update-strategy` decides which packages may move and how far, from `security` (exploitable
CVEs only) through the default `standard` up to `cutting-edge`.
[The update pyramid](recommendations/update-pyramid.md) shows all five tiers in one diagram.

Before recommending a version, the solver simulates its full transitive cascade, falls back to the
next-best candidate when the top one would conflict, and holds back releases younger than
`--cooldown-period` (default: 7 days) unless they fix a CVE in an installed version. The solver
resolves in one round against your current lockfile, so re-running `plan` after `apply` can
surface further updates; repeat until it reports none. Full rules are in
[Reference → Update rules](reference/update-rules.md#solver-rules), and every flag is in
[Reference → `plan` and `apply`](reference/commands.md#plan-and-apply).

## Reports and exports

### HTML report

 1. Generate a single self-contained HTML file:
    ```bash
    ossiq html --output report.html
    ```

 2. Open `report.html` for the table view of your dependencies:
    ![OSS IQ HTML Report](/_static/images/ossiq-html-report-2026-10-14.png)

 3. Click the **Transitive Dependencies** tab at the top:
    ![OSS IQ Transitive Dependencies Report](/_static/images/ossiq-html-transitive-dependencies-2026-10-14.png)

 4. Click a dependency node (blue circle) to read its details:
    ![OSS IQ Transitive Dependencies Package Details](/_static/images/ossiq-html-transitive-dependencies-package-2026-10-14.png)

    Here the report tells you that [vue](https://www.npmjs.com/package/vue) is resolved at
    `3.5.38`, which is also the latest published version.

This is the view for planning work rather than fixing one package: sort by drift or severity,
drill into any dependency, and decide what to read release notes for before it enters the backlog.

### JSON export

```bash
# One JSON document
ossiq export --output=./scan_export.json .
```

The export carries a `schema_version`, which you can pin with `--schema-version`: within a
version, fields are never renamed or removed, so a metric you gate on in CI today keeps its
meaning tomorrow. See
[Reference → JSON export](reference/export-and-agent-format.md#json-export) and
[Reference → Export schema stability](reference/stability.md#export-schema-stability).
