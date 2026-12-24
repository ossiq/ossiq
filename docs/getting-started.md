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

This page takes you from nothing to a first scan. Then pick a way of working:
[the coding agent workflow](#the-coding-agent-workflow), [the CLI workflow](#the-cli-workflow), or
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

## Your first scan

A scan reads the registry your project installs from, [OSV](https://osv.dev/), EPSS and
[changelog IQ](https://changelogiq.dev/). It needs no account, login or token.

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

(coding-agents)=
## The coding agent workflow

Give Claude Code, OpenAI Codex or GitHub Copilot four skills, one per intent. They tell the agent to
change dependencies only through OSS IQ, so it gets a solved plan instead of researching versions
itself. Set them up once, add the hook to each project, then ask for a skill by name:

```bash
ossiq install skills     # once: the skills, and an MCP server for Claude Code and Codex
ossiq install hooks      # in each project: deny raw installs and manifest edits
```

```text
/ossiq-status What is outdated in this project?
/ossiq-add Add the `request` package to this project.
/ossiq-security Fix the known vulnerabilities in this project. Its tests run with `npm test`.
/ossiq-upgrade Update this project's dependencies. Its tests run with `npm test`.
/ossiq-upgrade This project needs semver 7 or later. Use the standard update tier. Its tests run with `npm test`.
```

OSS IQ tests these prompts in Claude Code and Codex. In Codex, start with "Use the ossiq-upgrade
skill." instead of `/ossiq-upgrade`. Give your test command, as these prompts do. For one package,
name the tier too, or the agent stops to ask for it.

### Set up your agent

`ossiq install skills` writes the four skills for all three tools. It registers a local stdio MCP
server (`ossiq mcp`) with Claude Code and Codex through their own CLIs. Copilot gets the skills only.
To install for one tool, name it:

```bash
ossiq install skills claude      # or codex, copilot
```

`claude mcp get ossiq` and `codex mcp list` show the server. If `claude` or `codex` is not on your
`PATH`, OSS IQ still writes the skills and prints the `mcp add` command to run once it is. The skills
run OSS IQ the way you ran `install skills` (`uvx`, `npx` or a bare `ossiq`), and re-running it is
safe. Which files it writes, and `--via` and `--dev`, are in
[Reference → `install skills`](reference/commands.md#install-skills).

To remove them, run `ossiq uninstall skills`, and `ossiq uninstall hooks` in each project. See
[Reference → `uninstall`](#uninstall).

To get only the skills, for any agent that [skills.sh](https://skills.sh) supports, run
`npx skills add ossiq/ossiq`. Those copies run a bare `ossiq`, so it must be on your `PATH`.

### Add a package

`ossiq-add` runs [`ossiq check`](reference/commands.md#check) before anything is installed, and
follows its verdict:

| Verdict | What the agent does |
|---|---|
| `allow` | Installs the package with `ossiq add --yes` |
| `warn` | Tells you the reason, and installs only after you agree |
| `block` | Installs nothing, tells you why, and asks what you want. It never passes `--force` |

`request`, in the `/ossiq-add` prompt, is deprecated on npm, so the agent stops and quotes npm's note.

### Review, fix and upgrade

`ossiq-status` only reads. It runs `ossiq status` and `ossiq upgrade plan`, then summarizes by
`next_action`, CVEs first. `ossiq-security` moves only what clears a CVE, and `ossiq-upgrade` updates
the whole project or the one package you name. Both show you the plan, then run an
[upgrade session](how-to/upgrade-step-by-step.md) one step at a time:

1. If `git status` is not clean, the agent asks you to commit or stash first. OSS IQ runs your test
   command once and refuses to start if it already fails.
2. The agent installs a step and runs the tests. When they pass, it commits the step with one
   `deps: <package> <from> → <to>` line per package.
3. When the tests fail, the agent makes one attempt to fix your code. If they still fail, it skips the
   step with a reason and reverts its own edits.

The agent asks you before it exempts a CVE fix from your own release cutoff (uv `exclude-newer`, pnpm
`minimumReleaseAge`, npm `min-release-age`). To run every step without an agent, as in CI, use
[`ossiq upgrade all --yes`](#plan-and-apply-updates).

### Keep the agent on OSS IQ

| When | What happens |
|---|---|
| You ask for a skill by name | The agent follows it. OSS IQ tests each skill this way, in Claude Code and Codex. |
| The agent picks a skill from its description | Best effort. Whether an agent loads a skill unprompted depends on its model, not on OSS IQ. |
| You installed the hook | Raw package-manager commands and manifest edits are denied, whether or not a skill loaded. |

The skills only advise: nothing stops an agent that ignores them from running `npm install`. The hook
from `ossiq install hooks` does, for npm, pnpm and uv projects in Claude Code, Codex and Copilot. See
[Reference → `install hooks`](reference/commands.md#install-hooks).

The MCP server gives Claude Code and Codex four read-only tools, such as `ossiq_check` for an allow,
warn or block verdict; see [MCP tools](reference/export-and-agent-format.md#mcp-tools). What each
skill runs, and what the agent asks you back, are in
[Work with a coding agent](how-to/work-with-a-coding-agent.md).

## The CLI workflow

```bash
ossiq status              # dependency health for the whole project
ossiq status --full       # every package, every field
ossiq status --update-strategy security   # CVE-affected packages only
ossiq info sphinx         # one package: drift, CVEs, tree path, peer requirements
ossiq add requests        # quality-gated install of the recommended version
ossiq upgrade plan        # the steps the solver would take - read-only
ossiq upgrade all         # run every step, tested, with rollback on failure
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

On npm and pnpm projects the install runs with `--ignore-scripts`, the same as `ossiq upgrade`, so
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

`ossiq upgrade plan` lists the steps the solver recommends without touching any files.
`ossiq upgrade all` queues the same steps, asks once, then installs them one at a time. After each
step it runs your test command, and it rolls back a step whose tests fail or that the package
manager refuses to install.

```bash
ossiq upgrade plan                                  # read-only preview
ossiq upgrade all --test-command "npm test"         # asks once, then tests each step
ossiq upgrade all --update-strategy security --yes  # CVE fixes only, unattended
```

Without a test command, every step that installs is kept. To decide each step yourself, see
[Upgrade one package at a time](how-to/upgrade-step-by-step.md).

<script src="https://asciinema.org/a/1268391.js" id="asciicast-1268391" async="true"></script>

`--update-strategy` decides which packages may move and how far, from `security` (exploitable
CVEs only) through the default `standard` up to `cutting-edge`.
[The update pyramid](recommendations/update-pyramid.md) shows all five tiers in one diagram.

Before recommending a version, the solver simulates its full transitive cascade, falls back to the
next-best candidate when the top one would conflict, and holds back releases younger than
`--cooldown-period` (default: 7 days) unless they fix a CVE in an installed version.
`upgrade all` plans again before each step, but it queues its steps once, at the start. An update
that the finished steps make possible shows up on the next run, so run `ossiq upgrade plan` again
until it reports nothing to upgrade. Full rules are in
[Reference → Update rules](reference/update-rules.md#solver-rules), and every flag is in
[Reference → `upgrade`](reference/commands.md#upgrade).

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
