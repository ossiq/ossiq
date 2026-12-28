---
title: Commands
description: "Every ossiq command with its arguments, options and exit codes: status, info, check, add, update-context, plan, apply, upgrade, export, html, install, uninstall and mcp."
---

# Commands

Every `ossiq` command, with its arguments, options and exit codes. Part of the
[reference](../reference.md).

| Command | What it does | Writes |
|---|---|---|
| [`status`](#status) | Reports drift, CVEs and a recommendation for every dependency | Nothing |
| [`info`](#info) | Reports one package in depth | Nothing |
| [`check`](#check) | Judges one package before you install it: allow, warn or block | Nothing |
| [`add`](#add) | Checks a package's health, then installs it after you confirm, or with `--yes` | Manifest and lockfile |
| [`update-context`](#update-context) | Compares a package's installed version with a target you name | Nothing |
| [`plan`](#plan-and-apply) | Deprecated alias of [`upgrade plan`](#upgrade): previews the steps an upgrade would take | Nothing |
| [`apply`](#plan-and-apply) | Deprecated alias of [`upgrade all`](#upgrade-all): runs every step, testing each | Manifest and lockfile, and a `.ossiq/` directory while it runs |
| [`upgrade`](#upgrade) | Steps through the updates one at a time (preview, install, test, then keep, roll back or skip), or runs every step with `upgrade all` | Manifest and lockfile, and a `.ossiq/` directory while a session lasts |
| [`export`](#export) | Writes the scan as JSON | One `.json` file |
| [`html`](#html) | Writes the scan as a self-contained HTML report | One `.html` file |
| [`install skills`](#install-skills) | Sets up coding agents to call OSS IQ | Files under your home directory |
| [`install hooks`](#install-hooks) | Denies raw package-manager changes and manifest edits by coding agents in a project | One hook file per agent, in the project |
| [`uninstall skills`](#uninstall) | Removes the skills and the MCP server | Files under your home directory |
| [`uninstall hooks`](#uninstall) | Removes the OSS IQ hook from a project | The hook files in the project |
| [`mcp`](#mcp) | Runs a local MCP server over stdio | Nothing |

Global options, such as `--cooldown-period` and `--cutoff-date`, go before the command:
`ossiq --cooldown-period 14 status`. They are listed with their environment variables in
[Settings](configuration.md#settings).

Most commands take an optional `PROJECT_PATH`, which defaults to the current directory.

(cmd-status)=
## `status`

```bash
ossiq status [OPTIONS] [PROJECT_PATH]
```

Prints the project report. By default it shows only the packages that need action.
[`status` report](reports.md#status-report) describes every column and marker.

| Option | Description |
|---|---|
| `--full` | List every package in a wide table with notes under each row: versions, update mode, lag, maintenance state, CVEs, EPSS, source and build levels. See [Full listing](reports.md#full-listing) |
| `--format console\|agent`, `-f` | Print the console report (default) or the [agent format](export-and-agent-format.md#agent-format) |
| `--lag-threshold-delta DELTA`, `-l` | Highlight a lag longer than this. Units: `y`, `m`, `w`, `d`, `h`; a bare number is days. Default: `1y` |
| `--registry-type npm\|pypi`, `-r` | Analyze one ecosystem of a polyglot repository |
| `--production` | Leave out development dependencies |
| `--update-strategy TIER` | Target one tier of the update pyramid: `security`, `deprecation`, `standard` (default), `latest` or `cutting-edge`. See [Update strategy](#update-strategy) |
| `--strategy-override PKG=TIER` | Run one package at a different tier (repeatable) |
| `--allow-prerelease` | Include pre-release versions for every package |
| `--allow-prerelease-package NAME` | Include pre-release versions for one package (repeatable) |
| `--ignore NAME`, `-i` | Leave a package out of the recommendations (repeatable) |
| `--allow-partial` | Accept a result built on incomplete data. See [Incomplete security data](update-rules.md#incomplete-security-data) |

(cmd-info)=
## `info`

```bash
ossiq info [OPTIONS] PACKAGE_NAME [PROJECT_PATH]
```

Prints the report for one package. `PACKAGE_NAME` matches the package name or its npm alias
exactly, ignoring case. For a package that is not installed, `info` evaluates it as a candidate.
[`info` report](reports.md#info-report) describes every section.

| Option | Description |
|---|---|
| `--format console\|agent`, `-f` | Print the console report (default) or the [agent format](export-and-agent-format.md#agent-format) |
| `--registry-type npm\|pypi`, `-r` | Analyze one ecosystem of a polyglot repository |
| `--update-strategy TIER` | Target one tier of the update pyramid. See [Update strategy](#update-strategy) |
| `--strategy-override PKG=TIER` | Run one package at a different tier (repeatable) |
| `--allow-prerelease` | Include pre-release versions for every package |
| `--allow-prerelease-package NAME` | Include pre-release versions for one package (repeatable) |
| `--ignore NAME`, `-i` | Leave a package out of the recommendations (repeatable) |

(cmd-check)=
## `check`

```bash
ossiq check [OPTIONS] PACKAGE [PROJECT_PATH]
```

Returns one verdict for one package before you install it: `allow`, `warn` or `block`. It reads the
registry, advisories, changelog IQ's maintenance verdict and the project's `.ossiq.yaml`. It does not
scan the project, so a coding agent can run it before every install.

`PACKAGE` is a name or `name@range`, such as `left-pad`, `@scope/pkg@^2` or `requests@>=2,<3`.
With a range, `check` judges the newest release inside it, and the version it prints comes from it.

| Option | Description |
|---|---|
| `--format console\|agent`, `-f` | Print the console report (default) or the [check decision](export-and-agent-format.md#check-and-add-decisions) as JSON |
| `--registry-type npm\|pypi`, `-r` | Analyze one ecosystem of a polyglot repository |

A `gate` block in `.ossiq.yaml` can [change what blocks](../how-to/set-a-supply-chain-policy.md#tune-the-install-gate).

A release that OSV lists as malicious is a `block` with status `malware`. `gate.allow` does not lift it.
`check` and `add` also pass over a release with an exploitable CVE (EPSS of 0.005 or more, or no score) while
another release has none. When OSV does not answer, the verdict is at least `warn`, with the rule `ADVISORIES_NOT_CHECKED`.

A critical warning gives `block`, and `check` exits with status 3. Any other warning, a CVE on the
release or a recommendation older than the latest release gives `warn`. The
[Recommendations](../recommendations/catalogue.md#the-add-decision--install--install-with-caution--do-not-install)
lists which warnings are critical. A name the registry does not have is a `block` with status
`not_found`. A registry that does not answer, or a range no release satisfies, is an error with
a hint (exit 1), never a verdict.

(cmd-add)=
## `add`

```bash
ossiq add [OPTIONS] PACKAGE_NAME [PROJECT_PATH]
```

Shows the package's CVEs, downloads, maintainers and health warnings, then asks before it
installs. Without `--version`, it installs the recommended version, which is not always the
newest. A critical warning blocks the install. `add` runs the same gate as [`check`](#check), and
`PACKAGE_NAME` takes the same `name@range` form.

| Option | Description |
|---|---|
| `--version VERSION`, `-v` | Install this exact version, for example `1.2.3`. Not with a range in `PACKAGE_NAME` |
| `--yes`, `-y` | Install without asking, when the package passes the gate |
| `--format console\|agent`, `-f` | Print the console report (default) or [one JSON object](export-and-agent-format.md#check-and-add-decisions): the verdict and the version installed. Needs `--yes` |
| `--force` | Install even when a critical warning is present |
| `--registry-type npm\|pypi`, `-r` | Analyze one ecosystem of a polyglot repository |

`add` exits with status 3 when a critical warning blocks it. The
[Warnings](reports.md#warnings) section of the `info` report lists what counts as critical. With
`--format agent`, the package manager's own output goes to stderr, so stdout carries only the JSON.

(cmd-update-context)=
## `update-context`

```bash
ossiq update-context [OPTIONS] PACKAGE_NAME [PROJECT_PATH]
```

Compares the installed version of a package with a target version you name, which need not be
the one OSS IQ recommends. It reports the target's CVEs and the
[policy](../how-to/set-a-supply-chain-policy.md) rules it breaks. It also reports module-system breaks, engine
compatibility and rejected releases along the way. The output is JSON in the
[agent format](export-and-agent-format.md#update-context-comparison).

| Option | Description |
|---|---|
| `--to VERSION` | Evaluate this target version. Default: the recommended version |
| `--registry-type npm\|pypi`, `-r` | Analyze one ecosystem of a polyglot repository |
| `--allow-prerelease` | Include pre-release versions for every package |

(plan-and-apply-options)=
## `plan` and `apply`

```bash
ossiq plan [OPTIONS] [PROJECT_PATH]
ossiq apply [OPTIONS] [PROJECT_PATH]
```

`plan` is [`upgrade plan`](#upgrade) and `apply` is [`upgrade all`](#upgrade-all), under their old
names. Each prints one line on stderr that names the new command, so stdout stays clean for
`--format agent`, and then runs it with the options you gave. They take every option below and the
options of the command they stand for. [Update rules](update-rules.md) describes how each target
version is picked.

`apply` no longer installs the whole plan at once. It installs one step at a time, runs your test
command after each, and rolls back a step that fails. Use `ossiq upgrade all --yes` where you used
`ossiq apply --yes`.

| Option | Description |
|---|---|
| `--registry-type npm\|pypi`, `-r` | Analyze one ecosystem of a polyglot repository |
| `--production` | Leave out development dependencies |
| `--update-strategy TIER` | Target one tier of the update pyramid: `security`, `deprecation`, `standard` (default), `latest` or `cutting-edge`. See [Update strategy](#update-strategy) |
| `--strategy-override PKG=TIER` | Run one package at a different tier (repeatable) |
| `--allow-prerelease` | Include pre-release versions for every package |
| `--allow-prerelease-package NAME` | Include pre-release versions for one package (repeatable) |
| `--ignore NAME`, `-i` | Leave a package out of the plan (repeatable) |
| `--override PKG==VERSION` | Force an exact version, bypassing the solver and the cooldown (repeatable). See [Forced versions](update-rules.md#forced-versions) |
| `--pin-all` | Write an exact `==version` for every updated direct dependency |
| `--rewrite-versions` | Include dependencies already pinned with `==x.y.z`, and rewrite their pin |
| `--raise-caps-to version\|line\|major` | Set [where a widened range ends](../recommendations/the-cycle.md#how-a-step-is-written) for this run. Beats `upgrade.raise-caps-to` in `.ossiq.yaml`. It changes nothing where OSS IQ writes an exact version, as with `--pin-all` and `--to` |
| `--allow-partial` | Accept a result built on incomplete data. See [Incomplete security data](update-rules.md#incomplete-security-data) |
| `--yes`, `-y` | `apply` and `upgrade all` only. Do not ask before starting, and end the session when the run is over |

Every command here exits with status 2 when `--override` names a package that is not in the project.

By default, OSS IQ skips a package with an exact pin (`==x.y.z`) in
[any section](constraints.md#a-package-declared-in-several-places). Below the `latest` tier, only a CVE or end-of-life motive
moves it, as a `⚠` move. `latest` and `cutting-edge` move it for any newer version.
`--pin-all` and `--rewrite-versions` change how each kind of specifier is written:

| Flags | `>=x` or `>=x,<y` that admits the new version | `~=x` | `==x` |
|---|---|---|---|
| *(none)* | lockfile-only update | rewrite to `~=new` | skipped |
| `--pin-all` | rewrite to `==new` | rewrite to `==new` | skipped |
| `--rewrite-versions` | lockfile-only update | rewrite to `~=new` | rewrite to `==new` |
| `--pin-all --rewrite-versions` | rewrite to `==new` | rewrite to `==new` | rewrite to `==new` |

npm and pnpm follow the same rules with `^` and `~` in place of `~=`, and a bare version in place of `==`. For
ranges that have to widen, see [How a step is written](../recommendations/the-cycle.md#how-a-step-is-written).

To keep every direct dependency pinned, pin once, then upgrade and re-pin in one pass:

```bash
ossiq upgrade all --pin-all
ossiq upgrade all --pin-all --rewrite-versions --ignore django
```

### Install passes

On npm and pnpm projects, the order of updates can matter. npm refuses a tree where an installed
package's peer range excludes a version that another update places beside it, even when the
finished tree is valid. OSS IQ numbers each update with an install pass: a package that has to go
first gets a lower one. The steps are ordered by pass before anything else, so the package that
goes first has its step first, and each step installs in one go. A failure in a step restores the
project files (see [npm and pnpm projects](npm-and-pnpm.md)).

(cmd-upgrade)=
## `upgrade`

```bash
ossiq upgrade start [OPTIONS] [PROJECT_PATH]
ossiq upgrade all [OPTIONS] [PROJECT_PATH]
ossiq upgrade SUBCOMMAND [OPTIONS] [PROJECT_PATH]
```

Queues the updates as steps and either walks through them one at a time (`start`) or runs them all
in turn (`all`). The session is kept in `.ossiq/` in the project, so each subcommand picks up where
the last one stopped. [Upgrade one package at a time](../how-to/upgrade-step-by-step.md) walks
through a session.

`upgrade` works with npm, pnpm, uv and pip projects that have a `requirements.txt`. On any other
package manager, such as a project with a `pylock.toml`, `plan`, `start` and `all` fail with an error
before they change anything.

| Subcommand | What it does |
|---|---|
| `plan` | Shows every step `start` would queue, what the plan holds back, and the advisories it leaves open. Saves nothing |
| `start` | Plans the project, runs the test command once as a baseline, queues the steps and shows the first one |
| `all` | [Runs every step in turn](#upgrade-all): installs, tests, and keeps the step or rolls it back and skips it |
| `status` | Shows the current step: its preview while it is pending, its test result once applied |
| `changelog` | Prints the full changelog of the current step's direct packages. `--web` opens it in a browser |
| `apply` | Installs the current step, then runs the test command |
| `test` | Runs the test command again on the applied step |
| `rollback` | Restores the manifest and lockfile from before the step, reinstalls, and shows the step again |
| `skip` | Leaves the step out, rolling it back first if it was applied |
| `continue` | Keeps the applied step and shows the next one. Refuses while the tests fail |
| `finish` | Ends the session and keeps what is installed. Refuses while the tests fail |
| `abort` | Restores the manifest and lockfile as they were at `start`, reinstalls, and ends the session |

Every subcommand takes `--format console|agent`, `-f`. The agent format prints one JSON document on
stdout.

Output from the package manager and the test command shows only when they fail. The test command's line
prints when it starts, and the command gets no keyboard input. `--verbose` shows the output as it arrives
and passes your keyboard to the commands. With `--format agent`, the output goes to stderr.

| Option | Subcommands | Description |
|---|---|---|
| The options of [`upgrade plan`](#plan-and-apply), except `--yes` | `start`, `all` | Choose the project, the tier and the packages the plan covers. Every later step plans again with the same options |
| `--test-command CMD` | `start`, `all` | Shell command that checks the project. It runs before the first step and after every install. A failing baseline stops the command. Default: `upgrade.test-command` in [`.ossiq.yaml`](configuration.md#project-policy-file) |
| `--limit N` | `start`, `all` | Queue only the first `N` steps. Default: `upgrade.limit` in `.ossiq.yaml` |
| `--package NAME` | `plan`, `start`, `all` | Queue only the step of one direct dependency |
| `--to NAME@RANGE` | `plan`, `start`, `all` | [Move one installed package into a version range](../how-to/upgrade-step-by-step.md#upgrade-one-package-to-a-version), direct or not, with what has to move with it. Not with `--package` |
| `--yes`, `-y` | `all` | Do not ask before starting, and end the session when the run is over, keeping what was upgraded |
| `--interactive` | `start`, `status`, `continue` | Carry on as a menu. Needs `--format console` |
| `--show-progress` | `plan`, `start`, `all`, `status`, `continue`, `skip`, `apply`, `rollback` | Draw the step list while the project is scanned. Without it, `upgrade` draws one spinner line, because it scans again after every step. Beats `--silent` |
| `--verbose`, `-v` | Every subcommand except `plan` and `changelog` | Show the package manager and test output as it arrives. `ossiq --verbose upgrade` does the same |
| `--web` | `changelog` | Open the changelog on changelogiq.dev instead of printing it |
| `--reason TEXT` | `skip` | Why the step is skipped. The session keeps it |
| `--hold` | `skip` | [Keep the step's package out of later runs](../how-to/upgrade-step-by-step.md#hold-a-package-out-of-later-runs). Needs `--reason` |

A flag beats the `.ossiq.yaml` default.

(cmd-upgrade-all)=
### `upgrade all`

```bash
ossiq upgrade all [--yes] [--test-command CMD] [OPTIONS] [PROJECT_PATH]
```

Runs every step of the queue without stopping. For each step it installs the step and runs the test
command, and it plans again before the next one. A step whose tests pass is kept. A step whose
tests fail, or whose install the package manager refuses, is rolled back and skipped with a note,
and the run moves on. The note of a refused install carries the package manager's output. The steps, their order and the session are those of `start`, so `status`,
`finish` and `abort` work on a session `all` leaves.

What it asks:

1. **Before it starts**, once, after it lists the steps: "Install N steps, each tested and put back
   if it fails?" The question names every move marked `⚠` (it widens a declared range or carries a
   known break) with the version it will install, and says when no test command is set. `n` ends the
   command with exit status 0 and changes nothing.
2. **After the run**, unless you passed `--yes`: "Keep what was installed?" `y` ends the session and
   keeps the result. `n` puts the manifest and lockfile back as they were at the start, like `abort`.

Without `--yes`, the command needs someone to answer. With no terminal, or with `--format agent`, it
stops before it scans: "`upgrade all` asks before it starts, and nobody can answer here." Add
`--yes` to run it in CI.

When planning again changes a step, the run takes the new versions, with one exception. A step is
skipped when the new plan adds a `⚠` move that the first question did not show, or moves one it did
show to another version. See [When planning again changes a step](../how-to/upgrade-step-by-step.md#when-planning-again-changes-a-step).

The test command is optional. Without one, every step that installs is kept, and the summary says
"No test command was set, so nothing was checked."

| Exit status | Meaning |
|---|---|
| `0` | Every step was kept or no longer needed (an earlier step already moved its packages), or you answered `n` to either question |
| `3` | A step was skipped because its tests failed, its install was refused, or planning again added a move to review, or the run stopped: the package manager failed where a step could not be put back. The session stays open, and the message names the step. Once the cause is fixed, run `ossiq upgrade rollback` to try the step again, or `ossiq upgrade abort` |
| `1` | An error, such as a session already in progress or a failing baseline test command |

With `--format agent`, the command prints one JSON document on stdout: `outcome` is `FINISHED` and
`steps` lists every step with its `status` and `note`. Each step is also printed on stderr as it
starts and as it ends. An interrupted run (Ctrl-C or a crash) leaves its session open, with the step
that was running in `AWAITING_TEST` or `INTERRUPTED`. See
[Stop or interrupt a run](../how-to/upgrade-step-by-step.md#stop-or-interrupt-a-run).

### Steps and their states

A step is one direct dependency plus the transitive copies and peers that must move with it. Each
transitive update no direct dependency pulls in is a step of its own, right after the step of the
direct dependency it sits under. Each [peer repair](update-rules.md#peer-repairs-npm-and-pnpm) is a step of its own,
right after the first step that moves a package needing the peer. With `--to`, one step holds the
target and every package that has to move with it. A step is in one state:

| State | Meaning |
|---|---|
| `PENDING` | Previewed, not installed |
| `INTERRUPTED` | An install or a rollback began and didn't finish. Only `rollback`, `skip` and `abort` work on it |
| `AWAITING_TEST` | Installed, but the test run didn't finish. `continue` and `finish` refuse it |
| `AWAITING_REVIEW` | Installed, and the tests passed or no test command is set |
| `AWAITING_REFACTOR` | Installed, and the tests failed |
| `COMPLETED` | Kept with `continue` |
| `SKIPPED` | Left out with `skip`, no longer recommended once an earlier step ran, or skipped by `upgrade all` with a note that says why |

`apply` plans again before it installs. When the versions differ from the preview, it shows the new
ones and exits with status 3 without installing.

### Files the session keeps

| Path | Content |
|---|---|
| `.ossiq/update-progress.json` | The session: the options, the steps, their states and the last test run |
| `.ossiq/snapshots/` | Copies of the manifest and lockfile from `start` and from before each applied step |
| `.ossiq/.gitignore` | Contains `*`, so version control ignores the directory |

pnpm projects also snapshot `pnpm-workspace.yaml`. pip has no lockfile, so a pip session also keeps
the output of `pip list` with each snapshot, in a `.installed-set` file. A rollback uninstalls the
packages the step added and installs the versions that were there before. The directory is removed
when the session ends.
`rollback` and `abort` restore these files and reinstall from them. They never touch your code.

(cmd-export)=
## `export`

```bash
ossiq export [OPTIONS] [PROJECT_PATH]
```

Writes the scan to one JSON file. [JSON export](export-and-agent-format.md#json-export)
describes the document.

| Option | Description |
|---|---|
| `--output PATH`, `-o` | Write to this file. Default: `./ossiq_export_report_{project_name}.json`. Environment variable: `OSSIQ_OUTPUT` |
| `--schema-version 1.5\|1.6\|1.7\|1.8`, `-s` | Write this schema version. Default: the latest. Environment variable: `OSSIQ_SCHEMA_VERSION` |
| `--full` | Write the full report: every transitive package, the dependency tree, provenance URLs and the raw upstream signals. Default: every direct dependency, plus the transitive packages that need attention |
| `--registry-type npm\|pypi`, `-r` | Analyze one ecosystem of a polyglot repository |
| `--production` | Leave out development dependencies |
| `--update-strategy TIER` | Target one tier of the update pyramid. See [Update strategy](#update-strategy) |
| `--strategy-override PKG=TIER` | Run one package at a different tier (repeatable) |
| `--allow-prerelease` | Include pre-release versions for every package |
| `--allow-prerelease-package NAME` | Include pre-release versions for one package (repeatable) |
| `--ignore NAME`, `-i` | Leave a package out of the recommendations (repeatable) |
| `--allow-partial` | Accept a result built on incomplete data. See [Incomplete security data](update-rules.md#incomplete-security-data) |

(cmd-html)=
## `html`

```bash
ossiq html [OPTIONS] [PROJECT_PATH]
```

Writes the scan to one self-contained HTML file. [HTML report](reports.md#html-report)
describes what it shows.

| Option | Description |
|---|---|
| `--output PATH`, `-o` | Write to this file. Default: `./ossiq_scan_report_{project_name}.html`. Environment variable: `OSSIQ_OUTPUT` |
| `--lag-threshold-delta DELTA`, `-l` | Highlight a lag longer than this. Units: `y`, `m`, `w`, `d`, `h`; a bare number is days. Default: `1y` |
| `--registry-type npm\|pypi`, `-r` | Analyze one ecosystem of a polyglot repository |
| `--production` | Leave out development dependencies |
| `--update-strategy TIER` | Target one tier of the update pyramid. See [Update strategy](#update-strategy) |
| `--strategy-override PKG=TIER` | Run one package at a different tier (repeatable) |
| `--allow-prerelease` | Include pre-release versions for every package |
| `--allow-prerelease-package NAME` | Include pre-release versions for one package (repeatable) |
| `--ignore NAME`, `-i` | Leave a package out of the recommendations (repeatable) |

(install-skills)=
## `install skills`

```bash
ossiq install skills [TOOL] [--via uvx|npx|ossiq] [--dev PATH]
```

Installs the four OSS IQ skills (`ossiq-add`, `ossiq-status`, `ossiq-security`, `ossiq-upgrade`) and a local MCP server, so AI coding agents change dependencies only through OSS IQ. To use the skills, see [Work with a coding agent](../how-to/work-with-a-coding-agent.md).

| Argument / option | Default | Description |
|---|---|---|
| `TOOL` | `all` | Which tool to install for: `claude`, `codex`, `copilot`, or `all`. |
| `--via` | detected | How the skill and MCP server run OSS IQ: `uvx`, `npx`, or a bare `ossiq` on `PATH`. By default this matches the channel you ran the command from (see [How the skill runs OSS IQ](#install-skills-runner)). Cannot be combined with `--dev`. |
| `--dev` | — | Path to a local ossiq source checkout. Switches the installed skill and MCP server to run from that checkout instead of the PyPI release (see [Development mode](#install-skills-dev)). |

### What the command writes

All changes are made under your home directory; the command never touches the current project.

| Tool | Skill | MCP server |
|---|---|---|
| `claude` | writes `~/.claude/skills/ossiq-<name>/SKILL.md` for each skill | runs `claude mcp add --scope user ossiq`, which adds the entry to `mcpServers` in `~/.claude.json` |
| `codex` | writes `~/.codex/skills/ossiq-<name>/SKILL.md` for each skill | runs `codex mcp add ossiq`, which adds an `[mcp_servers.ossiq]` table to `~/.codex/config.toml` |
| `copilot` | writes `~/.copilot/skills/ossiq-<name>/SKILL.md` for each skill | — (Copilot has no MCP server registry) |

The MCP entry registers a **local stdio server** — the tool launches OSS IQ's `mcp` command as a subprocess on your machine, through the same runner the skill uses. The server itself is not a remote service: it sends nothing beyond the registry, OSV, EPSS and changelog IQ calls a normal scan makes. See [Data sources](configuration.md#data-sources).

OSS IQ registers the server through each agent's own CLI, so the agent writes its config file itself. If `claude` or `codex` is not on `PATH`, OSS IQ still writes the skills and prints the `mcp add` line to run once it is. If the agent rejects the entry, the command prints the agent's error and exits with code 1.

The command is **idempotent** — safe to re-run at any time (for example after switching development mode on or off):

- OSS IQ replaces only the `ossiq` server and keeps every other server and setting in the agent's config. For Claude Code, OSS IQ runs `claude mcp remove --scope user ossiq` first, because `claude mcp add` refuses a name that already exists.
- OSS IQ removes the `ossiq` entry that earlier releases wrote to `~/.claude/mcp.json` and `~/.codex/mcp.json`, which neither agent reads, along with any GitHub token stored in it. Other entries in those files stay, and OSS IQ deletes a file it leaves empty.
- The single `ossiq` skill that earlier releases wrote (`skills/ossiq/SKILL.md`, named `ossiq-dependency-check`) is removed, and so is the block between `<!-- ossiq-skill:start -->` and `<!-- ossiq-skill:end -->` that they wrote into `~/.copilot/copilot-instructions.md`. A folder named `ossiq` that you made yourself, and the rest of that file, are left alone.

(install-skills-runner)=
### How the skill runs OSS IQ

Every command in the installed skills, and the MCP entry, runs OSS IQ the way you ran
`install skills`. The command prints the result, for example
`the skills run ossiq as: npx --yes @ossiq/cli`.

| You ran | Skill commands | MCP server |
|---|---|---|
| `uvx ossiq install skills`, or any PyPI install with `uvx` on `PATH` | `uvx ossiq …` | `<path to uvx> ossiq mcp` |
| `npx @ossiq/cli install skills`, or `ossiq` installed with `npm install -g` | `npx --yes @ossiq/cli …` | `<path to npx> --yes @ossiq/cli mcp`; on Windows `cmd /c npx --yes @ossiq/cli mcp` |
| a PyPI install without `uv`, or a standalone binary | `ossiq …` | `<absolute path to ossiq> mcp` |

A permanent install gets its channel's runner too: `uvx` uses a copy installed with
`uv tool install`, and both runners work from any directory. To write a bare `ossiq` instead,
pass `--via ossiq`. The `npx` entry needs `node` on the `PATH` your MCP client starts servers with.

(install-skills-dev)=
### Development mode (`--dev`)

When you are working on ossiq itself, `--dev <path>` points every installed integration at your local checkout instead of the PyPI release:

```bash
ossiq install skills claude --dev ~/Projects/ossiq
```

Two substitutions are made:

- **MCP server** — registered as `uv run --project <path> ossiq mcp`, so the server always runs your current working tree. `--project` keeps the working directory the agent starts the server in, so a tool call without `project_path` scans that directory, not the checkout.
- **SKILL.md** — every command in the skill text runs `uvx --from <path> --no-cache ossiq`. The `--no-cache` flag makes `uvx` rebuild from source on each call, so the agent picks up your edits without a reinstall.

`install hooks --dev` writes `uv run --project <path> ossiq hook` instead. A hook runs before every command,
so it must not rebuild the checkout each time.

To switch back to the released package, re-run the command without `--dev`.

## `install hooks`

```bash
ossiq install hooks [TOOL] [PROJECT_PATH] [--via uvx|npx|ossiq] [--dev PATH]
```

Writes an agent hook into a project that denies raw package-manager changes and hand edits of
manifests and lockfiles, and points the agent to `ossiq add` or `ossiq upgrade`. `TOOL` is `claude`,
`codex`, `copilot` or `all` (the default). Running it again replaces the OSS IQ entry and keeps your
other hooks.

| Tool | File |
|---|---|
| Claude Code | `.claude/settings.json` |
| OpenAI Codex | `.codex/hooks.json`. Codex runs it only after you open the project and run `/hooks` to trust "OSS IQ dependency check" |
| GitHub Copilot | `.github/hooks/ossiq.json` |

The hook covers npm, pnpm and uv. Yarn, pip and Poetry projects pass through.

| The hook denies | The hook allows |
|---|---|
| `npm install <pkg>`, `npm update`, `npm uninstall`, `pnpm add`, `pnpm update`, `uv add`, `uv remove`, `uv lock --upgrade`, `uv pip install <pkg>`, `npx npm-check-updates -u` | `npm ci`, a bare `npm install` or `pnpm install`, `uv sync`, global installs, `npm test`, `uv run` |
| An edit that changes a dependency table of `package.json` or `pyproject.toml` | Any other edit to those files, and creating a new one |
| Any edit to `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` or `uv.lock` | |

The hook is a guardrail, not a sandbox: a command hidden in `bash -c`, an alias or a script gets
through. A payload the hook can't read passes too.

(uninstall)=
## `uninstall skills` and `uninstall hooks`

```bash
ossiq uninstall skills [TOOL]
ossiq uninstall hooks [TOOL] [PROJECT_PATH]
```

Removes what [`install skills`](#install-skills) and [`install hooks`](#install-hooks) wrote.
`TOOL` is `claude`, `codex`, `copilot` or `all` (the default), and `PROJECT_PATH` defaults to `.`.
Both commands are safe to run again.

| Command | Removes | Keeps |
|---|---|---|
| `uninstall skills` | The four `ossiq-<name>` skills and the `ossiq` MCP server. Also what earlier releases wrote: the single `ossiq` skill, the `mcp.json` entry and the Copilot instructions block | Other skills and MCP servers, files you added to a skill's folder, and an `ossiq` folder that you made |
| `uninstall hooks` | The OSS IQ entry in `.claude/settings.json` and `.codex/hooks.json`, and the file `.github/hooks/ossiq.json`. A settings file left empty is deleted | Your other hooks and settings |

OSS IQ removes the MCP server with `claude mcp remove` and `codex mcp remove`, and prints what each
agent answers. If `claude` or `codex` is not on `PATH`, it still removes the skills and prints the
command to run once it is. If a skill's folder is a link, only the link goes, not the files it
points to.

`uninstall skills` changes files under your home directory only. Skills that `npx skills add` put in
a project or in `~/.agents/skills` stay, and so does OSS IQ itself.

(cmd-hook)=
## `hook`

```bash
ossiq hook --agent claude|copilot|codex
```

The command the installed hook runs. It reads one tool call as JSON on stdin and prints a deny in the
agent's format, or nothing. It reads no registry and needs no login.

(cmd-mcp)=
## `mcp`

```bash
ossiq mcp
```

Runs a local MCP server over stdio, for a coding agent to start as a subprocess. It takes no
options. [`install skills`](#install-skills) registers it for you, and
[MCP tools](export-and-agent-format.md#mcp-tools) lists the four tools it serves.

## Exit codes

Findings never change the exit code: a scan that reports CVEs still exits 0. To gate CI, check
the [JSON export](export-and-agent-format.md#json-export) yourself.

| Status | Meaning | Commands |
|---|---|---|
| `0` | The command finished | All |
| `1` | An error stopped the command. The message has a title and a hint. This includes "Security Data Incomplete" | All |
| `2` | A usage error: an unknown option, or `--override` naming a package that is not in the project | All |
| `3` | An `upgrade` step needs attention: its tests failed, its install was refused, or the versions to install changed since the preview. An `upgrade all` run skipped a step for a cause, or stopped. For `upgrade --to`, something stands in the way of the target. For `check` and `add`, a critical warning blocks the package | `upgrade`, `check`, `add` |

Pass the global `--traceback` option to print a full traceback in place of the error message.
