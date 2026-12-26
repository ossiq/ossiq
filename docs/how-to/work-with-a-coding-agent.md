---
title: Work with a coding agent
description: Ask Claude Code, Codex or Copilot for an OSS IQ skill by name. The agent checks a package before it adds it, and upgrades one tested, committed step at a time.
---

# Work with a coding agent

Install the OSS IQ skills once, then ask your agent for one by name. The agent then changes
dependencies only through OSS IQ. It checks a package before it installs it, and it upgrades one
tested, committed step at a time instead of researching versions itself.

The skills work in Claude Code, OpenAI Codex and GitHub Copilot. OSS IQ tests them in Claude Code and
Codex, with the prompts on this page.

## Before you start

1. Install the skills, once per machine:

   ```bash
   ossiq install skills
   ```

   Claude Code and Codex also get a local MCP server. `claude mcp get ossiq` and `codex mcp list`
   show it.

2. Install the hook in each project, from the project directory:

   ```bash
   ossiq install hooks
   ```

   In Codex, open the project and run `/hooks` once to trust it.

3. Commit or stash your work. The upgrade skills need a clean `git status`, so the agent's code fixes
   are easy to revert.

4. Know your test command, such as `npm test` or `uv run pytest`. The upgrade skills run it before the
   first step and after every step.

## Pick the skill for the task

| You want to | Skill | What changes | The agent asks you |
|---|---|---|---|
| [Add a package](#add-a-package) | `ossiq-add` | Manifest and lockfile | Whether to install, on a `warn` verdict |
| [See what is outdated or risky](#review-dependencies) | `ossiq-status` | Nothing | Nothing |
| [Fix known vulnerabilities only](#fix-vulnerabilities-only) | `ossiq-security` | One commit per step | Whether to exempt a CVE fix that your release cutoff holds back |
| [Update the project or one package](#upgrade-the-project-or-one-package) | `ossiq-upgrade` | One commit per step | Which tier, when you name one package without one |

Ask for the skill by name: `/ossiq-upgrade` in Claude Code, or "Use the ossiq-upgrade skill." in
another agent. An agent might also pick a skill from its description, but whether it does depends on
its model, not on OSS IQ.

## Add a package

```text
/ossiq-add Add the `request` package to this project.
```

The agent runs `ossiq check <package> --format agent` and follows the verdict:

- `allow`: it installs the package with `ossiq add <package> --yes` and tells you the version it
  installed.
- `warn`: it tells you the reason and installs only after you agree.
- `block`: it installs nothing, tells you the reason, and asks what you want. The `status` says why:
  `malware` (OSV lists it as malicious), `not_found` (often a mistyped or invented name), or `deprecated`
  or `quarantined` (the registry's own word). The agent never passes `--force`.

`request` is deprecated on npm, so with this prompt the agent stops and quotes npm's note. Any other
failure, such as an unreachable registry, also stops it: the agent tells you and installs nothing by
other means. To choose what blocks and what only warns, see
[Tune the install gate](set-a-supply-chain-policy.md#tune-the-install-gate).

## Review dependencies

```text
/ossiq-status What is outdated in this project?
```

The agent runs `ossiq status` and `ossiq upgrade plan`, and changes no file. It leads with CVEs and
their severity, then summarizes the rest by `next_action`, such as `Check for the Fix`,
`Find alternative` or `Update Immediately`.
[Every recommendation OSS IQ can make](../recommendations/catalogue.md) explains each one.

OSS IQ keeps private package names off public advisories, so it has no CVE data for them. The agent
reports their CVEs as unknown, never as clean. To act on the answer, ask for `ossiq-security` or
`ossiq-upgrade`.

## Fix vulnerabilities only

```text
/ossiq-security Fix the known vulnerabilities in this project. Its tests run with `npm test`.
```

The agent plans at the `security` tier, which moves the smallest set of packages that clears the
exploitable CVEs. It shows you the plan, then runs [the session loop](#the-session-loop). Two cases stop it until
you answer:

- **A fix that your release cutoff holds back.** uv `exclude-newer`, pnpm `minimumReleaseAge` or npm
  `min-release-age` can refuse the only release that clears a CVE. The plan lists it in
  `held_cve_fixes`. The agent tells you the fix, the CVEs and the setting the exemption writes, then
  asks. For each fix you approve, it adds `--override <package>==<fix>` to `ossiq upgrade start`. It
  never edits the cutoff itself. See
  [CVE fixes past the release cutoff](../recommendations/target-selection.md#cve-fixes-past-the-release-cutoff).
- **Incomplete vulnerability data.** When OSS IQ refuses to plan because advisory data is missing, the
  agent stops and tells you. It passes `--allow-partial` only if you ask, because a plan built on
  missing data can look clean when it is not.

The `security` tier moves only for CVEs with an EPSS of 0.005 or more, or with no score. The agent tells
you which CVEs the plan leaves open (`open_cves`) and why. To fix one, ask for it, and the agent plans
`--to <package>@<range>`.

In its report, the agent names the CVEs the steps cleared. It never calls the project free of CVEs.

## Upgrade the project or one package

To update the whole project:

```text
/ossiq-upgrade Update this project's dependencies. Its tests run with `npm test`.
```

The agent shows you the steps that `ossiq upgrade plan` lists, and what the plan holds back, then
runs [the session loop](#the-session-loop). To move further or less far, name a tier: `security`,
`deprecation`, `standard` (the default), `latest` or `cutting-edge`. See
[The update pyramid](../recommendations/update-pyramid.md).

When one package needs a newer version, name the range and the tier:

```text
/ossiq-upgrade This project needs semver 7 or later. Use the standard update tier. Its tests run with `npm test`.
```

Without a tier, the agent asks you for one first. Only `latest` and `cutting-edge` move another
package across a major version.

The agent runs `ossiq upgrade plan` and `ossiq upgrade start` with `--to semver@<range>`. The step
holds the package, the peers it needs and the parents whose range
rejects it, and the package can be a transitive one. When the answer is `BLOCKED`, the agent tells
you what stands in the way and asks how to go on. It never works around it. See
[Upgrade one package to a version](upgrade-step-by-step.md#upgrade-one-package-to-a-version).

## The session loop

`ossiq-security` and `ossiq-upgrade` work through the same loop, one step at a time:

1. `ossiq upgrade start` runs your test command once. If the tests already fail, no session starts.
2. `ossiq upgrade apply` installs the step and runs the tests.
3. When the tests pass, the agent runs `ossiq upgrade continue`. It then commits the manifest, the
   lockfile and any code it changed, with one line per package the step moved:

   ```text
   deps: lodash 4.17.15 → 4.18.1
   ```

4. When the tests fail, the agent reads the test output and the package's changelog, makes one
   attempt to fix your code, and runs `ossiq upgrade test`. If the tests still fail, it runs
   `ossiq upgrade skip --reason "<why>"` and reverts its own code changes with git, because `skip`
   puts back only the manifest and the lockfile.
5. When the package manager refuses a step, OSS IQ puts the manifest and the lockfile back, and the
   agent skips the step.

When every step is kept or skipped, the agent runs `ossiq upgrade finish`. It tells you which packages
moved and which steps it skipped, and why. To keep a skipped package out of later runs, ask the agent
to hold it: it adds `--hold` to `skip`, which writes `.ossiq.yaml`, and commits that file.

The loop is `ossiq upgrade start`, not `ossiq upgrade all`. To run every step without an agent, as in
CI, use `ossiq upgrade all --yes`. The commands and the JSON they print are in
[Let a coding agent drive](upgrade-step-by-step.md#let-a-coding-agent-drive).

## Stop the agent from going around OSS IQ

The skills only advise. An agent that ignores them, or never loads them, can still run `npm install`.
The hook denies it. `ossiq install hooks` writes one file per agent into the project:

| Agent | File |
|---|---|
| Claude Code | `.claude/settings.json` |
| OpenAI Codex | `.codex/hooks.json`. Codex runs it only after you open the project and run `/hooks` to trust it |
| GitHub Copilot | `.github/hooks/ossiq.json` |

The hook denies package-manager commands that change dependencies, such as `npm install <pkg>`,
`pnpm add` and `uv add`. It also denies edits to the dependency tables of `package.json` and
`pyproject.toml`, and any edit to a lockfile. It tells the agent what to run instead:

```text
OSS IQ: add packages through the install gate. Run `ossiq check <pkg>` and follow its verdict, then `ossiq add <pkg> --yes`.
```

The hook covers npm, pnpm and uv projects. Yarn, pip and Poetry projects pass through. It is a
guardrail, not a sandbox: a command hidden in `bash -c`, an alias or a script gets through. The full
list is in [Reference → `install hooks`](../reference/commands.md#install-hooks).

## Tools the MCP server gives the agent

`ossiq install skills` registers the `ossiq mcp` server with Claude Code and Codex. Its four tools
only read:

| Tool | Answers |
|---|---|
| `ossiq_check` | May I add this package? `allow`, `warn` or `block`, without scanning the project, so it is fast |
| `ossiq_evaluate_dependency` | How healthy is this package, installed or not, and at which version should I add it? |
| `ossiq_evaluate_updates` | Which direct dependencies should I update, and what is the `next_action` of each? |
| `ossiq_update_context` | What breaks if I move this package to a given version, and is OSS IQ's recommendation better? |

Nothing changes in the project until the agent runs `ossiq add` or an `ossiq upgrade` session. Every
field is in [MCP tools](../reference/export-and-agent-format.md#mcp-tools).

## Troubleshoot an agent setup

### The agent installs a package without OSS IQ

The agent did not load a skill. Ask for the skill by name, and install the hook so that a raw install
is denied either way.

### "claude is not on PATH, so the MCP server is not registered"

`ossiq install skills` wrote the skills but could not register the server. The same message names
`codex` for Codex. Once the agent's CLI is on your `PATH`, run the `mcp add` command at the end of
the message, or run `ossiq install skills` again.

### A skill from skills.sh can't find `ossiq`

Skills from `npx skills add ossiq/ossiq` run a bare `ossiq`. Install OSS IQ permanently (see
[Install OSS IQ](../getting-started.md#install-oss-iq)), or run `ossiq install skills`, which writes
the skills to run OSS IQ the way you ran it.

### "An upgrade session is already in progress here."

A session from an earlier run is still open. Ask the agent to run `ossiq upgrade status` and resume
it, or run `ossiq upgrade abort` to discard it. Other session errors are in
[Troubleshoot a session](upgrade-step-by-step.md#troubleshoot-a-session).

### "`upgrade all` asks before it starts, and nobody can answer here."

The agent ran `ossiq upgrade all` with `--format agent`, which has nobody to answer its question. The
skills step through the session with `ossiq upgrade start` instead. Ask for `ossiq-upgrade` by name.
