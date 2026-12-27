---
title: Work with a coding agent
description: "What Claude Code, Codex or Copilot does in each OSS IQ skill, when it stops to ask you, how the upgrade loop runs, and how to troubleshoot a setup."
---

# Work with a coding agent

This page describes what your agent does in each OSS IQ skill, when it stops to ask you, and how to fix
a setup that doesn't work. To install the skills and the hook, and for a prompt for each skill, see
[Set up your coding agent](../basics/coding-agents.md).

## Add a package

With `ossiq-add`, the agent runs `ossiq check <package> --format agent` and follows the verdict:

- `allow`: it installs the package with `ossiq add <package> --yes` and tells you the version it
  installed.
- `warn`: it tells you the reason and installs only after you agree.
- `block`: it installs nothing, tells you the reason, and asks what you want. The `status` says why:
  `malware` (OSV lists it as malicious), `not_found` (often a mistyped or invented name), or `deprecated`
  or `quarantined` (the registry's own word). The agent never passes `--force`.

Any other failure, such as an unreachable registry, also stops the agent. It tells you and installs
nothing by other means. To choose what blocks and what only warns, see
[Tune the install gate](set-a-supply-chain-policy.md#tune-the-install-gate).

## Review dependencies

With `ossiq-status`, the agent runs `ossiq status` and `ossiq upgrade plan`, and changes no file. It leads with CVEs and
their severity, then summarizes the rest by `next_action`, such as `Check for the Fix`,
`Find alternative` or `Update Immediately`.
[Recommendations](../recommendations/catalogue.md) explains each one.

OSS IQ keeps private package names off public advisories, so it has no CVE data for them. The agent
reports their CVEs as unknown, never as clean. To act on the answer, ask for `ossiq-security` or
`ossiq-upgrade`.

## Fix vulnerabilities only

With `ossiq-security`, the agent plans at the `security` tier, which moves the smallest set of packages that clears the
exploitable CVEs. It shows you the plan, then runs [the session loop](#the-session-loop). Two cases stop it until
you answer:

- **A fix that your release cutoff holds back.** uv `exclude-newer`, pnpm `minimumReleaseAge` or npm
  `min-release-age` can refuse the only release that clears a CVE. The plan lists it in
  `held_cve_fixes`. The agent tells you the fix, the CVEs and the setting the exemption writes, then
  asks. For each fix you approve, it adds `--override <package>==<fix>` to `ossiq upgrade start`. It
  never edits the cutoff itself. See
  [CVE fixes past the release cutoff](../explanation/held-updates.md#cve-fixes-past-the-release-cutoff).
- **Incomplete vulnerability data.** When OSS IQ refuses to plan because advisory data is missing, the
  agent stops and tells you. It passes `--allow-partial` only if you ask, because a plan built on
  missing data can look clean when it is not.

The `security` tier moves only for CVEs with an EPSS of 0.005 or more, or with no score. The agent tells
you which CVEs the plan leaves open (`open_cves`) and why. To fix one, ask for it, and the agent plans
`--to <package>@<range>`.

In its report, the agent names the CVEs the steps cleared. It never calls the project free of CVEs.

## Upgrade the project or one package

With `ossiq-upgrade`, the agent shows you the steps that `ossiq upgrade plan` lists, and what the plan holds back, then
runs [the session loop](#the-session-loop). To move further or less far, name a tier: `security`,
`deprecation`, `standard` (the default), `latest` or `cutting-edge`. See
[Update tiers](../recommendations/update-pyramid.md).

When one package needs a newer version, name the range and the tier. Without a tier, the agent asks
you for one first. Only `latest` and `cutting-edge` move another
package across a major version.

The agent runs `ossiq upgrade plan` and `ossiq upgrade start` with `--to <package>@<range>`. The step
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

The [hook](../basics/coding-agents.md#install-the-skills-and-the-hook) denies a raw install and tells the
agent what to run instead:

```text
OSS IQ: add packages through the install gate. Run `ossiq check <pkg>` and follow its verdict, then `ossiq add <pkg> --yes`.
```

The hook is a guardrail, not a sandbox: a command hidden in `bash -c`, an alias or a script gets
through. Yarn, pip and Poetry projects pass through too. The files it writes and everything it denies are in
[Reference → `install hooks`](../reference/commands.md#install-hooks).

## Troubleshoot an agent setup

### The agent installs a package without OSS IQ

The agent did not load a skill. Ask for the skill by name, and install the hook so that a raw install
is denied either way.

### "claude is not on PATH, so the MCP server is not registered"

`ossiq install skills` wrote the skills but could not register the server. The same message names
`codex` for Codex. Once the agent's CLI is on your `PATH`, run the `mcp add` command at the end of
the message, or run `ossiq install skills` again. `claude mcp get ossiq` and `codex mcp list` show
whether the server is registered.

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
