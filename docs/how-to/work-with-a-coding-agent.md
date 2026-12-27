---
title: Work with a coding agent
description: "What Claude Code, Codex or Copilot does in each OSS IQ skill, when it stops to ask you, how the upgrade loop runs, and how to troubleshoot a setup."
---

# Work with a coding agent

An OSS IQ skill tells Claude Code, OpenAI Codex or GitHub Copilot which commands to run, and when to stop and
ask you. To install the skills and the hook, and for a prompt for each skill, see
[Set up your coding agent](../basics/coding-agents.md).

## When the agent stops to ask you

| The agent stops when | What it needs from you |
|---|---|
| [A new package](#add-a-package) gets `warn` | A yes or no to installing it |
| A new package gets `block` | What to do instead. It doesn't install the package |
| `git status` isn't clean before [an upgrade](#the-session-loop) | A commit or a stash |
| Your release cutoff holds back [a CVE fix](#fix-vulnerabilities-only) | Permission to exempt that one release |
| CVE data is missing for a security plan | Another try later, or permission to go on without the data |
| You want [one package](#upgrade-the-project-or-one-package) moved and named no tier | The tier |
| No path leads to the version you asked for | How to go on |
| A dependency has to go | You run the removal yourself |

These are instructions, and an agent can ignore them. [The hook](#stop-the-agent-from-going-around-oss-iq) denies
raw npm, pnpm and uv installs either way.

## Add a package

With `ossiq-add`, the agent runs `ossiq check <package> --format agent` and follows the `verdict`:

- `allow`: it installs the package with `ossiq add <package> --yes` and tells you the version.
- `warn`: it tells you the `reason` and installs only after you agree. A private package gets `warn` at
  best, unless you let OSS IQ look up its advisories.
- `block`: it installs nothing, tells you the `reason`, and asks what you want. It never passes `--force`.

An agent can suggest a package name that doesn't exist, and attackers register such names.
[The Poisoned Well](https://ossiq.dev/journal/the-poisoned-well-ai-supply-chain-attacks.html) covers that
attack, and [The Hidden Cost of AI-Generated Code](https://ossiq.dev/journal/the-hidden-cost-of-ai-generated-code.html)
covers what else fast code costs.

What each reason for a `block` looks like:

| Reason | `status` |
|---|---|
| OSV lists the version as malicious | `malware` |
| The name isn't on the registry. It is often mistyped or invented | `not_found` |
| The registry or changelog IQ calls the package deprecated | `deprecated` |
| The registry quarantined the package | `quarantined` |
| Another reason: your `.ossiq.yaml` denies the package, the version breaks your policy, or only one stable version exists | Any. Read `reason` |

To choose what blocks and what only warns, see
[Tune the install gate](set-a-supply-chain-policy.md#tune-the-install-gate).

An error, such as an unreachable registry, is no verdict. The agent tells you and doesn't install the package
another way.

## Review dependencies

With `ossiq-status`, the agent runs `ossiq status` and `ossiq upgrade plan`, and changes no file. It leads with
CVEs and their severity. Then it groups the rest by `next_action`, such as `Update Immediately` or
`Find alternative`. [Recommendations](../recommendations/catalogue.md) explains each one.

Two kinds of package get special treatment:

- **Private packages.** OSS IQ doesn't send their names to OSV unless you allow it, so it has no CVE data for
  them. The agent reports their CVEs as unknown, never as clean.
- **Packages you hold in `.ossiq.yaml`.** The agent reports them as held, with your reason and their CVEs. It
  doesn't suggest moving them.

To act on the answer, ask for `ossiq-security` or `ossiq-upgrade`.

## Fix vulnerabilities only

With `ossiq-security`, the agent plans at the `security` tier, which moves the smallest set of packages that
clears your exploitable CVEs. [A CVE counts as exploitable](../recommendations/update-pyramid.md#four-rules-that-can-surprise-you)
when its EPSS score, the probability of exploitation, is 0.005 or more, or when it has no score. The agent shows
you the plan, then runs [the session loop](#the-session-loop).

Two cases stop it until you answer:

- **Your release cutoff holds back a fix.** uv `exclude-newer`, pnpm `minimumReleaseAge` or npm
  `min-release-age` can refuse the only release that clears a CVE. The agent tells you the fix, the CVEs and the
  setting an exemption writes. For each fix you approve, it adds `--override <package>==<fix>` to
  `ossiq upgrade start`. It never edits the cutoff itself. See
  [CVE fixes past the release cutoff](../explanation/held-updates.md#cve-fixes-past-the-release-cutoff).
- **CVE data is missing.** At this tier, OSS IQ refuses to plan when the data didn't arrive. The agent passes
  `--allow-partial` only if you ask, because a plan built on missing data can look clean when it isn't.

The agent also tells you which CVEs the plan leaves open, and why. To fix one of them, ask for it. The agent then
plans `--to <package>@<range>`.

At the end, the agent names the CVEs the steps cleared. It never calls the project free of CVEs.

## Upgrade the project or one package

With `ossiq-upgrade`, the agent shows you the steps that `ossiq upgrade plan` lists and what the plan holds back.
Then it runs [the session loop](#the-session-loop). The default tier is `standard`. To move further or less far,
name [another tier](../recommendations/update-pyramid.md) in your prompt.

When one package needs a newer version, name the version range and the tier. Without a tier, the agent asks for
one first. Only `latest` and `cutting-edge` move another package across a major version.

The agent then runs `ossiq upgrade plan` and `ossiq upgrade start` with `--to <package>@<range>`. The package can
be one that another package pulls in. One step holds the package and
[everything that has to move with it](upgrade-step-by-step.md#what-moves-with-it).

When no path exists, OSS IQ answers `BLOCKED`. The agent tells you what stands in the way and asks how to go on.
It never works around the block. See
[When the answer is BLOCKED](upgrade-step-by-step.md#when-the-answer-is-blocked).

## The session loop

`ossiq-security` and `ossiq-upgrade` work through the same loop, one step at a time. The skills tell the agent to
show you the plan, but not to wait for your approval. To review the plan first, say so in your prompt.

1. The agent checks that `git status` is clean, so that its own code changes are easy to revert. If it isn't, the
   agent asks you to commit or stash.
2. `ossiq upgrade start` runs your test command once. If the tests already fail, no session starts.
3. `ossiq upgrade apply` installs the step and runs the tests.
4. When the tests pass, the agent runs `ossiq upgrade continue`. It then commits the manifest, the
   lockfile and any code it changed, with one line per package the step moved:

   ```text
   deps: lodash 4.17.15 → 4.18.1
   ```

5. When the tests fail, the agent reads the test output and the changelog, and makes one attempt to fix your
   code. Then it runs `ossiq upgrade test`. If the tests still fail, it runs
   `ossiq upgrade skip --reason "<why>"` and reverts its code changes with git.
6. When the package manager refuses the install, OSS IQ puts the manifest and the lockfile back. The agent skips
   the step and doesn't try it again.

If a newer release appears between the preview and the install, OSS IQ shows the step again. The agent reads the
new versions and applies them without asking you.

When every step is kept or skipped, the agent runs `ossiq upgrade finish`. It tells you which packages moved, which
steps it skipped, and why.

To keep a skipped package out of later runs, ask the agent to hold it. It adds `--hold` to `skip`, which writes
your `.ossiq.yaml`, and commits that file.

The skills never run `ossiq upgrade all`. That command is for running every step without an agent, as in CI. For
the JSON that each command prints, see
[Let a coding agent drive](upgrade-step-by-step.md#let-a-coding-agent-drive).

## Stop the agent from going around OSS IQ

The [hook](../basics/coding-agents.md#install-the-skills-and-the-hook) denies a raw install and tells the
agent what to run instead:

```text
OSS IQ: add packages through the install gate. Run `ossiq check <pkg>` and follow its verdict, then `ossiq add <pkg> --yes`.
```

It also denies removing a package, and tells the agent to ask you to do it:

```text
OSS IQ: removing a dependency is the engineer's call. Ask them to run this command.
```

The hook is a guardrail, not a sandbox. It judges `npm`, `pnpm` and `uv` commands, so `pip`, `yarn` and `poetry`
commands get through. So does a command hidden in `bash -c`, an alias or a script. For the files it writes and
everything it denies, see [Reference → `install hooks`](../reference/commands.md#install-hooks).

## Troubleshoot an agent setup

### The agent installs a package without OSS IQ

The agent didn't load the skill, or ignored it. Ask for the skill by name, and install the hook, which denies a raw
install either way.

If the hook is installed and an install still gets through, check two things:

- **In Codex**, the hook runs only after you open the project and run `/hooks` to trust it.
- **The command** might be one [the hook doesn't judge](#stop-the-agent-from-going-around-oss-iq), such as
  `pip install`.

### "claude is not on PATH, so the MCP server is not registered"

`ossiq install skills` wrote the skills but couldn't register the server. For Codex, the message names `codex`.
Once the agent's CLI is on your `PATH`, run the `mcp add` command at the end of the message, or run
`ossiq install skills` again. To see whether the server is registered, run `claude mcp get ossiq` or
`codex mcp list`.

### A skill from skills.sh can't find `ossiq`

Skills from `npx skills add ossiq/ossiq` run `ossiq`, or `uvx ossiq` when `ossiq` isn't on your `PATH`. If you
have neither, [install OSS IQ](../getting-started.md#install-oss-iq) permanently. You can also run
`npx @ossiq/cli install skills`, which writes skills that run OSS IQ through `npx`.

### The agent's shell timed out in the middle of a step

The session keeps the step, and OSS IQ remembers how far it got. The skills tell the agent to make sure that the
command has ended, because some shells leave it running in the background. The agent then runs
`ossiq upgrade status`, and tests the step again or rolls it back. If the tests take too long a second time, it
stops and tells you. For what each state means, see
[Stop or interrupt a run](upgrade-step-by-step.md#stop-or-interrupt-a-run).

### "An upgrade session is already in progress here."

A session from an earlier run is still open. Ask the agent to run `ossiq upgrade status` and resume
it, or run `ossiq upgrade abort` to discard it. For other session errors, see
[Troubleshoot a session](upgrade-step-by-step.md#troubleshoot-a-session).

### "`upgrade all` asks before it starts, and nobody can answer here."

The agent ran `ossiq upgrade all` with `--format agent`, so nobody could answer its question. The
skills use `ossiq upgrade start` instead. Ask for `ossiq-upgrade` by name.
