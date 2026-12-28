---
title: Upgrade one package at a time
description: Step through your updates with ossiq upgrade. Preview each one, install it, run your tests, then keep, roll back or skip it. A coding agent can drive the same steps.
---

# Upgrade one package at a time

Run `ossiq upgrade start`, and OSS IQ queues the updates `ossiq upgrade plan` lists as steps. You see what
each step changes, install it and run your tests. Then you decide whether it stays:

```bash
ossiq upgrade start --test-command "npm test"   # queue the steps
ossiq upgrade apply                             # install and test
ossiq upgrade continue                          # keep, show next
ossiq upgrade finish                            # end, keep result
```

Repeat `apply` and `continue` for each step. When the tests fail, you can fix your code, roll the step back
or skip it, and the other steps still go ahead. To have OSS IQ decide every step for you, see
[Upgrade your dependencies](../basics/upgrade.md).

`ossiq upgrade` works with npm, pnpm and uv, and with pip projects that have a `requirements.txt`. It commits
nothing, so commit between steps if you want one commit per package.

You can close the terminal and come back, because the session lives in a `.ossiq/` directory in your project.
Git ignores that directory. [It also holds the copies](../reference/commands.md#files-the-session-keeps) of
your manifest and lockfile that a rollback restores.

## Start a session

1. Start with the command that tests your project:

   ```bash
   ossiq upgrade start --test-command "npm test"
   ```

   OSS IQ runs the tests once before it changes anything. If they already fail, no session starts, so a
   later failure points at the step you installed.

2. Read the queue it prints:

   ```text
     ▶    1  lodash 4.17.15 → 4.18.1 CVE ⚠  PENDING
          2  qs 6.10.1 → 6.17.2 CVE ⚠  PENDING
          3  get-intrinsic 1.3.0 → 1.3.1  PENDING
          4  semver 7.3.5 → 7.8.6 CVE ⚠  PENDING
          5  uuid 8.3.2 → 11.1.1 CVE ⚠  PENDING

     ⚠ widens a declared range or carries a known break
       lodash  4.17.15 → 4.18.1
       qs      6.10.1  → 6.17.2
       semver  7.3.5   → 7.8.6
       uuid    8.3.2   → 11.1.1
   ```

   | Mark | Meaning |
   |---|---|
   | `CVE` | The installed version has a known vulnerability |
   | `⚠` | The step changes a range or an exact pin that leaves the new version out, or it moves to a version with a known break |
   | `+1 more` | Another package moves in the same step |

   The lines under `⚠` show what changes in your manifest.
   [How a step is written](../recommendations/the-cycle.md#how-a-step-is-written) explains the new ranges.

### What a step holds

A step is one direct dependency plus the packages that must move with it. Those are the transitive
copies it pulls in and the peers that only work together, such as `react` and `react-dom`.

Three other kinds of step can appear in the queue:

- **A transitive update** that no direct update brings along. It usually comes right after the step of the
  direct dependency it sits under.
- **A [peer repair](../reference/update-rules.md#peer-repairs-npm-and-pnpm)**, which adds a missing peer to your
  manifest. It comes right after the first step that moves a package needing the peer.
- **A cleanup**, on npm and pnpm. It comes first, moves no package, and
  [removes overrides](../reference/constraints.md#oss-iq-removes-its-own-overrides-once-nothing-needs-them) that
  OSS IQ wrote and nothing needs any more.

OSS IQ orders the steps by:

1. Install pass (see [Install passes](../reference/commands.md#install-passes)).
2. Packages with a CVE before the rest, highest EPSS (exploit probability) score first.
3. Smaller version bumps before larger ones.
4. Name.

### Choose what goes into the queue

`start` takes every option of [`upgrade plan`](../reference/commands.md#plan-and-apply), such as
`--update-strategy latest`. These options shape the session:

| Option | Effect |
|---|---|
| `--test-command CMD` | Run `CMD` before the first step and after every install |
| `--limit N` | Queue only the first `N` steps |
| `--package NAME` | Queue only the step of one direct dependency, at the version the plan picks |
| `--to NAME@RANGE` | [Move one package to a version you need](#upgrade-one-package-to-a-version) |

`upgrade plan` takes `--package` and `--to` too, so you can preview the same step without starting a session.

## Read a step

After the queue, `start` prints what OSS IQ knows about the first step:

- the row `status --full` prints for the package
- the `info` report for the target version
- the module-system and engine breaks, under *What changes*
- a summary of the changelog

A package that moves with it gets its row too.

To read the changelog of every version in the step, run:

```bash
ossiq upgrade changelog
```

Add `--web` to open the same range on [changelogiq.dev](https://changelogiq.dev) in your browser.

The changelogs come from changelog IQ. OSS IQ sends it the ecosystem, the package name and the two
versions. A [private package](../private-registries/limits.md#what-a-private-package-doesnt-get) has no changelog, because
OSS IQ keeps its name to itself.

The first request for a range can take a while, because the service writes the changelog then. OSS IQ
waits up to 15 minutes and reports progress on stderr. If no changelog arrives, the step shows "Not
available" with the web link, and you can still install it.

## Apply a step and test it

1. Install the step and run the test command:

   ```bash
   ossiq upgrade apply
   ```

   OSS IQ plans again first. If a newer release appeared since the preview, it shows the new
   versions and exits with status 3. It never installs versions you haven't seen.

   OSS IQ keeps the output of your package manager and your tests off the screen unless they fail. It
   prints the test command when the command starts. The test command gets no keyboard input, so use one
   that runs without asking, not a watch mode. Add `--verbose` to see all output as it arrives.

2. Check the result:

   ```text
     ▶ ●  1  lodash 4.17.15 → 4.18.1 CVE ⚠  AWAITING_REVIEW
   ...
     Installed. The tests passed.

     Next
       ossiq upgrade test
       ossiq upgrade rollback
       ossiq upgrade continue
       ossiq upgrade skip
       ossiq upgrade finish
       ossiq upgrade abort
   ```

3. Keep the step and move to the next one:

   ```bash
   ossiq upgrade continue
   ```

Without a test command, `apply` stops at "Installed. No test command is set, so nothing was checked."

If your package manager refuses the install, OSS IQ puts your files back, shows the error and exits with
status 3. The step is still `PENDING`, so you can skip it or try again.

## Fix a step whose tests fail

A failing step exits with status 3 and waits in `AWAITING_REFACTOR`. Here, `chalk` 6 breaks a project that
loads it with `require()`:

```text
  ▶ ✗  1  chalk 4.0.0 → 6.0.1 ⚠  AWAITING_REFACTOR
...
  Installed, but the tests failed (exit 1).

  Test command exited with 1. Last output:
      banner: (text) => chalk.bold(text),
                              ^

    TypeError: chalk.bold is not a function
...
```

`continue` and `finish` refuse until the tests pass. Pick what to do with the step:

| To | Run |
|---|---|
| Fix your code and test again, as often as you need | `ossiq upgrade test`, then `ossiq upgrade continue` once the tests pass |
| Undo the step and decide again | `ossiq upgrade rollback` |
| Undo the step and leave it out | `ossiq upgrade skip --reason "chalk 6 is ESM-only"` |

A rollback puts the manifest and lockfile back and reinstalls from them. It does not touch your
code. Code you changed to fit the new version stays in your working tree, so revert it with git.

## Stop early or start over

| Command | Effect |
|---|---|
| `ossiq upgrade finish` | Ends the session and keeps what is installed, including a step you applied but didn't `continue`. It refuses while the tests fail or a step is unfinished |
| `ossiq upgrade abort` | Puts the manifest and lockfile back as they were at `start`, reinstalls, and ends the session |

After you keep or skip the last step, the session stays open, so `abort` can still undo everything
since `start`. Run `finish` to keep the result. Only those two commands end the session.

## Upgrade one package to a version

When you need a feature from a newer release, name the package and a range with `--to`. The package can be one
you declare or one that another package pulls in. `upgrade plan` shows the path first and changes nothing:

```bash
ossiq upgrade plan --to 'semver@^7'
ossiq upgrade start --to 'semver@^7' --test-command "npm test"
```

OSS IQ picks the newest stable release in the range that passes these checks:

- The release isn't deprecated or malicious.
- It passes the cooldown and your [supply-chain policy](set-a-supply-chain-policy.md).
- It runs on your runtime, and your package manager's own limits allow it.

A release with no exploitable CVE wins over a newer one that has one. A CVE counts as exploitable when its EPSS
score is 0.005 or more, or when it has no score.

The manifest gets the exact version, even where you declared a range: with `--to 'semver@~7.5.0'`, `^7.3.5`
becomes `7.5.4`. A package you don't declare gets an override: `overrides` for npm and pnpm,
`override-dependencies` for uv. On pip, `--to` moves only packages listed in your `requirements.txt`.

### What moves with it

Other packages move only where they must, all in one step:

- **Peers:** the ones the new release needs, and the installed packages whose peer range rejects it.
- **Parents:** a package whose range rejects the new version moves to its lowest release that accepts it and
  passes the same checks. OSS IQ then checks that package's own parents the same way. On npm and pnpm, this
  applies only when you don't declare the target yourself. When you do, its parents keep their own copy.
- **Requirements, with uv and pip:** what the new releases require, because these install one copy of each
  package.

OSS IQ doesn't check npm aliases as parents, or packages the scan leaves out, such as dev-only ones
under `--production`.

Before it shows the path, OSS IQ has your package manager resolve each step without installing it, and then
puts your files back.

For example, `debug@2.6.9` pins `ms` at `2.0.0`. Reaching `ms@^2.1` means moving `debug` across a major
version, which the default tier refuses:

```bash
ossiq upgrade plan --to 'ms@^2.1'
```

```text
  Reaching the target would move debug across a major version (2.6.9 → 3.2.7). Only
--update-strategy latest or cutting-edge allows that for a package other than ms.
```

With `latest`, one step moves both:

```bash
ossiq upgrade plan --to 'ms@^2.1' --update-strategy latest
```

```text
       1  debug 2.6.9 → 3.2.7 +1 more
```

### When the answer is `BLOCKED`

When no path exists, OSS IQ answers `BLOCKED`, says what stands in the way and exits with status 3:

| What stands in the way | What you can do |
|---|---|
| No release in the range passes the checks | Try a wider range, or [resolve the block](resolve-blocked-updates.md) |
| The package isn't installed | Add it with `ossiq add` |
| The package, or one the path needs, is [held](#hold-a-package-out-of-later-runs) | Delete the hold |
| The newest usable release is older than the installed one | Aim at a newer range |
| A peer or a parent has no release that fits | Try a wider range |
| The path moves another package across a major version | Add `--update-strategy latest`. The package you name can cross one at any tier |
| Your package manager refuses a step | Read its error, which the message quotes |

A range that matches no release at all, such as `semver@^99`, is an error with exit status 1.

## See what a plan leaves open

`upgrade plan` and `upgrade start` list the advisories that the plan doesn't fix, and why:

```text
Still open after this plan — 2 advisories:
  semver 7.3.5  GHSA-c2qf-rxjj-qqgw HIGH EPSS 0.0276, fixed in 7.5.2 — the plan does not take the fix
  semver 7.3.5  GHSA-rfgr-cjwv-66j6 MEDIUM EPSS 0.0031, fixed in 7.8.6 — too unlikely to be exploited to move for
```

| Reason | Meaning |
|---|---|
| "too unlikely to be exploited to move for" | The EPSS score is under 0.005 |
| "the plan does not take the fix" | A fix exists, but something keeps it out, such as a hold, the tier or `--package` |
| "no fixed release" | No newer release fixes it |

To take a fix, aim [`--to`](#upgrade-one-package-to-a-version) at a range that contains it.

## Hold a package out of later runs

`skip` leaves a step out of this session only. Add `--hold` to keep its package out of every later
run:

```bash
ossiq upgrade skip --reason "chalk 6 is ESM-only" --hold
```

OSS IQ writes the package and the reason to the `.ossiq.yaml` that covers the project, which can be in a parent
directory. It keeps your comments, and creates the file when there is none:

```yaml
# .ossiq.yaml
version: 1
upgrade:
  holds:
    - package: chalk
      reason: chalk 6 is ESM-only
```

Commit the file so your team gets the hold. `--hold` needs `--reason`, because later runs show it:

- `upgrade plan`, `upgrade start` and `upgrade all` list the package under *Held by .ossiq.yaml* and leave
  it where it is.
- `status` and `info` still show the newer version, with `↳ held in .ossiq.yaml: <reason>`. *What's Next*
  reads `Held`, unless a more urgent label applies, such as `Check for the Fix` or `Find alternative`.

To release the package, delete its entry.

## Run every step without stopping

`ossiq upgrade all` queues the same steps as `start` and decides each one itself. For the command, see
[Upgrade your dependencies](../basics/upgrade.md). For its questions, exit statuses and use in CI, see
[Reference → `upgrade all`](../reference/commands.md#upgrade-all).

Each step ends with a status, and a skipped step has a note that says why:

| What happens | How the step ends |
|---|---|
| The tests pass | `COMPLETED` |
| The tests fail | Rolled back and `SKIPPED`: "tests failed (exit 1); rolled back" |
| The package manager refuses the install | Rolled back and `SKIPPED`: "install refused: ...", with the package manager's output |
| Planning again adds a move you did not agree to | `SKIPPED` before anything is installed. The note names the move |
| Nothing is left to do: an earlier step already moved the package, or the new plan has no update for it | `SKIPPED`: "no longer recommended". This doesn't count as a failure |

After the run, read the notes of the skipped steps. Then run `ossiq upgrade start` to go through what is left, or
`ossiq upgrade start --package NAME` for one direct dependency.

### When planning again changes a step

OSS IQ plans again before every step after the first. A release can appear during the run, and an earlier step
can change what a later one needs. Two rules apply:

- **It installs new versions without asking**, such as a later patch release.
- **It skips a step that needs a new agreement from you.** Before the run, OSS IQ names every `⚠` move and its
  version. If planning again adds a `⚠` move or changes the version of one, OSS IQ skips that step.

Run `ossiq upgrade all` again to see what is left.

### Stop or interrupt a run

If you press Ctrl-C or lose the terminal, the session stays in `.ossiq/`. `ossiq upgrade status` shows how far
the running step got:

| State | What it means | What to run |
|---|---|---|
| `AWAITING_TEST` | The step is installed, but its tests didn't finish | `ossiq upgrade test`, then `continue` once they pass |
| `INTERRUPTED` | The install or the rollback didn't finish, so the packages may be half installed | `ossiq upgrade rollback`, then `apply` to try again |

You can also leave the step out with `skip`. `continue` and `finish` refuse a step in either state. To put
everything back as it was at the start, run `ossiq upgrade abort`.

Interrupting `ossiq upgrade apply` leaves the step in the same states.

A run also stops when the package manager fails and OSS IQ can't put the step back. It prints "The run
stopped at step N", exits with status 3 and leaves that step `INTERRUPTED`. Your manifest and lockfile are as
they were before the step, but the installed packages might not match them. Fix the cause, such as a registry
that is down. Then run `ossiq upgrade rollback` to try the step again, or `ossiq upgrade abort` to undo the
whole run.

## Work from a menu

Add `--interactive` to `start`, `continue` or `status`, and OSS IQ asks for the next action after each step. It
offers only what the step allows:

```text
  c changelog   a apply   s skip   f finish   x abort   w web   q quit
Choose: a
  t test   r rollback   n next step   s skip   f finish   x abort   q quit
Choose:
```

Each key runs the subcommand of the same name, with three exceptions:

| Key | What it does |
|---|---|
| `n` | Runs `continue` |
| `w` | Opens the changelog in your browser |
| `q` | Leaves the session as it is. `ossiq upgrade continue --interactive` picks it up again |

## Let a coding agent drive

Add `--format agent` to any subcommand, and it prints one JSON document on stdout. Progress and errors go
to stderr. An error leaves stdout empty, so check the exit status first:

| Exit status | Meaning |
|---|---|
| `0` | The command did what you asked |
| `1` | An error stopped it. See [Troubleshoot a session](#troubleshoot-a-session) |
| `3` | The step needs attention, or `--to` is `BLOCKED`. `message` says why. For `upgrade all`, a step failed or needs your review, or the run stopped |

The loop for an agent:

1. Run `ossiq upgrade start --format agent --test-command "npm test"`. Read `step.packages`: what moves, its CVEs
   and what might break. [Upgrade sessions](../reference/export-and-agent-format.md#upgrade-sessions) lists the
   fields.
2. Run `ossiq upgrade apply --format agent`.
3. On exit status 3, read `step.status`:
   - `AWAITING_REFACTOR`: the tests failed. Read `step.last_test.output_tail`, fix the code, and run
     `ossiq upgrade test --format agent` until it exits 0.
   - `PENDING`: nothing was installed. The versions changed since the preview, or the package manager refused
     the install. `message` says which.
4. Run `ossiq upgrade continue --format agent`, and go back to step 2.
5. Run `rollback` or `skip` when the fix isn't worth it. `commands` lists the subcommands that make sense next.
6. When `outcome` is `COMPLETED`, run `ossiq upgrade finish --format agent`.

If something cuts a command off, such as a shell timeout, make sure it is no longer running. Then run
`ossiq upgrade status --format agent`. When `step.status` is `AWAITING_TEST`, run `test`. When it is
`INTERRUPTED`, run `rollback`, then `apply` again.

The `ossiq-upgrade` and `ossiq-security` skills teach Claude Code, Codex and Copilot this loop, with a commit
per step. See [Work with a coding agent](work-with-a-coding-agent.md#the-session-loop).

## Set defaults for the project

Put the test command and a step limit in the project's `.ossiq.yaml`. `start` and `all` use them unless
a flag says otherwise:

```yaml
# .ossiq.yaml
version: 1
upgrade:
  limit: 3
  test-command: "npm test"
```

OSS IQ runs the command with `/bin/sh` on macOS and Linux, from the project directory. Commit it only if
everyone who runs `ossiq upgrade` should run it. See
[Project policy file](../reference/configuration.md#project-policy-file).

(troubleshoot-a-session)=
## Troubleshoot a session

### "An upgrade session is already in progress here."

A session already exists for this project. Run `ossiq upgrade status` to resume it, or
`ossiq upgrade abort` to discard it.

### "The test command already fails before any upgrade"

The test command failed on the untouched project, and the message ends with its last output. Fix
those tests first, or start without `--test-command`.

### "`ossiq upgrade` does not support ... projects yet."

Only npm, pnpm, uv, and pip with a `requirements.txt` can step through updates. OSS IQ scans a project
with a `pylock.toml`, but `plan`, `start` and `all` refuse it.

### "`upgrade all` asks before it starts, and nobody can answer here."

`ossiq upgrade all` asks one question before it starts, and there is no terminal to answer it, or you
passed `--format agent`. Add `--yes` to run without asking.

### "The versions to install changed since the preview."

A newer release appeared between the preview and `apply`, and the step now shows the new versions.
If they only install with another package's update, that package joins this step too.
Read them, then run `ossiq upgrade apply` again.

### "No upgrade session in this project."

`.ossiq/` holds no session here. Run `ossiq upgrade start`, or run the command from the project
directory you started in.

### "The session file is unreadable"

Someone edited `.ossiq/update-progress.json`, or another OSS IQ version wrote it. `ossiq upgrade abort` can't
read the file either, unless you run the version that started the session. To recover without it:

1. To undo the session, copy the files in `.ossiq/snapshots/start/` back to your project and reinstall. To keep
   what is installed, skip this step.
2. Delete `.ossiq/`.
