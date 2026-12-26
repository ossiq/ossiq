---
title: Upgrade one package at a time
description: Step through your updates with ossiq upgrade. Preview each one, install it, run your tests, then keep, roll back or skip it. A coding agent can drive the same steps.
---

# Upgrade one package at a time

Run `ossiq upgrade start`, and OSS IQ queues the updates `ossiq upgrade plan` lists as steps. Each step shows what
changes, installs it and runs your tests. You then keep it, roll it back or skip it before the next
step begins. A failing step stops one package, not the whole batch.

`ossiq upgrade` works with npm, pnpm, uv and pip projects that have a `requirements.txt`. It does not
commit anything, so commit between steps if you want a commit per package.

The session lives in a `.ossiq/` directory in the project. It holds `update-progress.json` and a copy
of the manifest and lockfile from before each step, and it ignores itself, so `git add -A` skips it.
Every command reads the session from there, so you can close the terminal and come back.

## Start a session

1. Start the session with the command that tests your project:

   ```bash
   ossiq upgrade start --test-command "npm test"
   ```

   OSS IQ runs the test command once before it changes anything. If that run fails, no session
   starts, so a failure after a step always points at that step.

2. Read the queue it prints:

   ```text
   ──────────────────────── OSS IQ — Upgrade: step 1 of 7 ─────────────────────────
     ▶    1  lodash 4.17.15 → 4.18.1  PENDING
          2  qs 6.10.1 → 6.17.1  PENDING
          3  semver 7.3.5 → 7.8.6  PENDING
          4  uuid 8.3.2 → 14.0.3  PENDING
          5  dayjs 1.10.0 → 1.11.23  PENDING
          6  chalk 4.0.0 → 6.0.1  PENDING
          7  get-intrinsic 1.3.0 → 1.3.1  PENDING
   ```

A step is one direct dependency plus the packages that must move with it. Those are the transitive
copies it pulls in and the peers that only work together, such as `react` and `react-dom`.

A transitive update that no direct dependency pulls in is its own step, right after the step of
the direct dependency it sits under. A [peer repair](../reference/update-rules.md#peer-repairs-npm-and-pnpm)
is a step of its own too, right after the first step that moves a package needing the peer. It lists
no installed version, because it adds the peer to your manifest.

OSS IQ orders the steps by:

1. Install pass (see [Install passes](../reference/commands.md#install-passes)).
2. Packages with a CVE before the rest, highest EPSS (exploit probability) score first.
3. Smaller version bumps before larger ones.
4. Name.

`start` accepts the options of [`upgrade plan`](../reference/commands.md#plan-and-apply), such as
`--update-strategy latest`, and four of its own:

| Option | Effect |
|---|---|
| `--test-command CMD` | Run `CMD` before the first step and after every install |
| `--limit N` | Queue only the first `N` steps |
| `--package NAME` | Queue only the step of one direct dependency, at the version the plan picks |
| `--to NAME@RANGE` | [Move one package to a version you need](#upgrade-one-package-to-a-version) |

## See what a plan leaves open

`upgrade plan` ends with *Still open after this plan*. It lists each advisory that the plan leaves in
place, with one of three reasons:

- Too unlikely to be exploited to move for.
- A fix exists, and the plan does not take it.
- No release fixes it.

To take a fix, aim `--to` at a range that contains it.

## Upgrade one package to a version

When you need a feature from a newer release, aim `--to` at the range. The package can be one you
declare or one that another package pulls in. `upgrade plan` shows the path first and changes nothing:

```bash
ossiq upgrade plan --to 'semver@^7'
ossiq upgrade start --to 'semver@^7' --test-command "npm test"
```

OSS IQ picks the newest release in the range that isn't deprecated. It must also pass the cooldown, your
[supply-chain policy](set-a-supply-chain-policy.md), your runtime and the package manager's own limits.

Other packages move only where they must, all in one step:

- Peers: the ones the new release needs, and the installed packages whose peer range rejects it.
- Parents: a package whose range rejects the new version. OSS IQ takes its lowest release that accepts
  it and passes the same filters, then checks that package's own parents the same way.
- With uv, which installs one copy of each package, what the new releases require moves too.

The manifest gets the exact versions, as `--override` writes them. A package you don't declare gets an
override: `overrides` for npm and pnpm, `override-dependencies` for uv. OSS IQ doesn't check npm aliases
as parents, or packages the scan leaves out, such as dev-only ones under `--production`.

Before it shows the path, OSS IQ has your package manager resolve each step, lockfile only, and then
puts your files back. Your installed packages don't change.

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
──────────────────────────────────── OSS IQ — Upgrade: planned ─────────────────────────────────────
       1  debug 2.6.9 → 3.2.7 +1 more
```

`--to` answers `BLOCKED` (exit status 3) with what stands in the way, in these cases:

- No release in the range passes the filters.
- The package isn't installed (add it with `ossiq add`), or a package the path needs is [held](#hold-a-package-out-of-later-runs).
- A needed release is older than the installed one.
- A peer or a parent has no release that fits.
- Under `security`, `deprecation` or `standard`, the path would move another package across a major
  version. `--update-strategy latest` or `cutting-edge` allows it.
- Your package manager refuses a step. The message holds its own error.

## Read a step

`start` also shows everything OSS IQ knows about the first update:

- the row `status --full` prints for the package
- the `info` report for the target version
- the module-system and engine breaks
- a summary of the changelog

A package that moves with it gets its row too.

To read the changelog of every version in the step, run:

```bash
ossiq upgrade changelog
```

Add `--web` to open the same range on [changelogiq.dev](https://changelogiq.dev) in your browser.

The changelogs come from changelog IQ. OSS IQ sends it the ecosystem, the package name and the two
versions. The first request for a range can take a while, because the service writes the changelog then.
OSS IQ waits and reports progress on stderr. When the service is unreachable, the step shows "Not
available" with the web link, and nothing else changes.

## Apply a step and test it

1. Install the step and run the test command:

   ```bash
   ossiq upgrade apply
   ```

   OSS IQ plans again first. If a newer release appeared since the preview, it shows the new
   versions and exits with status 3. It never installs versions you haven't seen.

2. Check the result:

   ```text
     ▶ ●  1  lodash 4.17.15 → 4.18.1  AWAITING_REVIEW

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

## Fix a step whose tests fail

A failing step exits with status 3 and waits in `AWAITING_REFACTOR`:

```text
  ▶ ✗  6  chalk 4.0.0 → 6.0.1  AWAITING_REFACTOR

  Installed, but the tests failed (exit 1).

  Test command exited with 1. Last output:
      banner: (text) => chalk.bold(text),
                              ^

    TypeError: chalk.bold is not a function
  ...
```

`continue` and `finish` refuse until the tests pass. You have three choices:

- **Fix the code, then run the tests again.** Repeat as often as you need, by hand or with a
  coding agent:

  ```bash
  ossiq upgrade test
  ```

  Once they pass, run `ossiq upgrade continue`.

- **Roll the step back** to its preview, and decide again:

  ```bash
  ossiq upgrade rollback
  ```

- **Skip the step** with a reason, which rolls it back first:

  ```bash
  ossiq upgrade skip --reason "chalk 6 needs ESM"
  ```

A rollback puts the manifest and lockfile back and reinstalls from them. It does not touch your
code. Code you changed to fit the new version stays in your working tree, so revert it with git.

## Stop early or start over

| Command | Effect |
|---|---|
| `ossiq upgrade finish` | Ends the session and keeps what is installed. An applied step whose tests pass counts as kept. It refuses while the tests fail |
| `ossiq upgrade abort` | Puts the manifest and lockfile back as they were at `start`, reinstalls, and ends the session |

After you keep or skip the last step the session stays open, so `abort` can still put back
everything since `start`. Run `finish` to keep the result, or `abort` to undo it. Only those two end
the session.

## Run every step without stopping

When your tests are good enough to judge each step, run `ossiq upgrade all` and let OSS IQ do the
stepping. It queues the same steps as `start`, asks you once, and then decides each step itself:

```bash
ossiq upgrade all --test-command "npm test"
```

OSS IQ lists the steps, names every move marked `⚠`, and asks "Install N steps, each tested and put
back if it fails?" Answer `n`, and nothing changes. Answer `y`, and for each step it installs
the step and runs your test command:

| What happens | The step ends |
|---|---|
| The tests pass | `COMPLETED`, and the run moves on |
| The tests fail | Rolled back and `SKIPPED`, with the note "tests failed (exit 1); rolled back" |
| The package manager refuses the install | Rolled back and `SKIPPED`, with the note "install refused: ..." |
| Planning again adds a move you did not agree to | `SKIPPED` with a note, and nothing is installed |
| An earlier step already moved the package | `SKIPPED` with the note "no longer recommended". Installing `vue` often moves the packages under it |

Each step is printed on stderr as it starts and as it ends. The run ends with the steps and their
notes, and asks "Keep what was installed?" Answer `y` to end the session and keep the result. Answer
`n`, and OSS IQ puts the manifest and lockfile back as they were at the start, as `abort` does.

The exit status is 0 when every step was kept, and 3 when a step was skipped because its tests failed,
its install was refused, or planning again added a move to review. A step that an earlier step already
made unnecessary is no failure: it counts as "no longer needed" and leaves the exit status at 0. Read
the notes of the skipped steps, then step through them with `ossiq upgrade start --package NAME`, or
leave them out.

Without a terminal, nobody can answer, so `upgrade all` stops before it scans and asks for `--yes`.
That includes `--format agent`. With `--yes`, it asks nothing and ends the session when the run is
over:

```bash
ossiq upgrade all --yes --test-command "npm test"
```

Without a test command, every step that installs is kept, and the summary says "No test command was
set, so nothing was checked." Set `upgrade.test-command` in `.ossiq.yaml` to avoid typing it.

### When planning again changes a step

OSS IQ plans again before every step after the first. A release can appear while the run goes, and
an earlier step can change what a later one needs. The rule is:

- **It takes the new versions.** A later patch release, or a newer version of a package without `⚠`,
  is installed without asking.
- **It skips the step when the new plan adds a move you did not agree to.** The first question names
  every `⚠` move with the version it will install. The step is skipped, with a note, when planning
  again adds another `⚠` move, or moves one of them to a different version. The note names the move.
- **It skips a step that nothing recommends any more**, with the note "no longer recommended". That
  happens when an earlier step already moved its packages, and it does not count as a failure.

A `⚠` move widens the declared range of a package (`^4.0.0` becomes `^5.0.0`) or goes to a version
with a known break. Both need your agreement, which is why a changed one is never installed unseen.
The summary at the end of the run lists each skipped step with its note. Run `ossiq upgrade all` again to see what is left.

### Stop or interrupt a run

Press Ctrl-C, or lose the terminal, and the session stays in `.ossiq/`. `ossiq upgrade status` shows
it, with the step that was running still `PENDING`. Run `ossiq upgrade abort` to put everything back
as it was at the start, or `ossiq upgrade finish` to keep what is installed.

A run also stops when the package manager fails where a step cannot be put back. It prints "The run
stopped at step N", exits with status 3, and leaves the session. The project files are as they were
before that step, but the installed packages might not match them. Fix the cause (a registry that is
down, no network), then run `ossiq upgrade abort`.

## Hold a package out of later runs

`skip` leaves a step out of this session only. Add `--hold` to keep its package out of every later
run:

```bash
ossiq upgrade skip --reason "the new major breaks our parser" --hold
```

OSS IQ writes the package and the reason to `.ossiq.yaml`, keeping your comments, and creates the file
when there is none:

```yaml
# .ossiq.yaml
version: 1
upgrade:
  holds:
    - package: semver
      reason: the new major breaks our parser
```

Every `upgrade plan`, `upgrade start` and `upgrade all` then lists it under *Held by .ossiq.yaml* and leaves it where it is.
Delete the entry to release it. `--hold` needs `--reason`. Commit the file so your team gets the hold.

## Work from a menu

Add `--interactive` to `start`, `continue` or `status`, and OSS IQ asks which action to take after
each step, offering only the actions the step allows:

```text
  a apply   c changelog   w web   s skip   f finish   x abort   q quit
Choose:
```

Each key runs the subcommand with the same name, `n` (next step) runs `continue`, and `w` opens the
changelog on the web. `q` leaves the session as it is. Run `ossiq upgrade continue --interactive`
to pick it up again. On a step you have not applied yet, `continue` shows it without changing
anything.

## Let a coding agent drive

Every subcommand takes `--format agent` and prints one JSON document on stdout. Output from npm,
uv and your test command goes to stderr, so stdout stays valid JSON.

| Exit status | Meaning |
|---|---|
| `0` | The command did what you asked |
| `1` | An error stopped it. See [Troubleshoot a session](#troubleshoot-a-session) |
| `3` | The step needs attention: the tests failed, the install was refused, or the versions to install changed. For `upgrade all`, a step was skipped or the run stopped |

The loop for an agent:

1. `ossiq upgrade start --format agent --test-command "npm test"`, then read `step.packages`. Each
   package has `from`, `to`, `cves` and the flags `is_security`, `needs_ack`, `crosses_major` and
   `requires_constraint_widening`. A direct package also has `breaking_change`, `engine_compatible`
   and a `changelog` summary: `risk_level`, `breaking_change` and `migration_guides`.
2. `ossiq upgrade apply --format agent`.
3. On exit status 3, read `step.last_test.output_tail`, fix the code, and run
   `ossiq upgrade test --format agent` until it exits 0.
4. `ossiq upgrade continue --format agent`.
5. `rollback` or `skip` when the fix isn't worth it. The `commands` field lists the subcommands
   that make sense next.

`outcome` is `IN_PROGRESS` while a step is open and `COMPLETED` once you have kept or skipped every step.
The session ends as `FINISHED` or `ABORTED`. `NOTHING_TO_DO` means the plan is empty.
`ossiq upgrade changelog --format agent` adds the breaking items (`changelogs[].breaking`) and the
whole changelog (`changelogs[].markdown`).

Every document starts with `schema_version`, which is `1`. `steps` lists the whole queue only in
the output of `plan` and `status`; elsewhere it is `null`, and `session.pending` counts the steps
left. The `ossiq-upgrade` and `ossiq-security` skills teach Claude Code, Codex and Copilot this loop,
with a commit per step: see [Work with a coding agent](work-with-a-coding-agent.md#the-session-loop).

## Set defaults for the project

Put the test command and a step limit in the project's `.ossiq.yaml`, and `start` uses them unless
a flag says otherwise:

```yaml
# .ossiq.yaml
version: 1
upgrade:
  limit: 3
  test-command: "npm test"
```

The command runs in your shell, from the project directory, so commit it only if everyone who
runs `ossiq upgrade` should run it. See [Project policy file](../reference/configuration.md#project-policy-file).

(troubleshoot-a-session)=
## Troubleshoot a session

### "An upgrade session is already in progress here."

A session already exists for this project. Run `ossiq upgrade status` to resume it, or
`ossiq upgrade abort` to discard it.

### "The test command already fails before any upgrade"

The test command failed on the untouched project, and the message ends with its last output. Fix
those tests first, or start without `--test-command`.

### "`ossiq upgrade` does not support ... projects yet."

Only npm, pnpm, uv and pip projects with a `requirements.txt` can step through updates. A project
with a `pylock.toml` is scanned, but `plan`, `start` and `all` refuse it.

### "`upgrade all` asks before it starts, and nobody can answer here."

`ossiq upgrade all` asks one question before it starts, and there is no terminal to answer it, or you
passed `--format agent`. Add `--yes` to run without asking.

### "The versions to install changed since the preview."

A newer release appeared between the preview and `apply`, and the step now shows the new versions.
If the new versions only install with another package's update, that package joins this step too.
Read them, then run `ossiq upgrade apply` again.

### "No upgrade session in this project."

`.ossiq/` holds no session here. Run `ossiq upgrade start`, or run the command from the project
directory you started in.

### "The session file is unreadable"

Someone edited the file in `.ossiq/`, or another OSS IQ version wrote it. Run `ossiq upgrade abort` with
the version that started the session, or delete `.ossiq/` to forget it. Deleting it leaves the project
files as they are now.
