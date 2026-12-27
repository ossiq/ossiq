---
name: ossiq-security
description: >-
  Use to fix known vulnerabilities in a project's dependencies, and nothing else: a CVE, an audit alert, a
  Dependabot or npm audit finding, "security fixes only". OSS IQ moves the smallest set of packages that clears
  the exploitable CVEs, one step at a time, with tests and a commit per step, and names the CVEs it leaves open.
  For other version changes use ossiq-upgrade.
---

# Security fixes through OSS IQ

Run OSS IQ as `ossiq`. Not on PATH? Use `uvx ossiq` in its place. Run it from the project directory. Only the `security` tier moves
packages here, and only to clear a CVE with an EPSS of 0.005 or more, or with no score. Show the plan first, then start the session:

```bash
ossiq upgrade plan <project_path> --update-strategy security --format agent
ossiq upgrade start <project_path> --update-strategy security --test-command "<tests>" --format agent
```

- **CVEs the plan leaves open.** Read `open_cves` in the `plan` answer, before you start. Each item names a
  `package`, the `version` it will have, the advisory `ids` and `fix_versions`, and a `reason`:
  `below_threshold` (too unlikely to be exploited for this tier to move), `held` (a fix exists and the plan does
  not take it) or `no_fix`. Tell the engineer which CVEs stay and why. To fix one they ask for, use
  `upgrade plan <project_path> --to '<package>@<range with the fix>'`.
- **Held CVE fixes.** Read `held_cve_fixes` in the `plan` answer, before you start. Each item is a fix that the
  project's own release cutoff refuses (uv `exclude-newer`, pnpm `minimumReleaseAge`, npm `min-release-age`).
  It names the `package`, the `fix` release and the CVE ids it clears (`fixes`). **Ask the engineer before you
  exempt one**: it lifts their own supply-chain control. Tell them the fix, the CVEs and the setting it writes
  (`exception_setting`). For each fix they approve, add `--override <package>==<fix>` to the `start` command.
  Decide before `start`: once a session is open, `start` refuses to run. Never edit `exclude-newer` or
  `minimumReleaseAge` yourself.
- **Incomplete vulnerability data.** When `plan` or `start` refuses because advisory data is incomplete, stop
  and tell the engineer. Do not pass `--allow-partial` unless they ask for it: an answer built on missing data
  can look clean when it is not.
- **Private packages.** OSS IQ does not send private package names to public advisories unless `.ossiq.yaml`
  allows it, so it cannot see their CVEs. When you report, never call the project free of CVEs: name the CVEs
  the steps cleared.

Then follow the session loop. Each package in `step.packages` carries `cves` and `is_security`.

## The session loop

Every `upgrade` command takes `--format agent` and prints one JSON document on stdout. Each one starts with
`schema_version`; this skill reads version `1`, so stop and tell the engineer if you see another.

Before you start, `git status` must be clean, so your code fixes are easy to revert: if it isn't, ask the
engineer to commit or stash. Find the project's test command (`npm test`, `uv run pytest`, ...) and pass it as
`--test-command`. `start` runs it once first and refuses to begin when it already fails.

Then loop, one step at a time, never skipping ahead:

1. `ossiq upgrade apply --format agent` installs the step and runs the tests.
2. Exit `0` with `step.status` `AWAITING_REVIEW`: run `ossiq upgrade continue --format agent`, then commit
   the manifest, the lockfile and any code you changed. The message is one line per package the step moved
   (`step.packages`), each `deps: <package> <from> → <to>`.
3. Exit `3` means the step needs attention; `message` says why.
   - `AWAITING_REFACTOR`: the tests failed. Read `step.last_test.output_tail` and the package's `changelog`
     (when `crosses_major` is `true`, also `ossiq upgrade changelog --format agent`). Make **one**
     attempt to fix the project's code, then run `ossiq upgrade test --format agent`. When it exits `0`,
     continue and commit as in 2.
   - Still red after that one attempt: run `ossiq upgrade skip --reason "<why>" --format agent`, then
     `git restore` your own code changes and delete files you created. `skip` restores only the manifest and
     the lockfile, never code. Never move on from a red step. Add `--hold` to `skip` only when the engineer
     asks to keep the package out of later runs; it writes `.ossiq.yaml`, so commit that file.
   - A message that the versions changed means a newer release appeared: read the new step and `apply` again.
   - A message that starts "The install was refused" means the package manager refused the step. OSS IQ has put
     the manifest and the lockfile back. Do not run `apply` again: run
     `ossiq upgrade skip --reason "<the message>" --format agent` and tell the engineer at the end.
4. If a command is cut off before it answers, such as by a shell timeout, make sure it is no longer running. Then
   run `ossiq upgrade status --format agent` and read `step.status`:
   - `AWAITING_TEST`: the step is installed, but its tests did not finish. Run `ossiq upgrade test --format agent`
     with a longer timeout, and go on from 2 or 3. If it is cut off again, stop and tell the engineer.
   - `INTERRUPTED`: an install or an undo did not finish. Run `ossiq upgrade rollback --format agent`, then
     `apply` or `skip` the step again.
5. `ossiq upgrade rollback --format agent` puts an applied step back to its preview. `commands` in every
   response lists what makes sense next.

`outcome` is `COMPLETED` once every step is kept or skipped; run `ossiq upgrade finish --format agent` to
end the session. `NOTHING_TO_DO` means there is nothing to upgrade. Do not delete `.ossiq/`. When you are
done, tell the engineer which packages moved and which steps you skipped, with the reason.

## Dependencies change only through OSS IQ

Never edit a manifest or a lockfile by hand (`package.json`, `pyproject.toml`, `package-lock.json`,
`pnpm-lock.yaml`, `uv.lock`), and never run a package manager to change dependencies:
`npm install <pkg>`, `npm update`, `pnpm add`, `pnpm update`, `uv add`, `uv remove`, `uv lock --upgrade`,
`pip install`. A new package goes in through `ossiq add`, after `ossiq check`. A version change goes
through `ossiq upgrade`. If neither can do what is needed, tell the engineer instead of working around it. A hook may refuse such a command: follow the
reason it gives instead of trying another way.
