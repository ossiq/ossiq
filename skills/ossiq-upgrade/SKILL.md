---
name: ossiq-upgrade
description: >-
  Use to update a project's dependencies, other than security-only fixes: "update the dependencies", "bump X",
  "X needs a newer version", a version conflict. OSS IQ plans the order of the updates and applies them one
  step at a time, with tests and a commit per step. For security fixes only use ossiq-security; to review
  without changing anything use ossiq-status.
---

# Upgrade dependencies through OSS IQ

Run OSS IQ as `ossiq`. Not on PATH? Use `uvx ossiq` in its place. Run it from the project directory.

**The whole project.** Show the plan first, then start the session:

```bash
ossiq upgrade plan <project_path> --format agent
ossiq upgrade start <project_path> --test-command "<tests>" --format agent
```

`plan` lists the steps in order and what is held back, and changes nothing. Show the engineer what will move
before you start.

**One package** ("X needs a newer version"). First ask the engineer which tier to use. They are the
[update pyramid](https://ossiq.dev/recommendations/update-pyramid.html): `security`, `deprecation`, `standard`
(the default), `latest` and `cutting-edge`. Only `latest` and `cutting-edge` move another package across a
major version. Then aim at the range the task needs, show the path, and start it:

```bash
ossiq upgrade plan <project_path> --to <name>@<range> --update-strategy <tier> --format agent
ossiq upgrade start <project_path> --to <name>@<range> --update-strategy <tier> --test-command "<tests>" --format agent
```

The path holds the package, the peers it needs and the parents whose range rejects it, and pins each to the
exact version. The package can be one another package pulls in. When
`outcome` is `BLOCKED` (exit `3`), `message` names what stands in the way: tell the engineer and ask how to
go on. Never work around it.

Add `--update-strategy <tier>` to the whole-project commands too when the engineer picked one. For security
fixes only, use ossiq-security. A new package goes through ossiq-add.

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
