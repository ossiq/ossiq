(the-cycle)=
# The cycle: `status` → `upgrade plan` → `upgrade`

Part of [Explanation](../explanation/index.md).

| Command | Reads | Writes | Asks |
|---|---|---|---|
| `status` | full scan | nothing | — |
| `upgrade plan` | full scan + update plan | nothing | — |
| `upgrade start`, then `upgrade apply` for each step | full scan + update plan, again before each step | manifest + lockfile, one step at a time, via the native package manager | only whether to exempt a CVE fix that the release cutoff refuses |
| `upgrade all` | the same | the same, every step in turn | the same, then before it starts and after the last step |

`upgrade plan`, `upgrade start` and `upgrade all` run the *same* planning code. Each step plans
again before it installs, so what a step installs is computed from the tree as it is at that
moment. `ossiq plan` and `ossiq apply` are deprecated names for `upgrade plan` and `upgrade all`.

## Why each step plans again instead of reading a saved plan

The session in `.ossiq/` keeps the queue: the steps, their order and their state. It does not hand
`upgrade apply` a list of versions to trust. Each step plans again before it installs, which costs a
scan per step and buys two things:

1. **No stale plan.** A preview from an hour ago describes a registry that has moved, and a tree
   that a teammate or an earlier step may have changed. When the fresh plan differs from the
   preview, `upgrade apply` shows the new versions and installs nothing (exit status 3).
2. **CLI and MCP stay equals.** `upgrade plan` and the `ossiq_evaluate_updates` MCP tool build their
   answer from the same scan, so neither holds a decision the other would get wrong.

## How a step is written

Before each step, OSS IQ copies the manifest and the lockfile (and `pnpm-workspace.yaml` on pnpm)
into `.ossiq/snapshots/`. Then, per ecosystem, in this order:

1. **Read and parse the manifest first.** An unparseable `package.json`/`pyproject.toml` fails the
   whole step loudly, before anything is rewritten, rather than degrading package by package.
2. **Rewrite direct specifiers** in the manifest text, or in the catalog in `pnpm-workspace.yaml`
   for a pnpm `catalog:` dependency. `--pin-all` writes exact `==`/exact pins.
3. **Add repaired peers (npm and pnpm).** A peer the plan repairs (see *Repairs unresolved peers* in the [catalogue](catalogue.md#the-non-recommendations)) is
   declared in `devDependencies`, or `dependencies` when a production package needs it, at the range
   the plan shows. A package your manifest already declares anywhere is left as you wrote it.
4. **Persist transitive picks as overrides**: npm `overrides` in `package.json`, pnpm `overrides`
   in `pnpm-workspace.yaml`, uv `[tool.uv] override-dependencies`. OSS IQ records what it wrote
   under an `ossiq:metadata` key. On npm and pnpm each pick is keyed to the copy
   it replaces (`"minimatch@10.2.5": "10.2.6"`), so a nested copy of the same name that npm installed
   for a different range is not dragged along. A copy that has to move together with its family is
   keyed to the range from its old version to its new one (`"@vue/shared@3.5.42 - 3.5.43": "3.5.43"`). On the next run, an override whose value no longer
   matches what OSS IQ last wrote is left alone: you have taken ownership of it, and it is never
   silently overwritten. pip has no override setting, so its transitive picks go only into a
   constraints file for that one install.
5. **Hand resolution to the native package manager**: `npm install --ignore-scripts`,
   `pnpm install --ignore-scripts`, `uv lock --upgrade-package … && uv sync`, or
   `pip install -r requirements.txt -c <constraints>`. OSS IQ does not resolve trees itself, and
   `--ignore-scripts` keeps install-time code out of the update path.
6. **On failure, restore the snapshot.** OSS IQ puts the manifest and the lockfile back and
   reinstalls from them, so the environment matches the files again.

Then the test command runs. A step whose tests fail stays installed until you fix the code, roll it
back or skip it. `upgrade all` rolls it back and skips it by itself.

## What `upgrade all` asks

At a terminal, `upgrade start` and `upgrade all` first ask, for each CVE fix that your release
cutoff refuses, whether to exempt that one release (see
[CVE fixes past the release cutoff](target-selection.md#cve-fixes-past-the-release-cutoff)).
Then `upgrade all` lists the steps and asks once:

```text
Install 7 steps, each tested and put back if it fails?
```

When a step holds a move that widens a declared range or carries a known API or module-system break,
the question names it first, with the version it will install:

```text
These moves widen a declared range or carry a known break; going on agrees to them, at these versions only:
  requests 2.31.0 → 2.34.2
```

Two different things deserve a named "yes": **rewriting a constraint someone chose deliberately**,
and **taking a version that crosses a known API or module-system break**. `breaking_change` ignores
the runtime, so an ESM-only target in a CommonJS project is always named, including the ones `latest`
picks on a `require(esm)`-capable Node. A break inside the declared range is named too:
`uuid@>11.0.0` admits ESM-only `14.0.2`. The agreement holds for those versions only. When planning
again moves a named package to another version, or adds a move that the question did not show, that
step is skipped.

After the last step, `upgrade all` asks whether to keep what was installed. "No" puts every file
back as it was at the start. `--yes` skips every question and keeps the result. Stepping by hand
doesn't ask about these moves: the `⚠` on a step, and `needs_ack` in the agent format, mark them, and
you decide by running `upgrade apply` or `upgrade skip`.

## Convergence

The queue is fixed when the session starts. An update that the finished steps make possible shows up
on the next run, so run `upgrade plan` again until it reports nothing to upgrade. Most projects
converge in one or two rounds.

## What the cycle risks

| Risk | Detail | What to do |
|---|---|---|
| **Rollback restores the files, not your code** | `rollback`, `skip` and `abort` restore the manifest and the lockfile and reinstall from them. Code you or an agent changed to make a step pass stays as it is. | Start on a clean working tree, under version control, and commit after each step |
| **`--yes` authorizes constraint rewriting** | In CI at `latest`/`cutting-edge`, `upgrade all --yes` skips the question that names range-widening moves, so declared ranges are rewritten with no check. | Pin CI runs to `standard`, or review the `upgrade plan` output as a gate |
| **No test command, no check** | Without `--test-command`, every step that installs is kept. | Set `upgrade.test-command` in `.ossiq.yaml` |
| **`--override` is unverified by construction** | It bypasses the solver, the cooldown, the widening hold and the question. Parent-constraint compatibility is not checked. | Treat forced versions as manual changes; test them |
| **One pass is not convergence** | The queue describes the tree as it was at `start`, not as it will be after every step. | Re-run `upgrade plan` after a session ends |
| **Transitive picks persist** | They are written as overrides and show up as `ConstraintType.OVERRIDE` on later scans. On npm and pnpm, `ossiq upgrade` [removes them once nothing needs them](../reference/constraints.md#oss-iq-removes-its-own-overrides-once-nothing-needs-them). On uv they stay. | Expect them in review. On uv, remove them when upstream catches up |
