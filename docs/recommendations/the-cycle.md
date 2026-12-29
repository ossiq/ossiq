---
title: The upgrade cycle
description: "What status, upgrade plan and upgrade each read and write, how OSS IQ writes a step, what upgrade all asks, and when to plan again."
---

(the-cycle)=
# The upgrade cycle

Part of [Explanation](../explanation/index.md).

**OSS IQ plans every step again just before it installs it, so it never installs from an old plan.** Only
`upgrade apply` and `upgrade all` install updates:

| Command | Scans the project | Changes in your project | Asks you |
|---|---|---|---|
| `status` | Once | Nothing | Nothing |
| `upgrade plan` | Once | Nothing | Nothing |
| `upgrade start` | Once | Adds the session in `.ossiq/` | Whether to exempt a CVE fix that your release cutoff refuses |
| `upgrade apply` | Again, before it installs | One step: the manifest, the lockfile and the installed packages | Nothing |
| `upgrade all` | Once, then again before each later step | The same, for every step | The same as `start`, then once before the first step and once after the last |

`upgrade plan`, `upgrade start` and `upgrade all` make the plan the same way. `ossiq plan` and `ossiq apply` are
deprecated names for `upgrade plan` and `upgrade all`.

## Why each step plans again instead of reading a saved plan

The session in `.ossiq/` keeps the queue: the steps, their order, their state and the versions you last saw.
OSS IQ doesn't trust those versions when it installs. A new release may have appeared since then, or a
teammate or an earlier step may have changed the project. So it scans and plans again, which costs at least
one scan per step.

If the new plan has different versions:

- **`upgrade apply`** shows them, installs nothing and exits with status 3.
- **`upgrade all`** installs them, unless the step now holds [a `⚠` move you didn't agree to](#what-upgrade-all-asks).

## How a step is written

Before each step, OSS IQ copies the manifest and the lockfile into `.ossiq/snapshots/`. On pnpm it also copies
`pnpm-workspace.yaml`. pip has no lockfile, so there it saves the output of `pip list` instead. Then it works in
this order:

1. **Check the manifest.** If `package.json` or `pyproject.toml` doesn't parse, the step stops before it writes
   anything.
2. **Rewrite the declared ranges.** What OSS IQ writes for an updated direct dependency depends on what you
   declared. A package [declared in several places](../reference/constraints.md#a-package-declared-in-several-places)
   gets each declaration rewritten by its own row:

   | You declared | What the step writes |
   |---|---|
   | `~=24.0`, `^7.3.5` or `~6.10.1` | The same operator at the new version |
   | Any other range that admits the new version, such as `>=2.31.0,<3`, `!=3.5` or `7.x` | No change |
   | A cap that leaves the new version out, such as `>=1.10,<1.17` | The cap raised at the precision you wrote it: `>=1.10,<1.18` for 1.17.0. The rest of the range stays |
   | `==1.16.*` or `1.x`, when it leaves the new version out | The same form for the new version: `==1.17.*` or `2.x` |
   | npm ranges joined with `\|\|`, when they leave the new version out | One more range: `^1.0.0 \|\| ^2.0.0` becomes `^1.0.0 \|\| ^2.0.0 \|\| ^3.1.0` |
   | An exact version, or an npm tag such as `latest` | The exact version |

   **On pip, a range that has to widen also ends at the version the step installs.** `toml>=0.9,<0.10` becomes
   `toml>=0.9,<=0.10.2`, and `~=2.3.0` becomes `~=2.4.0,<=2.4.0`. pip has no lockfile, so a fresh install would
   otherwise pick releases that OSS IQ hasn't judged.

   `upgrade.raise-caps-to` in [`.ossiq.yaml`](../reference/configuration.md#project-policy-file) sets where a
   widened range ends, for every package manager. The `--raise-caps-to` flag does the same for one run. Both
   take these values:

   | Value | `>=1.10,<1.17`, for 1.17.0 | `^6.0.0`, for 7.0.0 | Default for |
   |---|---|---|---|
   | `version` | `>=1.10,<=1.17.0` | `^7.0.0 <=7.0.0` | pip |
   | `line` | `>=1.10,<1.18` | `^7.0.0` | uv, npm and pnpm |
   | `major` | `>=1.10,<2` | `^7.0.0` | |

   The plan marks a move that widens a range with `⚠` and shows the old and the new range. The default tier
   widens one only to fix an exploitable CVE or to leave an end-of-life release.
   [Which version each tier picks](target-selection.md) has the rules. Two versions don't fit in a wider range,
   so OSS IQ writes them exactly: a prerelease, and a version you excluded with `!=`.

   **A range in `peerDependencies` never loses a version it admits**, because your own users depend on it. It
   stays as you wrote it while it admits the new version. Otherwise `^17.0.0` becomes `^17.0.0 || ^18.2.0`.
   `raise-caps-to: version` doesn't close it.

   **An npm alias keeps its name.** OSS IQ rewrites only the range inside it: `npm:is-number@^6.0.0` becomes
   `npm:is-number@^7.0.0`.

   On pnpm, the first step also turns every other tag into the installed version, so that the install can't
   move those packages. A `catalog:` dependency on pnpm gets its new range in `pnpm-workspace.yaml`. `--pin-all` writes the exact
   version for all of them.
3. **Add repaired peers (npm and pnpm).** OSS IQ adds a [peer it repairs](../reference/reports.md#unresolved-peers)
   to `devDependencies`, or to `dependencies` when a production package needs it. If your manifest already
   declares the package, its entry stays as you wrote it.
4. **Record the transitive picks.** Each package manager has its own place for them:
   - **npm and pnpm:** an `overrides` entry for the one copy it replaces, such as
     `"get-intrinsic@1.3.0": "1.3.1"`. Other copies of the package stay as they are. OSS IQ notes what it wrote
     under `ossiq:metadata` in `package.json`. If you edit an entry, it is yours, and OSS IQ leaves it alone.
   - **uv:** only `uv.lock`. A version you force with `--override` also gets an entry in
     `[tool.uv] override-dependencies`. When a later update moves that package, OSS IQ moves the entry with it.
     If you edit the entry, it is yours, and OSS IQ leaves it alone.
   - **pip:** a constraints file for that one install.
5. **Run the package manager.** It resolves the tree and writes the lockfile. OSS IQ runs one of these:

   ```bash
   npm install --ignore-scripts
   pnpm install --ignore-scripts --no-frozen-lockfile
   uv lock --upgrade-package <name>==<version> && uv sync
   pip install -r requirements.txt -c <constraints file>
   ```

   npm and pnpm install the newest release a range admits, which might be one OSS IQ refused. So OSS IQ first
   installs each updated direct dependency at its exact version. It then writes the range and updates only
   the lockfile.
6. **Undo a failed install.** OSS IQ restores the copies and reinstalls from them, so your files and your
   installed packages match again.

`--ignore-scripts` stops npm and pnpm packages from running code while they install. OSS IQ passes no such option
to uv or pip. There, a package that ships only its source can run its build code.

After the install, OSS IQ runs your test command. If the tests fail, `upgrade apply` leaves the step installed
until you fix the code, roll the step back or skip it. `upgrade all` rolls it back and skips it.

## What `upgrade all` asks

[Reference → `upgrade all`](../reference/commands.md#upgrade-all) lists each question and what your answer does.
In a terminal, `upgrade start` and `upgrade all` also ask about each
[CVE fix that your release cutoff refuses](../explanation/held-updates.md#cve-fixes-past-the-release-cutoff).
They don't ask with `--to`, and `upgrade all` doesn't with `--yes`.

The question before the run names each `⚠` move, its version and the range it rewrites:

```text
These moves widen a declared range or carry a known break; going on agrees to them, at these versions only:
  sqlparse 0.4.4 → 0.6.1
...
The declared ranges they rewrite:
  sqlparse          >=0.4,<0.5    → >=0.4,<0.7
...
```

Two kinds of move need your agreement:

- **A move outside a range that someone chose.** OSS IQ has to rewrite that range.
- **A move to a version with a known API or module-system break.** The declared range might admit it: `>11.0.0`
  admits the ESM-only releases of `uuid`. OSS IQ names an ESM-only target in a CommonJS project even when your
  Node.js can `require()` it.

You agree to those versions only. If planning again moves one of these packages to another version, or adds
another `⚠` move, `upgrade all` skips that step.

`upgrade apply` doesn't ask about these moves. The step shows `⚠`, or `needs_ack` in the agent format, and you
decide by running `upgrade apply` or `upgrade skip`.

## Convergence

A session adds no steps after it starts. A finished step can make another update possible, and that update
appears only in the next plan. Run `upgrade plan` again after a session, until it has nothing to upgrade.

## What the cycle risks

| Risk | Detail | What to do |
|---|---|---|
| **A rollback doesn't touch your code** | `rollback`, `skip` and `abort` restore the manifest and the lockfile, then reinstall. Code that you or an agent changed for a step stays changed | Start from a clean working tree and commit after each step |
| **`--yes` agrees to every `⚠` move** | `upgrade all --yes` rewrites declared ranges without asking. That can happen at every tier, because a CVE or end-of-life motive can widen a range too | In CI, run `upgrade plan --format agent` first, and stop when a package has `needs_ack: true` |
| **A raised cap covers one release line** | `<1.17` becomes `<1.18`, so 1.18 needs another `⚠` move. The new range also admits releases that OSS IQ hasn't judged, such as 1.17.5. The lockfile keeps the version it picked | Read the new range in the plan before you agree. Set `upgrade.raise-caps-to` to `major` for a wider cap, or to `version` to admit nothing newer |
| **A widened pip range stops at one version** | After `<=0.10.2`, the default tier lists 0.10.3 under *Requires constraint widening* and doesn't install it. CVE fixes and moves off an end-of-life release still come through | Run `--update-strategy latest` to take it, or set `upgrade.raise-caps-to: line` |
| **A pip range you wrote stays open** | OSS IQ closes only the ranges it widens. With `>=2.0`, a fresh install can pick [a release newer than the one OSS IQ judged](../reference/constraints.md#pip-ranges-without-a-lockfile) | Pin with `==`, or add a cap |
| **No test command, no check** | Without `--test-command`, OSS IQ keeps every step that installs | Set `upgrade.test-command` in `.ossiq.yaml` |
| **`--override` skips the checks** | It bypasses the solver, the cooldown, the widening hold and the question. OSS IQ doesn't check that other packages accept the version | Test a forced version as you would a manual change |
| **Overrides stay in your manifest** | On npm and pnpm, transitive picks stay as `overrides` until [nothing needs them](../reference/constraints.md#oss-iq-removes-its-own-overrides-once-nothing-needs-them). On uv, a version you forced stays until you remove it | Expect them in review. On uv, remove the entry when you no longer need it |
