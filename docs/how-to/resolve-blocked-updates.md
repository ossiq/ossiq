---
title: Fix blocked updates and peer dependency conflicts
description: "What to do when ossiq status holds a recommendation back or flags a peer: move past a transitive constraint, fix a peer violation, or repair an unresolved peer."
---

# Resolve a blocked update or a peer problem

Run `ossiq status --full` to see what blocks an update. Find the row you see, then follow its
section:

| You see | Go to |
|---|---|
| `↳ <version> rejected: …`, naming another package that `requires`, `peer-requires` or `is held by an override` | [Move past a transitive constraint](#move-past-a-transitive-constraint) |
| `[NO RESOLUTION]` | [Move past a transitive constraint](#move-past-a-transitive-constraint) |
| `✗ violation` under *Peer Constraint Status* | [Fix a peer violation](#fix-a-peer-violation) |
| `↳ missing peer …` or `↳ optional peer … is installed only out of reach` | [Repair an unresolved peer](#repair-an-unresolved-peer) |

Without `--full`, `status` leaves the `rejected` rows out. You see **Constrained. Check newer version**,
or a *Recommended* version older than *Latest*.

A `rejected` row can also name a runtime, a module system or an advisory. For those, see
[What the plan holds back](../recommendations/catalogue.md#what-the-plan-holds-back).

(update-blocked)=
## Move past a transitive constraint

A newer version exists, but it needs a version of a shared package that something else in your tree
rules out. In this example, `boto3` can't move because `aiobotocore` 2.13.0 caps `botocore`, which
both of them use:

```text
  ↳ 1.45.8 rejected: botocore requires <1.46.0,>=1.45.8
      no version satisfies: <1.34.107,>=1.34.70, <2.0a.0,>=1.33.2, <1.46.0,>=1.45.8
```

The row names the shared package, `botocore`, and the range that `boto3` 1.45.8 needs. The second line
lists every range on it. [Why a newer version can stay out of reach](../explanation/held-updates.md#why-a-newer-version-can-stay-out-of-reach)
explains the rule.

1. Find what is in the way:

   | The row says | What blocks the update |
   |---|---|
   | `<package> requires …` | Another package's range on `<package>`. This is common with uv and pip, which install one copy of each package |
   | `<package> peer-requires …` | The peer range that `<package>` declares (npm and pnpm) |
   | `<package> is held by an override in <file>` | An override you wrote (npm and pnpm) |

   In the first case, ask your package manager which packages depend on the shared one:

   ```bash
   uv tree --invert --package botocore     # uv
   pip show botocore                       # pip, under Required-by
   npm explain <package>                   # npm
   pnpm why <package>                      # pnpm
   ```

2. Pick one of these, in order of preference:

   - **Move the packages together.** Aim `--to` at the shared package, with a range that newer
     releases of both packages accept. Here the range comes from the `rejected` row of `aiobotocore`:

     ```bash
     ossiq upgrade plan --to 'botocore@>=1.43.115,<1.43.118' --update-strategy latest
     ```

     One step then moves `botocore`, `boto3` and `aiobotocore`. It needs `latest` because `aiobotocore`
     crosses a major version. See
     [Upgrade one package to a version](upgrade-step-by-step.md#upgrade-one-package-to-a-version).
   - **Update or replace the package that blocks it.** A newer version might accept what you need. If
     its maintainers abandoned it, replacing it removes the constraint.
   - **Change your override**, when the row names one. OSS IQ never rewrites an override you wrote.
   - **Wait for upstream.** Only the maintainers of the blocking package can widen its range.
   - **Force the shared package.** `--override` skips the solver, so you take on the risk that the range
     protected against:

     ```bash
     ossiq upgrade all --override botocore==1.45.8
     ```

     Force the shared package, not the blocked one. uv refuses `--override boto3==1.45.8`, because the
     cap on `botocore` still applies. [Forced versions](../reference/update-rules.md#forced-versions)
     says where OSS IQ writes the override and how long it stays.
   - **Stay on the installed version.** The report keeps showing the lag.

3. Run `ossiq upgrade plan` again. The update is unblocked when the package has a step.

## Fix a peer violation

This section applies to npm and pnpm projects. `✗ violation` means that the installed version of a
package is outside the range another package declares for it as a peer. The usual causes are:

- An `overrides` entry that forces a version out of range.
- An npm install with `--legacy-peer-deps` or `--force`.
- A pnpm install that only warned about the peer.

Try these in order:

1. **Update the package in the *Required By* column.** A newer release might accept the installed
   version. To see its newer releases and what constrains them, run:

   ```bash
   ossiq info <package>
   ```

2. **Move the violated package into the range** in the *Peer Constraint* column. For example, when
   `react-dom` needs `react` at `^18.2.0` and you have 17.0.2:

   ```bash
   ossiq upgrade plan --to 'react@^18.2.0'
   ```

   `--to` never moves a package to an older release. To go back, use your package manager:
   `npm install react@^18.2.0`. First check that nothing else needs the version you leave.
3. **Remove or change the override**, when one is the cause. `ossiq info <package>` then shows
   `OVERRIDE` and the file under *Constraint Type*. Without the override, npm refuses the pair with
   `ERESOLVE` until the versions agree, so do step 1 or 2 as well. See
   [npm and pnpm: `overrides`](../reference/constraints.md#npm-and-pnpm-overrides).
4. **Accept it**, if you have checked that the two versions work together. The row stays in every
   report as a reminder.

The violation is fixed when `ossiq status` stops listing the pair. `ossiq status --full` then shows it
as `✓ satisfied`.

## Repair an unresolved peer

This section applies to npm and pnpm projects. A package declares a peer that it can't load. Either
nothing installed it, or the only copy is nested under another package.
[Lockstep families](../reference/update-rules.md#lockstep-families-npm) explains how a copy ends up
there.

### The peer is missing

`↳ missing peer` means that no copy is installed, for example after `npm install --legacy-peer-deps`.
`ossiq upgrade plan` has no step for it. Install the peer yourself, in the range that the row names:

```bash
npm install react@^18.2.0     # npm
pnpm add react@^18.2.0        # pnpm
```

### The peer is out of reach

`↳ optional peer … is installed only out of reach` means that a copy exists where the package can't
load it.

1. Preview the repair:

   ```bash
   ossiq upgrade plan
   ```

   The repair is a step of its own, which says `add` and the range OSS IQ writes to your manifest:

   ```text
          1  @vue/server-renderer add → ~3.5.48
   ```

2. Run the steps:

   ```bash
   ossiq upgrade all --test-command "npm test"
   ```

   To take only the repair, run `ossiq upgrade start` and skip the other steps.

3. Run `ossiq upgrade plan` again. The repair worked when the plan has no step for that peer.

To make the same repair by hand, install the peer as a direct dependency:

```bash
npm install --save-dev @vue/server-renderer@~3.5.48     # npm
pnpm add --save-dev @vue/server-renderer@~3.5.48        # pnpm
```

The repair step also moves older copies of the packages that the peer is released with. By hand, add an
`overrides` entry for each. [Unresolved peers](../reference/reports.md#unresolved-peers) lists
everything the step writes.

When the plan has no `add` step for the peer, no installed copy is in the range the package declares.
Update that package, or install the peer in that range.
