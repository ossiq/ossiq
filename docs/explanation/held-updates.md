---
title: Dependency cooldown, release cutoffs and held updates
description: "Why OSS IQ holds an update back: the cooldown, your package manager's release cutoff, the runtime a release needs, and constraints that someone else controls."
---

# Held updates

Part of [Explanation](index.md).

**A newer release is held back when it is too new, can't run on your runtime, or collides with a
constraint.** Find what you see in the report, then read why:

| You see | Go to |
|---|---|
| `Held`, or `↳ held in .ossiq.yaml` | Your team wrote the hold. See [Hold a package out of later runs](../how-to/upgrade-step-by-step.md#hold-a-package-out-of-later-runs) |
| `Wait for cooldown` in `status`, or *Held for cooldown* in `upgrade plan` | [Cooldown](#cooldown) |
| *Held by uv exclude-newer*, or by the same kind of setting in pnpm, npm or pip | [CVE fixes past the release cutoff](#cve-fixes-past-the-release-cutoff) |
| `↳ requires node …, checked against …` | [Engine constraints](#engine-constraints) |
| `↳ <version> rejected: <package> requires …` in `status --full`, or `[NO RESOLUTION]` | [Constraint provenance](#constraint-provenance) |
| *Requires constraint widening*, *Held by peer dependencies*, or another *Held by* section | [The non-recommendations](../recommendations/catalogue.md#the-non-recommendations) |

To get past a hold, see [Resolve a blocked update](../how-to/resolve-blocked-updates.md).

## Cooldown

**A dependency cooldown is a waiting period between the day a release is published and the day you
install it.** It gives others time to find a malicious or broken release before it reaches you. OSS IQ
recommends no release younger than the cooldown period, unless the installed version has a CVE or the
package is end-of-life.

The cooldown period is `--cooldown-period`, 7 days by default.

### Why fresh releases wait

A supply-chain attack can ride on a freshly published release. An attacker compromises a
maintainer account and pushes a malicious version, and automated update tooling distributes it
before anyone notices. The cooldown withholds a release until it has survived in public for a
while. For how these attacks work, see
[The Poisoned Well](https://ossiq.dev/journal/the-poisoned-well-ai-supply-chain-attacks.html).

The wait applies to both kinds of dependency:

- **Direct.** OSS IQ recommends the newest release that is at least as old as the cooldown. When
  every newer release is younger, OSS IQ recommends none, and `upgrade plan` lists the package under
  *Held for cooldown*.
- **Transitive.** The solver penalizes fresh releases, and `upgrade plan` withholds any pick that is still
  younger than the cooldown.

### A CVE or end-of-life outranks the wait

The quarantine creates one tension: what if the quarantined release fixes a CVE? OSS IQ resolves
it in favor of the known risk, because a concrete vulnerability outweighs the statistical risk of
a fresh release.

A direct dependency skips the wait when the tier you run admits an `exploitable_cve` or
`end_of_life` motive for it. [Motives](../recommendations/update-pyramid.md#motives) defines both. A transitive
package skips the wait when its installed version carries a CVE.

The plan doesn't say when it skipped the wait. It marks a step `CVE` when the installed version of a
package in that step carries a CVE, whatever the age of the new release. To see that age, run
`ossiq info <package>`. Its *Recommended* line ends with it, for example `(36 days old)`.

To decide by hand, you have three options:

- `--update-strategy security` limits the run to the nearest release that clears the CVE.
- `--override <package>==<version>` forces a release you have vetted. It bypasses the solver and
  the cooldown.
- A `cooldown` exception in `.ossiq.yaml` lifts the wait for a package, or only for the versions you
  name. See [Allow a known exception](../how-to/set-a-supply-chain-policy.md#allow-a-known-exception).

### New transitive dependencies sit outside the cooldown

The native package manager resolves a package that enters the tree for the first time, so OSS IQ
can't hold it. The plan shows the age of each new package and flags the ones younger than the
cooldown with `⚠`. pnpm is the exception, as the next section explains.

### pnpm holds new dependencies to the cooldown

`ossiq upgrade` and `ossiq add` run pnpm with the cooldown period as its `minimumReleaseAge`. For each new
package, pnpm then picks a release at least that old, where the version range allows one. The plan
says so in a note after the new-dependencies table, in place of the warning that the package sits
outside the cooldown. `--cooldown-period 0` turns this off.

How pnpm treats a package with no old-enough release depends on your own settings:

- **No `minimumReleaseAge` of your own, or `minimumReleaseAgeStrict: false`.** pnpm 11 and later
  fall back to the younger release. pnpm 10 has no `minimumReleaseAgeStrict` and refuses.
- **A strict `minimumReleaseAge` of your own.** It stays strict. OSS IQ raises the age to the
  cooldown if yours is shorter, and pnpm refuses a package with no old-enough release.
- **A longer `minimumReleaseAge` of your own.** Yours applies.

When pnpm refuses, `ossiq add` stops, and `ossiq upgrade` treats the step as a refused install. Both
restore `package.json`, `pnpm-lock.yaml` and `pnpm-workspace.yaml`. The error points at `--cooldown-period 0`.

The releases the plan installs are exempt from the cooldown age, and so are the releases already
in your lockfile. OSS IQ adds a `name@version` entry to `minimumReleaseAgeExclude` in
`pnpm-workspace.yaml` for each one that a later plain `pnpm install` refuses without it, keeping
your comments:

- a release the plan installs that is younger than the cooldown;
- a locked release younger than your `minimumReleaseAge`, or younger than a day if you set none.

Without these entries, a plain `pnpm install` fails on pnpm 11 and later. Those versions check every
locked release against the age. pnpm 10 reads the exclude list only from this file.

A strict `minimumReleaseAge` of your own still applies to all of these, because OSS IQ only lifts
the age it added. The one exception is an `--override` version: OSS IQ exempts it even when your
rule refuses it, including under `--cooldown-period 0`, and `upgrade plan` says so when you pass it.

(cve-fixes-past-the-release-cutoff)=
## CVE fixes past the release cutoff

**OSS IQ offers to exempt a CVE fix that only the release cutoff keeps out.** When every release
that clears an exploitable CVE is past the cutoff, OSS IQ names the lowest one. The pick stays
empty, because OSS IQ never recommends a release the package manager refuses. You decide whether
to lift your cutoff for that one release.

The release cutoff is your package manager's own limit on new releases: uv's `exclude-newer`, pnpm's
`minimumReleaseAge`, npm's `min-release-age` or `before`, or pip's `uploaded-prior-to`.

This holds at every tier, for direct and transitive packages. Only an `exploitable_cve` motive
counts: a CVE scored below the EPSS noise floor never asks you to lift a cutoff.

| Where | What it shows |
|---|---|
| `ossiq status` | The package reads `Check for the Fix`, and a *CVE Fixes Held by the Release Cutoff* block closes the report |
| `ossiq upgrade plan` | The same block, after the holds |
| `ossiq upgrade start` | At a terminal, one question per fix. Answer `y` to exempt that release |
| JSON export | [`cutoff_held_fix`](../reference/export-and-agent-format.md#recommendation-fields) on the package entry, schema `1.8` |
| Agent format and `upgrade --format agent` | [`held_cve_fixes`](../reference/export-and-agent-format.md#update-entries), each with the `command` to run |

On a uv project whose `exclude-newer` is `2026-09-18`, `ossiq status` ends with this block:

```text
CVE fixes past the uv exclude-newer cutoff (2026-09-18 00:00 UTC):
  certifi  2026.7.22 → 2026.10.18  fixes GHSA-6q48-6c7w-9gw2
To exempt only those releases in [tool.uv] exclude-newer-package and install them, run:
  ossiq upgrade start --override certifi==2026.10.18
```

The command keeps a tier other than `standard`, so a `security` run is not answered with a command
that also takes every drift update. Running it, or answering `y`, forces the fix with
[`--override`](../reference/update-rules.md#forced-versions) and writes the narrowest exception the
package manager supports:

| Package manager | Exception written | What it admits |
|---|---|---|
| uv | `certifi = "2026-10-19T00:00:00Z"` in `[tool.uv] exclude-newer-package` | That package's releases up to the next UTC midnight after the fix was published, so wheels uploaded later that day install too |
| pnpm | `certifi@2026.10.18` in `minimumReleaseAgeExclude` in `pnpm-workspace.yaml` | That version only |
| npm | Nothing. `--min-release-age-exclude=certifi` goes on the `npm install` that OSS IQ runs | That version only, since OSS IQ writes the forced version as an exact spec |
| pip | Nothing. pip has no per-package exception to `uploaded-prior-to` | Nothing, and OSS IQ offers no exception. The fix installs once your cutoff passes it |

Your own cutoff stays as you wrote it, and OSS IQ keeps an entry that already admits the fix
(`false`, or a later date). If the install fails, OSS IQ rolls the exception back with the rest of
the step.

On uv, OSS IQ records each exception it writes in `[tool.ossiq.metadata] exclude-newer-package`.
Once your own `exclude-newer` covers the fix, the next update OSS IQ installs in the project
removes the exception and its record. The `override-dependencies` pin that `--override` added for
a transitive package stays, like every other `--override` pin on uv: a package that requires a lower
range would otherwise take the fix back. OSS IQ never removes an entry you wrote, or one you
changed after OSS IQ wrote it.

On uv, OSS IQ offers an exception only when uv reads the project's own `[tool.uv]` table. It offers
none when a `uv.toml` sits beside `pyproject.toml`, when your uv settings live in a parent
directory, or when `UV_CONFIG_FILE` or `UV_NO_CONFIG` is set. An exception written to
`[tool.uv]` then would either be ignored or hide the settings uv reads. Such a fix is treated as on
pip: it installs once your cutoff passes it.

An update that runs with `UV_EXCLUDE_NEWER` set removes no exception. The variable replaces your
`exclude-newer` for that run only, and runs without it still need every exception your own cutoff
doesn't cover.

On npm, OSS IQ offers an exception only when your npm knows `min-release-age-exclude`, which it
checks with `npm config get`. The flag replaces your own `min-release-age-exclude` list for that
run, so OSS IQ passes your list along with the fix. Nothing goes into `.npmrc`.

Later `npm install` and `npm ci` runs keep the locked fix. `npm update` fails with `ETARGET` until
the fix is older than your cutoff, as it does for any locked release younger than the cutoff. The
flag exempts only the named package. If the fix needs a dependency release younger than your
cutoff, npm refuses that release, and OSS IQ rolls the step back.

(one-definition-three-consumers)=
(engines)=
## Engine constraints

An "engine" is the runtime a release declares it needs: `engines.node` on npm, `requires-python` on
PyPI. OSS IQ passes over a release that can't run on your runtime, however new it is.
`ossiq status --full` shows what the release needs and the version OSS IQ checked it against, here for
`requests`:

```text
  ↳ 2.34.2 rejected: requires python >=3.10, checked against 3.8
```

### Which runtime gets checked

OSS IQ checks each engine against the **lower** of two versions:

- **Your runtime.** You state it, or the CLI detects it.
- **The declared floor.** This is the lowest version your own manifest supports, from
  `requires-python` or `engines`.

A requirement fails against the lower version first. Take a project that declares
`requires-python = ">=3.11"`, on a machine that runs Python 3.13. OSS IQ checks against 3.11. A release
that needs 3.12 runs on that machine, but it breaks the project for its 3.11 users. `ossiq upgrade`
couldn't install it either, because uv resolves for every Python version in the declared range.

Where your runtime comes from depends on how you run OSS IQ:

| You use | Your runtime is |
|---|---|
| The MCP server | The `runtime` argument, which is required. The server never probes, because its `PATH` belongs to the process that launched it, not to the shell that runs your tests. |
| The CLI with `--engine node=<version>` | The version you state. It replaces the probe entirely. |
| The CLI without `--engine`, on a Python project | The version in `.venv`, then in `.python-version`, then the `python3` or `python` on your `PATH`. |
| The CLI without `--engine`, on an npm or pnpm project | What `node --version` prints, plus `npm --version` or `pnpm --version`. |

`engine_context_source` in the JSON export and the agent format says which version applied:

| Source | Meaning |
|---|---|
| `provided` | The runtime you stated applies to every engine, because no declared floor is lower |
| `detected` | The runtime the CLI detected applies to every engine, because no declared floor is lower |
| `declared` | The declared floor applies to at least one engine |
| `none` | OSS IQ found neither, so it checks no engine |

OSS IQ also compares your runtime with the version your project pins for its own tooling, in `.nvmrc`,
`.node-version`, `.tool-versions`, `mise.toml`, `volta.node`, `.python-version` or `.venv/pyvenv.cfg`.
If they disagree, `status` prints a warning and the export reports `runtime_mismatch`. OSS IQ doesn't
switch to the pinned version: a pin says what developers run, not what the project supports. When the
declared floor applies, OSS IQ skips this comparison.

On npm and pnpm, OSS IQ also checks your package manager: `engines.npm` on an npm project, and
`engines.pnpm` on a pnpm project. It leaves the other one out, because npm never enforces `engines.pnpm`
and pnpm never enforces `engines.npm`. If you state the other one in `runtime` or `--engine`, you get an
"Invalid Runtime" error. OSS IQ can't evaluate any other engine, such as `bun`, so it treats that
requirement as satisfied.

### `engine_compatible` is tri-state

| Value | Meaning |
|---|---|
| `false` | OSS IQ found a conflict |
| `true` | OSS IQ checked and found no conflict |
| `null` | OSS IQ had nothing to check: the release declares no requirement, or no runtime version was available. `null` never means compatible |

(the-escape-hatch)=
### When no release fits your runtime

Sometimes *every* release OSS IQ could pick needs another runtime. What happens next depends on your
package manager:

- **npm and pnpm install such a release with a warning by default**, so OSS IQ still recommends one. The
  record has `engine_compatible: false`, and `ossiq status --full` adds a red row that names the
  mismatch:

  ```text
    ↳ requires node >=14.17, checked against 12.0.0 (provided)
  ```

- **uv and pip refuse it**, so OSS IQ recommends no version, and `ossiq status --full` shows why.

**On npm and pnpm, a recommended version can therefore be incompatible with your runtime.** Check
`engine_compatible` before you install it.

### What engine handling risks

| Risk | Detail |
|---|---|
| **The runtime may not be the deployed one** | A stated runtime is whatever the caller read. A probed one is whatever is on the `PATH` of the shell running `ossiq`: a developer laptop, not CI or production. Recommendations are gated against that. The pin cross-check catches the wrong shell, not the wrong environment. |
| **The declared floor is a floor, not your runtime** | Whenever the floor is the lower of the two, checks run against the *lowest* version the manifest supports. A package requiring `node >=22` is reported incompatible for a project declaring `>=18`, even if every real deployment runs 24. Raising the floor is the fix; OSS IQ will not quietly assume you meant it. |
| **The check fails open** | An engine key nothing can evaluate (`bun`, say) and an unparseable range both return "satisfied". A malformed `engines` field reads as compatible, not as unknown. |
| **An engine absent from the context is never checked** | The check iterates the runtime versions it has, not the requirements a release declares. A release's `engines.pnpm` requirement on a pnpm project is passed over in silence when `pnpm --version` fails (`PATH`, or the MCP server, which never probes) and the project declares no `engines.pnpm` floor. |
| **`null` is easy to misread** | An absent requirement and a verified pass are different states and look similar in JSON. |

## Constraint provenance

**A constraint says more than which version is installed. It says who has the power to change
it.** OSS IQ reports where each constraint comes from, so you see that before a CVE forces you
to find out.

| What holds the version | Who can change it |
|---|---|
| A range in your manifest | You |
| A constraints file, or uv's `constraint-dependencies` | Whoever owns that file or setting |
| An override | Whoever wrote the override |
| A range another package declares on a transitive dependency | That package's maintainers |

The five constraint types, and how OSS IQ reads each package manager's settings, are in
[Reference → Constraints, overrides and aliases](../reference/constraints.md).

### Why a constraint is harder to fix than a dependency

When a normal dependency becomes vulnerable, the fix is direct: update it, and the resolver picks
a patched version.

Constraints and overrides break that flow, because they impose version rules *from outside* the
normal dependency graph. A constraint can hold a transitive package in a range that still
contains a vulnerable version, and nothing in the lockfile shows it. You can read `h11==0.13.0`
in the lockfile and have no idea that a rule somewhere else stops `0.14.0` from resolving.

[Against Upper-Bound Version Constraints in Libraries](https://iscinumpy.dev/post/bound-version-constraints/)
describes this failure mode. Once a constraint caps a package below a patched version, *you*
cannot fix it alone: the person who wrote the constraint has to release a patch first. With many
transitive constraints spread across `pyproject.toml` entries and nested overrides, the debt
stays invisible until a CVE forces a full audit.

### Why overrides and constraints are tracked separately

An `OVERRIDE` means someone decided that a package's own version declarations don't matter. An
`ADDITIVE` constraint means a separate authority narrows what the resolver can pick. Neither is
an ordinary declared dependency, so OSS IQ reports both apart from those.

`constraint_info` names which packages are under a constraint, what kind it is, and which file
introduced it.

### Why a newer version can stay out of reach

Sometimes a direct dependency cannot move forward even though a newer version exists. A direct
dependency is one node in a graph. Each of its versions declares its own requirements on
transitive packages, and other parents in your tree constrain those same packages. The solver
recommends a version only when the whole subtree still resolves.

Take a project that depends on `A` and `B`. `A 2.0` requires `C >= 3`, but the latest `B` still
requires `C < 3`. No version of `C` satisfies both, so `A` cannot reach 2.0:

| The report shows | It means |
|---|---|
| A newer *Latest*, a *Recommended* that stays behind or blank, and a `↳ 2.0 rejected: C requires >=3` row in `status --full` | The update to `A` collides with a constraint on `C` |
| `[NO RESOLUTION]` with `↳ no version satisfies: …` | The constraints already contradict each other in the current tree, before any update |

The owner of the blocking constraint, here `B`, has to publish a release that widens its range.
For what you can do in the meantime, see
[Move past a transitive constraint](../how-to/resolve-blocked-updates.md#move-past-a-transitive-constraint).
