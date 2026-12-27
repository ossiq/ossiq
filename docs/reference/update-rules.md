---
title: Update rules
description: "The rules that decide which version OSS IQ recommends: the five update strategy tiers, the version ladder, and the solver's cooldown, CVE, peer and override rules."
---

# Update rules

`ossiq upgrade plan` picks at most one target version for each direct dependency. Three sets of rules decide
it, in this order: the update strategy tier, the version ladder, and the solver. Part of the
[reference](../reference.md).

| You have | Go to |
|---|---|
| A tier name, `--update-strategy` or `--strategy-override` | [Update strategy](#update-strategy) |
| `latest_in_range`, `latest_in_major` or `recommended_from_rung` | [Version ladder](#version-ladder) |
| A recommendation older than the latest version, or none | [Cooldown](#cooldown) |
| `↳ cooldown bypassed` | [CVE and end-of-life bypass](#cve-and-end-of-life-bypass) |
| A release rejected for a peer, on npm or pnpm | [Peer dependencies](#peer-dependencies-npm-and-pnpm) |
| `--override pkg==version` | [Forced versions](#forced-versions) |

For the reasoning behind these rules, see
[Update tiers](../recommendations/update-pyramid.md).

(update-strategy)=
## Update strategy

`--update-strategy` picks which tier of the update pyramid a run targets. Each tier includes
everything the tiers before it do:

| Tier | Moves a package for |
|---|---|
| `security` | An exploitable CVE, with the smallest diff that clears it |
| `deprecation` | Also an end-of-life package |
| `standard` (default) | Also plain drift |
| `latest` | Also the newest version, widening the declared range to reach it |
| `cutting-edge` | Also pre-releases |

`--strategy-override pkg=tier` runs one package at a different tier than the rest of the run
(repeatable). `--override pkg==version` wins over both when given for the same package.

[Target versions](../recommendations/target-selection.md) lists what each tier
does with a package: when it withholds it, bumps it in range, widens the range or crosses a
major. The design and a worked example across all five tiers are in
[`src/ossiq/strategy/README.md`](https://github.com/ossiq/ossiq/blob/main/src/ossiq/strategy/README.md).

### Where the tier shows

| Output | Where |
|---|---|
| `status`, `upgrade plan`, `html` | The report header |
| `export` | `metadata.update_strategy`, plus a `strategy` object on each `PackageMetrics` entry: `motives`, `withheld_reason`, `requires_widening`, `escalation`, `widening_authorized`. `null` when the selector never ran for the package |
| `--format agent`, MCP tools | `update_strategy`, plus `motives` on each entry |

When a tier withholds a package, `upgrade plan` and `status` name the lowest tier that would move it:
`N more updates available under --update-strategy X`.

### Incomplete security data

`security` and `deprecation` move a package only for a qualifying CVE or end-of-life marker. If
OSV or EPSS did not answer in full, a run at either tier could print "nothing to do", exactly as a
clean project does.

`status`, `upgrade plan` and `export` refuse that answer. They exit non-zero with a "Security Data
Incomplete" error, and the MCP tools return the same error, unless you pass `--allow-partial`
(MCP: `allow_partial`). `html` does not refuse: it exits 0, and the report opens with an
**Incomplete data** banner.

Every other tier still exits 0, because drift alone justifies a move there: a degraded run gives
a thinner answer, not an empty one. A degraded `repositories` step never causes a refusal; it
thins `deprecation`'s coverage. See [Partial data](../recommendations/partial-data.md).

### Widening confirmation

At `latest` and `cutting-edge`, `ossiq upgrade` can rewrite a package's declared range to reach
the target. The step marks that move with `⚠`, and `upgrade all` names it in the question it asks
before it starts. `--yes` skips the question.

(version-ladder)=
## Version ladder

Every `ScanRecord` carries the ladder of versions the package can reach, so a package held back
on an old major still shows the newest patch it can take:

| Field | Meaning |
|---|---|
| `latest_in_range` | Newest version that satisfies the declared `version_constraint` |
| `latest_in_major` | Newest version on the same major line as `installed_version` |
| `latest_version` | Newest version overall |

Each rung is a version newer than `installed_version`, or equal to it when that step admits
nothing newer. A rung is `None` only when it cannot be determined: no release data, or a declared
range that is satisfiable only *below* `installed_version`, which signals that the manifest and
lockfile disagree.

The ladder reports plain registry facts, with no cooldown, CVE filter or strategy applied. So
`latest_in_range` and `latest_in_major` can differ from the `recommended_version` that those
rules settle on.

### Which rung the recommendation came from

The [update strategy](#update-strategy) selector sets `recommended_version` by picking a rung:
`latest_in_range`, then `latest_in_major`, then `latest_version`. It takes the first rung the
tier reaches, or the newest for the freshness tiers. `recommended_from_rung` records the result:

| `recommended_from_rung` | Where the target sits | What `ossiq upgrade` does |
|---|---|---|
| `SOLVER`, `IN_RANGE` | Inside `version_constraint` | Write it |
| `IN_MAJOR`, `LATEST` | Outside `version_constraint`; the range must be widened first | Hold it under *Requires constraint widening*, unless the tier is `latest` or `cutting-edge`, or a CVE or end-of-life motive carried the pick past its tier |

`--override` bypasses the widening hold, as it bypasses the cooldown.

(update-solver)=
## Solver rules

The solver recommends a version only when the whole dependency tree still resolves with it.
These rules apply to `upgrade plan` and every `upgrade` step, and to the *Recommended* column of `status`.

### Single pass

The solver recommends versions against the *current* lockfile. Applying a plan re-resolves the
tree, which can surface further recommendations. Re-run `upgrade plan` until it reports no updates; most
projects converge in one or two passes.

(cooldown-rule)=
### Cooldown

A direct dependency is recommended the newest version that is at least `--cooldown-period` days
old (default 7). A settled `0.9.0` is preferred over a two-day-old `0.10.0`.

| Case | Result |
|---|---|
| Every reachable version is younger than the cooldown | No version is recommended. `status` shows a blank *Recommended* cell and **Wait for cooldown**; `upgrade plan` lists the package under *Held for cooldown* |
| A transitive candidate is younger than the cooldown | The solver penalizes it heavily. If it is still the pick after solving, it is withheld the same way |
| A version has no publish date in the registry | The cooldown never withholds it. A uv `exclude-newer` or pip `uploaded-prior-to` still does, because both refuse a file with no upload time |

See [Cooldown](../explanation/held-updates.md#cooldown) for why.

### CVE and end-of-life bypass

When the installed version carries a CVE, or the package is abandoned or deprecated, the cooldown
does not apply. OSS IQ recommends the newest reachable version even if it is fresh, and the plan
marks it `↳ cooldown bypassed`.

A candidate version that is itself affected by a CVE is never recommended.

### New transitive dependencies

A package that enters the tree for the first time is resolved by the native package manager at
apply time, outside the cooldown, except under pnpm, which holds it to the cooldown (see
[Cooldown](../explanation/held-updates.md#pnpm-holds-new-dependencies-to-the-cooldown)). The plan
projects its version and age, and flags an entry younger than the cooldown with `⚠`. Under
`--cutoff-date`, projections leave out versions published after the cutoff.

### Peer dependencies (npm and pnpm)

Every release declares its own `peerDependencies`, and which of them are optional. The solver
reads them from the registry metadata the scan already fetched, so they cost no extra requests.
A release is refused when:

- **An installed package peer-requires this one outside the release's version**, unless that
  package moves in the same plan. `vue` pins `@vue/server-renderer` to its own version, and
  `@vue/server-renderer` peer-pins `vue` back, so the two move together or not at all.
- **Its own peers cannot be met by what the tree will hold.** A peer that is already installed
  must be in range. A *required* peer that is not installed is installed by the package manager, so it must
  exist, and so must whatever *it* peer-requires (four levels deep). An *optional* peer that is
  not installed binds nothing; one that is installed is enforced, as npm enforces it.
- **Two picks contradict each other.** Two direct picks end on versions that peer-require each
  other out, or a pick contradicts where a transitive or `--ignore`d package ends up. The
  conflicting pick gives way to the newest release that does not conflict.

A range that the installed versions already violate is existing drift, not a reason to refuse a
bump. The refusal is named, for example
`↳ 7.0.2 rejected: @typescript-eslint/utils peer-requires typescript`, and the plan lists the
package under *Held by peer dependencies*.

PyPI has no peer dependencies, so none of this applies there.

### Lockstep families (npm)

When a package pins its dependencies exactly, bumping it moves them too. If an older copy of one
of them stays hoisted because something else still wants it, npm nests the new family under the
bumped package and leaves two copies of each side by side. That installs, but it breaks anything
that loads the hoisted copy: this is how `@vue/test-utils` lost `@vue/server-renderer`.

Where the pinned copy has to move, the plan moves it in place with an `overrides` entry keyed to
the copy, and nests no second one. When another user of the shared copy cannot take the new
version, the plan refuses the bump and names the specifiers.

### Peer repairs (npm and pnpm)

The plan repairs an already-split tree the same way. See
[Unresolved peers](#unresolved-peers).

### Forced versions

`--override pkg==version` bypasses the solver and the cooldown for one package. How the version
persists depends on the package manager:

| Package manager | Direct dependency | Transitive dependency |
|---|---|---|
| npm | Specifier rewritten to the exact version | Persistent `overrides` entry in `package.json` |
| pnpm | Specifier rewritten to the exact version, in `package.json` or in its `pnpm-workspace.yaml` catalog | Persistent `overrides` entry in `pnpm-workspace.yaml` |
| uv | Specifier rewritten to `==version` | Persistent `override-dependencies` entry under `[tool.uv]` |
| pip | Constraints-file pin for the run | Constraints-file pin for the run (not persistent) |

On uv, pnpm and npm, a forced version published after the release cutoff still installs. `ossiq upgrade`
writes an exception for that release in `[tool.uv] exclude-newer-package` or
`minimumReleaseAgeExclude`, or passes `--min-release-age-exclude` to that `npm install`. On uv,
once your `exclude-newer` covers the release, the next update removes the exception; the pin stays
until you remove it. An npm that doesn't know `min-release-age-exclude` refuses the version until
it is older than the cutoff, and so does pip, which has no exception to `uploaded-prior-to`. See
[CVE fixes past the release cutoff](../explanation/held-updates.md#cve-fixes-past-the-release-cutoff).

Later scans report a forced transitive package with `ConstraintType.OVERRIDE`, so it stays visible
while the override is there. On npm and pnpm, `ossiq upgrade`
[removes the override once nothing needs it](constraints.md#oss-iq-removes-its-own-overrides-once-nothing-needs-them).
On uv it stays until you remove it.

## Supply-chain policy

A [supply-chain policy](../how-to/set-a-supply-chain-policy.md) in the config file removes
versions from consideration before any other rule runs. A version that breaks it is not a
candidate at any tier, and a CVE or end-of-life motive doesn't lift that: a version that may have
been published by someone else is not a fix. The refused version appears in `rejected_candidates`
with the policy's reason, and `upgrade plan` lists the package under *Held by your supply-chain policy*.
The version you have installed is never removed. It is flagged instead.
