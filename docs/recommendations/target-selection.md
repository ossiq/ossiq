---
title: Target versions
description: When each update strategy tier withholds a package, bumps it inside the declared range, widens the range, or crosses a major version. One state table and one flowchart per tier.
---

(target-selection)=
# Target versions

Part of [Explanation](../explanation/index.md).

**For each direct dependency, one function picks at most one version. The tier you run decides
which motives count, how far the pick can go, and whether it takes the nearest release or the
newest.**

That function is `select_target` in
[`strategy/targeting.py`](https://github.com/ossiq/ossiq/blob/main/src/ossiq/strategy/targeting.py).
It reads a prepared list of newer releases and returns one verdict, with no network access. This page
lists every verdict it returns at each tier.
[Update tiers](update-pyramid.md) explains why the tiers differ.

## What the selector reads

| Input | What it holds |
|---|---|
| Motives | The reasons the package may move: `exploitable_cve`, `end_of_life` and `drift`. [Motives](update-pyramid.md#motives) defines each one |
| Candidates | The releases newer than the installed version, oldest first. Each one carries its rung, its age, and whether an exploitable CVE still affects it |
| Cooldown | `--cooldown-period`, 7 days by default. Releases younger than the cooldown leave the candidates, unless the tier admits a CVE or end-of-life motive for the package, or [an exception in your policy](../how-to/set-a-supply-chain-policy.md#allow-a-known-exception) waives the cooldown |
| Release cutoff | uv's `exclude-newer`, pnpm's `minimumReleaseAge`, npm's `min-release-age` or `before`, or pip's `uploaded-prior-to`, when the project sets one. Releases published after the cutoff leave the candidates whatever the motive, because the package manager refuses to install them. The exceptions in the package manager's own settings still apply. If only a release past the cutoff fixes a CVE, OSS IQ can offer to exempt it: see [CVE fixes past the release cutoff](../explanation/held-updates.md#cve-fixes-past-the-release-cutoff) |

Two words recur in the tables:

- A release is *CVE-clear* when no exploitable advisory of the package affects it. That includes
  advisories that don't affect the installed version.
- A release is *aged* when it is at least as old as the cooldown. A release with no publish date counts
  as aged, but a uv `exclude-newer` or a pip `uploaded-prior-to` still
  [holds it back](../reference/update-rules.md#cooldown).

Two kinds of release leave the candidates before the tiers choose:

- A release that OSV lists as malicious.
- A release with an exploitable CVE, when the installed version has none.

`rejected_candidates` and `status --full` name the newest one at each rung and say why.

An advisory below the EPSS noise floor (0.005) rules nothing out. But if the pick carries one that the
installed version does not, OSS IQ looks for a release on the same rung that adds none. It takes the
nearest at `security` and `deprecation`, and the newest at the other tiers. It never widens a range to
avoid such an advisory.

The rung says where a release sits relative to the range your manifest declares:

| Rung | The release is |
|---|---|
| `in_range` | inside the declared range |
| `in_major` | outside the declared range, with the same major version as the installed one |
| `latest` | outside the declared range, in a newer major version |

Two details follow from these definitions:

- The selector compares rungs, not version numbers. If the declared range already admits the next
  major (`>=2.0.0`), a release in that major is `in_range`. Every tier that moves the package can
  take it without widening anything.
- All `0.x` releases share major version 0, so a move from `0.0.8` to `0.2.4` is `in_major`.

## The outcomes

The tier tables use six outcomes:

| Outcome | What it means | How it shows |
|---|---|---|
| **Withheld** | The tier admits none of the package's motives | `strategy.withheld_reason` names the lowest tier that moves the package |
| **No target** | The tier admits a motive, but no newer release is left to take | `recommended_version` is empty and `strategy.withheld_reason` is unset. `rejected_candidates` names any release that a check ruled out |
| **Held** | Newer releases exist, and every one of them is too new | `upgrade plan` lists the package under *Held for cooldown*, or under *Held by* and the name of your cutoff setting, such as *Held by uv exclude-newer* |
| **Bumped in range** | The pick satisfies the declared range | `recommended_from_rung` is `in_range` |
| **Widened within the major** | The pick is outside the declared range and keeps the installed major version | `recommended_from_rung` is `in_major`, and `requires_constraint_widening` is true |
| **Crossed the major** | The pick is outside the declared range, in a newer major version | `recommended_from_rung` is `latest`, and `requires_constraint_widening` is true |

`ossiq upgrade` writes a pick inside the declared range, unless an override you wrote for npm or pnpm
blocks it. It writes a pick outside the range in three cases:

- The tier is `latest` or `cutting-edge`.
- A CVE or end-of-life motive carried the pick there (`strategy.widening_authorized`).
- You pass `--rewrite-versions`, and the manifest pins one exact version (`==1.2.3`, or `1.2.3` on npm).

Each time, the step marks the move with `⚠`. `upgrade all` names it in the question it asks before it
starts, which `--yes` skips. See [What `upgrade all` asks](the-cycle.md#what-upgrade-all-asks).

In every other case, `upgrade plan` lists the pick under *Requires constraint widening* and
`ossiq upgrade` leaves the package alone.

(target-selection-security)=
## `security`: the lowest release that clears the CVE

`security` moves a package only for an exploitable CVE, and takes the lowest CVE-clear release
wherever it sits. The CVE outranks the cooldown, so this tier never holds a package for cooldown.

| The package has | Newer releases | Pick | Result |
|---|---|---|---|
| No exploitable CVE | any | none | **Withheld.** The reason names `deprecation` if the package is end-of-life, otherwise `standard` |
| An exploitable CVE | the lowest CVE-clear release is in the declared range | that release | **Bumped in range**, written |
| An exploitable CVE | the lowest CVE-clear release is outside the range, in the installed major | that release | **Widened within the major**, written, marked `⚠` |
| An exploitable CVE | the lowest CVE-clear release is in a newer major | that release | **Crossed the major**, written, marked `⚠` |
| An exploitable CVE | every release is still affected | the newest release | Flagged in `strategy.escalation`. Written if it is in range, otherwise listed under *Requires constraint widening* |
| An exploitable CVE | all published after the release cutoff | none | **Held**. If your package manager allows exceptions, OSS IQ offers to exempt the lowest CVE-clear one: see [CVE fixes past the release cutoff](../explanation/held-updates.md#cve-fixes-past-the-release-cutoff) |
| An exploitable CVE | none | none | **No target** |

The same decisions as a flowchart:

```mermaid
flowchart TD
    cve{"Exploitable CVE?"}
    cve -- no --> withheld(["Withheld"])
    cve -- yes --> any{"Any newer release<br/>that the release cutoff admits?"}
    any -- "none exists" --> none(["No target"])
    any -- "all are past the cutoff" --> held(["Held by the release cutoff"])
    any -- yes --> clear{"Any CVE-clear release?"}
    clear -- yes --> lowest["Pick the lowest<br/>CVE-clear release"]
    clear -- no --> flagged["Pick the newest release<br/>and flag it in escalation"]
    lowest --> where{"Where does<br/>the pick sit?"}
    where -- "in the declared range" --> bumped(["Bumped in range<br/>written"])
    where -- "outside it, same major" --> widened(["Widened within the major<br/>written, marked ⚠"])
    where -- "in a newer major" --> crossed(["Crossed the major<br/>written, marked ⚠"])
    flagged --> inrange{"In the declared range?"}
    inrange -- yes --> bumped
    inrange -- no --> unwritten(["Requires constraint widening<br/>not written"])
```

(target-selection-deprecation)=
## `deprecation`: also the next release of an end-of-life package

`deprecation` does what `security` does, and also moves an end-of-life package to its nearest
newer release. For the selector, any newer release resolves an end-of-life motive, so the pick is the
smallest step off the installed version. That step does not make the package maintained.
Both motives outrank the cooldown.

| The package has | Newer releases | Pick | Result |
|---|---|---|---|
| No exploitable CVE and no end-of-life motive | any | none | **Withheld.** The reason names `standard` |
| An exploitable CVE, end-of-life or not | any | as at `security` | The same result as in [the `security` table](#target-selection-security) |
| An end-of-life motive, no exploitable CVE | the nearest one is in the declared range | that release | **Bumped in range**, written |
| An end-of-life motive, no exploitable CVE | the nearest one is outside the range, in the installed major | that release | **Widened within the major**, written, marked `⚠` |
| An end-of-life motive, no exploitable CVE | the nearest one is in a newer major | that release | **Crossed the major**, written, marked `⚠` |
| An end-of-life motive, no exploitable CVE | all published after the release cutoff | none | **Held** |
| An end-of-life motive, no exploitable CVE | none | none | **No target** |

The same decisions as a flowchart:

```mermaid
flowchart TD
    motive{"Exploitable CVE<br/>or end-of-life?"}
    motive -- neither --> withheld(["Withheld"])
    motive -- yes --> any{"Any newer release<br/>that the release cutoff admits?"}
    any -- "none exists" --> none(["No target"])
    any -- "all are past the cutoff" --> held(["Held by the release cutoff"])
    any -- yes --> cve{"Exploitable CVE?"}
    cve -- "no, end-of-life only" --> nearest["Pick the nearest<br/>newer release"]
    cve -- yes --> clear{"Any CVE-clear release?"}
    clear -- yes --> lowest["Pick the lowest<br/>CVE-clear release"]
    clear -- no --> flagged["Pick the newest release<br/>and flag it in escalation"]
    nearest --> where{"Where does<br/>the pick sit?"}
    lowest --> where
    where -- "in the declared range" --> bumped(["Bumped in range<br/>written"])
    where -- "outside it, same major" --> widened(["Widened within the major<br/>written, marked ⚠"])
    where -- "in a newer major" --> crossed(["Crossed the major<br/>written, marked ⚠"])
    flagged --> inrange{"In the declared range?"}
    inrange -- yes --> bumped
    inrange -- no --> unwritten(["Requires constraint widening<br/>not written"])
```

(target-selection-standard)=
## `standard`: the newest release the declared range admits

`standard` admits plain drift, so it never withholds a package. It takes the newest release in
the declared range. It leaves the range in three cases: a CVE the range cannot fix, an
end-of-life package, or a range that admits nothing newer.

| The package has | Newer releases | Pick | Result |
|---|---|---|---|
| Drift only | an aged release in the declared range | the newest aged release in range | **Bumped in range**, written |
| Drift only | no aged release in range, one in the installed major | the newest aged release in the installed major | **Widened within the major**, not written: *Requires constraint widening* |
| Drift only | aged releases only in a newer major | the newest aged release | **Crossed the major**, not written: *Requires constraint widening* |
| Drift only | all younger than the cooldown | none | **Held** |
| An exploitable CVE, no end-of-life motive | a CVE-clear release in the declared range | the newest CVE-clear release in range | **Bumped in range**, written |
| An exploitable CVE, no end-of-life motive | CVE-clear releases only outside the range | the newest CVE-clear release | **Widened within the major** or **crossed the major**, written, marked `⚠` |
| An end-of-life motive | a CVE-clear release anywhere | the newest CVE-clear release, even when the range holds one | **Bumped in range**, written. Outside the range: written, marked `⚠` |
| An exploitable CVE | every release is still affected | the newest release | Flagged in `strategy.escalation`. Written if it is in range, otherwise listed under *Requires constraint widening* |
| Any motive | all published after the release cutoff | none | **Held** |
| Any motive | none | none | **No target** |

Two rows deserve a second look:

- **When the range has no fix, `standard` takes the newest CVE-clear release, not the nearest.** The
  `testdata/regression/update-strategies/npm` fixture installs `minimist` 0.0.8 and declares
  `~0.0.8`, a range with no fix. `security` picks 0.2.4, and `standard` picks 1.2.8.
- **`standard` shows a drift-only pick outside the range, but `ossiq upgrade` does not write it.** For an
  exact pin, `--rewrite-versions` lifts that hold.

The same decisions as a flowchart:

```mermaid
flowchart TD
    any{"Any newer release<br/>that the release cutoff admits?"}
    any -- "none exists" --> none(["No target"])
    any -- "all are past the cutoff" --> heldCutoff(["Held by the release cutoff"])
    any -- yes --> motive{"Exploitable CVE<br/>or end-of-life?"}

    motive -- "no, drift only" --> aged{"Any aged release?"}
    aged -- no --> heldCooldown(["Held for cooldown"])
    aged -- yes --> driftRange{"Aged release in<br/>the declared range?"}
    driftRange -- yes --> newestRange["Pick the newest aged<br/>release in range"]
    newestRange --> bumped(["Bumped in range<br/>written"])
    driftRange -- no --> driftMajor{"Aged release in<br/>the installed major?"}
    driftMajor -- yes --> newestMajor["Pick the newest aged release<br/>in the installed major"]
    newestMajor --> widenedHeld(["Widened within the major<br/>not written"])
    driftMajor -- no --> newestAged["Pick the newest<br/>aged release"]
    newestAged --> crossedHeld(["Crossed the major<br/>not written"])

    motive -- yes --> clear{"Any CVE-clear release?"}
    clear -- no --> flagged["Pick the newest release<br/>and flag it in escalation"]
    flagged --> inrange{"In the declared range?"}
    inrange -- yes --> bumped
    inrange -- no --> unwritten(["Requires constraint widening<br/>not written"])
    clear -- yes --> eol{"End-of-life?"}
    eol -- no --> clearRange{"CVE-clear release in<br/>the declared range?"}
    clearRange -- yes --> newestClearRange["Pick the newest CVE-clear<br/>release in range"]
    newestClearRange --> bumped
    clearRange -- no --> newestClear["Pick the newest<br/>CVE-clear release"]
    eol -- yes --> newestClear
    newestClear --> where{"Where does<br/>the pick sit?"}
    where -- "in the declared range" --> bumped
    where -- "outside it, same major" --> widened(["Widened within the major<br/>written, marked ⚠"])
    where -- "in a newer major" --> crossed(["Crossed the major<br/>written, marked ⚠"])
```

(target-selection-latest)=
## `latest` and `cutting-edge`: the newest release anywhere

`latest` and `cutting-edge` take the newest release on the whole ladder, and `ossiq upgrade` writes it.
Neither tier withholds a package. The selector applies the same rules to both tiers.
`cutting-edge` differs in one input: prereleases are among the candidates. To add one package's
prereleases at any tier, pass `--allow-prerelease-package <name>`.

| The package has | Newer releases | Pick | Result |
|---|---|---|---|
| Drift only | at least one aged release | the newest aged release | **Bumped in range**, written. Outside the range: **widened within the major** or **crossed the major**, written, marked `⚠` |
| Drift only | all younger than the cooldown | none | **Held** |
| An exploitable CVE or an end-of-life motive | a CVE-clear release anywhere | the newest CVE-clear release, aged or not | The same results as for drift |
| An exploitable CVE | every release is still affected | the newest release | Flagged in `strategy.escalation`, and written all the same, because the tier reaches that far |
| Any motive | all published after the release cutoff | none | **Held** |
| Any motive | none | none | **No target** |

The same decisions as a flowchart:

```mermaid
flowchart TD
    any{"Any newer release<br/>that the release cutoff admits?"}
    any -- "none exists" --> none(["No target"])
    any -- "all are past the cutoff" --> heldCutoff(["Held by the release cutoff"])
    any -- yes --> motive{"Exploitable CVE<br/>or end-of-life?"}
    motive -- "no, drift only" --> aged{"Any aged release?"}
    aged -- no --> heldCooldown(["Held for cooldown"])
    aged -- yes --> newestAged["Pick the newest<br/>aged release"]
    motive -- yes --> clear{"Any CVE-clear release?"}
    clear -- yes --> newestClear["Pick the newest<br/>CVE-clear release"]
    clear -- no --> flagged["Pick the newest release<br/>and flag it in escalation"]
    newestAged --> where{"Where does<br/>the pick sit?"}
    newestClear --> where
    flagged --> where
    where -- "in the declared range" --> bumped(["Bumped in range<br/>written"])
    where -- "outside it, same major" --> widened(["Widened within the major<br/>written, marked ⚠"])
    where -- "in a newer major" --> crossed(["Crossed the major<br/>written, marked ⚠"])
```

## What the selector does not decide

The selector answers one question for one package. Four decisions sit outside it:

- **Which releases are candidates.** Your policy and the compatibility checks run first, and each can
  remove a release. The next table lists them.
- **Picks that clash.** After every package has a pick, OSS IQ compares each one with the final versions
  of the others. On npm and pnpm, it checks their peer ranges. On uv and pip, which install one copy of
  each package, it checks what your direct dependencies require of each other. It takes back a pick that
  clashes, and the selector runs again without that release. For peers, see *Held by peer
  dependencies* in [Recommendations](catalogue.md#the-non-recommendations).
- **Transitive dependencies.** The solver picks their versions. The selector runs for direct
  dependencies only.
- **Forced versions.** `--override pkg==version` sets the version and skips the selector.
  `--strategy-override pkg=tier` keeps the selector and runs it for that package at another tier.

These checks can remove a release before the selector runs. `rejected_candidates` names the newest one
at each rung:

| Check | Removes a release that | More |
|---|---|---|
| Supply-chain policy | breaks a rule in your `.ossiq.yaml`, whatever the motive | [Set a supply-chain policy](../how-to/set-a-supply-chain-policy.md) |
| Runtime | does not support your Python or Node.js version | [Engine constraints](../explanation/held-updates.md#engine-constraints) |
| Module system | is ESM-only, for a CommonJS project | [The module-system line](update-pyramid.md#the-module-system-line) |
| Installer cap (uv) | is outside a range in `[tool.uv] constraint-dependencies` | {ref}`uv: constraints and overrides <uv-constraints-and-overrides>` |
| Dependencies and peers | needs a transitive dependency or a peer that the tree can't provide, or breaks a peer range of an installed package | [Peer dependencies](../reference/update-rules.md#peer-dependencies-npm-and-pnpm) |

A release can depend on a range that names a prerelease, such as `^2.0.0-rc.25`. On npm and pnpm it stays
a candidate, because both install that prerelease. On PyPI it stays one only if you allow that
dependency's prereleases.
