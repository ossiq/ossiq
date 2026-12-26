---
title: How OSS IQ picks a target version
description: When each update strategy tier withholds a package, bumps it inside the declared range, widens the range, or crosses a major version. One state table and one flowchart per tier.
---

(target-selection)=
# How OSS IQ picks a target version

Part of [Explanation](../explanation/index.md).

**For each direct dependency, one function picks at most one version. The tier you run decides
which motives count, how far the pick can go, and whether it takes the nearest release or the
newest.**

That function is `select_target` in
[`strategy/targeting.py`](https://github.com/ossiq/ossiq/blob/main/src/ossiq/strategy/targeting.py).
It reads a prepared list of newer releases and returns one verdict, with no network access and no
version parsing. This page lists every verdict it returns at each tier.
[The update pyramid](update-pyramid.md) explains why the tiers differ.

## What the selector reads

| Input | What it holds |
|---|---|
| Motives | The reasons the package may move: `exploitable_cve`, `end_of_life` and `drift`. [Motives](motives.md) defines each one |
| Candidates | The releases newer than the installed version, oldest first. Each one carries its rung, its age, and whether an exploitable CVE still affects it |
| Cooldown | `--cooldown-period`, 7 days by default. Releases younger than the cooldown leave the candidates, unless the tier admits a CVE or end-of-life motive for the package |
| Release cutoff | uv's `exclude-newer`, pnpm's `minimumReleaseAge`, npm's `min-release-age` or `before`, or pip's `uploaded-prior-to`, when the project sets one. Releases published after the cutoff leave the candidates whatever the motive, because the package manager refuses to install them. A package or release that the package manager's own exclude list names keeps its releases. A CVE fix among them is offered to you as an exception: see [CVE fixes past the release cutoff](#cve-fixes-past-the-release-cutoff) |

Two words recur in the tables. A release is *CVE-clear* when no exploitable advisory of the package
affects it, whether or not that advisory affects the installed version. A release is *aged* when it is at least as old as the
cooldown; a release with no publish date counts as aged, though a uv `exclude-newer` or a pip
`uploaded-prior-to` still holds it back (see [Update rules](../reference/update-rules.md)).

Before the tiers choose, two kinds of release leave the candidates, and the plan says why:

- A release that OSV lists as malicious.
- A release with an exploitable CVE, when the installed version has none.

An advisory below the EPSS noise floor rules nothing out. For a direct dependency, when the pick
carries one that the installed version does not, OSS IQ takes another release on the same rung that
adds none: the nearest at `security` and `deprecation`, the newest at the other tiers. It never
widens a range to avoid one.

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
| **No target** | The tier admits a motive, but no newer release is left to take | `recommended_version` is empty and `strategy.withheld_reason` is unset |
| **Held** | Newer releases exist, and every one of them is too new | `upgrade plan` lists the package under *Held for cooldown* or *Held by uv exclude-newer* |
| **Bumped in range** | The pick satisfies the declared range | `recommended_from_rung` is `in_range` |
| **Widened within the major** | The pick is outside the declared range and keeps the installed major version | `recommended_from_rung` is `in_major`, and `requires_constraint_widening` is true |
| **Crossed the major** | The pick is outside the declared range, in a newer major version | `recommended_from_rung` is `latest`, and `requires_constraint_widening` is true |

`ossiq upgrade` always writes a pick inside the declared range. It writes a pick outside the range
in two cases. Either the tier is `latest` or `cutting-edge`, or a CVE or end-of-life motive carried
the pick there (`strategy.widening_authorized`). Both times, the step marks the move with `⚠`, and
`upgrade all` names it in the question it asks before it starts, which `--yes` skips. See
[What `upgrade all` asks](the-cycle.md#what-upgrade-all-asks).

In every other case, `upgrade plan` lists the pick under *Requires constraint widening* and
`ossiq upgrade` leaves the package alone.

(cve-fixes-past-the-release-cutoff)=
## CVE fixes past the release cutoff

**OSS IQ offers to exempt a CVE fix that only the release cutoff keeps out.** When every release
that clears an exploitable CVE is past the cutoff, OSS IQ names the lowest one. The pick stays
empty, because OSS IQ never recommends a release the package manager refuses. You decide whether
to lift your cutoff for that one release.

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

(target-selection-security)=
## `security`: the lowest release that clears the CVE

`security` moves a package only for an exploitable CVE, and takes the lowest CVE-clear release
wherever it sits. The CVE outranks the cooldown, so this tier never holds a package for cooldown.

| The package has | Newer releases | Pick | Result |
|---|---|---|---|
| No exploitable CVE | any | none | **Withheld.** The reason names `deprecation` if the package is end-of-life, otherwise `standard` |
| An exploitable CVE | the lowest CVE-clear release is in the declared range | that release | **Bumped in range**, written |
| An exploitable CVE | the lowest CVE-clear release is outside the range, in the installed major | that release | **Widened within the major**, written after the second prompt |
| An exploitable CVE | the lowest CVE-clear release is in a newer major | that release | **Crossed the major**, written after the second prompt |
| An exploitable CVE | every release is still affected | the newest release | Flagged in `strategy.escalation`. Written if it is in range, otherwise listed under *Requires constraint widening* |
| An exploitable CVE | all published after uv's cutoff | none | **Held**. OSS IQ offers to exempt the lowest CVE-clear one; see [CVE fixes past the release cutoff](#cve-fixes-past-the-release-cutoff) |
| An exploitable CVE | none | none | **No target** |

The same decisions as a flowchart:

```mermaid
flowchart TD
    cve{"Exploitable CVE?"}
    cve -- no --> withheld(["Withheld"])
    cve -- yes --> any{"Any newer release<br/>that uv's cutoff admits?"}
    any -- "none exists" --> none(["No target"])
    any -- "all are past the cutoff" --> held(["Held by uv exclude-newer"])
    any -- yes --> clear{"Any CVE-clear release?"}
    clear -- yes --> lowest["Pick the lowest<br/>CVE-clear release"]
    clear -- no --> flagged["Pick the newest release<br/>and flag it in escalation"]
    lowest --> where{"Where does<br/>the pick sit?"}
    where -- "in the declared range" --> bumped(["Bumped in range<br/>written"])
    where -- "outside it, same major" --> widened(["Widened within the major<br/>written after the second prompt"])
    where -- "in a newer major" --> crossed(["Crossed the major<br/>written after the second prompt"])
    flagged --> inrange{"In the declared range?"}
    inrange -- yes --> bumped
    inrange -- no --> unwritten(["Requires constraint widening<br/>not written"])
```

(target-selection-deprecation)=
## `deprecation`: also the next release of an end-of-life package

`deprecation` does what `security` does, and also moves an end-of-life package to its nearest
newer release. The selector treats any newer release as resolving an end-of-life motive, so the
pick is the smallest step off the installed version. It does not make the package maintained.
Both motives outrank the cooldown.

| The package has | Newer releases | Pick | Result |
|---|---|---|---|
| No exploitable CVE and no end-of-life motive | any | none | **Withheld.** The reason names `standard` |
| An exploitable CVE, end-of-life or not | any | as at `security` | The same result as in [the `security` table](#target-selection-security) |
| An end-of-life motive, no exploitable CVE | the nearest one is in the declared range | that release | **Bumped in range**, written |
| An end-of-life motive, no exploitable CVE | the nearest one is outside the range, in the installed major | that release | **Widened within the major**, written after the second prompt |
| An end-of-life motive, no exploitable CVE | the nearest one is in a newer major | that release | **Crossed the major**, written after the second prompt |
| An end-of-life motive, no exploitable CVE | all published after uv's cutoff | none | **Held** |
| An end-of-life motive, no exploitable CVE | none | none | **No target** |

The same decisions as a flowchart:

```mermaid
flowchart TD
    motive{"Exploitable CVE<br/>or end-of-life?"}
    motive -- neither --> withheld(["Withheld"])
    motive -- yes --> any{"Any newer release<br/>that uv's cutoff admits?"}
    any -- "none exists" --> none(["No target"])
    any -- "all are past the cutoff" --> held(["Held by uv exclude-newer"])
    any -- yes --> cve{"Exploitable CVE?"}
    cve -- "no, end-of-life only" --> nearest["Pick the nearest<br/>newer release"]
    cve -- yes --> clear{"Any CVE-clear release?"}
    clear -- yes --> lowest["Pick the lowest<br/>CVE-clear release"]
    clear -- no --> flagged["Pick the newest release<br/>and flag it in escalation"]
    nearest --> where{"Where does<br/>the pick sit?"}
    lowest --> where
    where -- "in the declared range" --> bumped(["Bumped in range<br/>written"])
    where -- "outside it, same major" --> widened(["Widened within the major<br/>written after the second prompt"])
    where -- "in a newer major" --> crossed(["Crossed the major<br/>written after the second prompt"])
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
| An exploitable CVE, no end-of-life motive | CVE-clear releases only outside the range | the newest CVE-clear release | **Widened within the major** or **crossed the major**, written after the second prompt |
| An end-of-life motive | a CVE-clear release anywhere | the newest CVE-clear release, even when the range holds one | **Bumped in range**, written. Outside the range: written after the second prompt |
| An exploitable CVE | every release is still affected | the newest release | Flagged in `strategy.escalation`. Written if it is in range, otherwise listed under *Requires constraint widening* |
| Any motive | all published after uv's cutoff | none | **Held** |
| Any motive | none | none | **No target** |

Two rows deserve a second look:

- **A CVE with no fix in range takes the newest CVE-clear release, not the nearest.** The
  `testdata/regression/update-strategies/npm` fixture installs `minimist` 0.0.8 and declares
  `~0.0.8`, a range with no fix. `security` picks 0.2.4, and `standard` picks 1.2.8.
- **`standard` reports a drift-only pick outside the range, and `ossiq upgrade` does not write it.**
  `--rewrite-versions` lifts that hold for an exact `==x.y.z` pin, because the flag exists to
  rewrite pins.

The same decisions as a flowchart:

```mermaid
flowchart TD
    any{"Any newer release<br/>that uv's cutoff admits?"}
    any -- "none exists" --> none(["No target"])
    any -- "all are past the cutoff" --> heldCutoff(["Held by uv exclude-newer"])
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
    where -- "outside it, same major" --> widened(["Widened within the major<br/>written after the second prompt"])
    where -- "in a newer major" --> crossed(["Crossed the major<br/>written after the second prompt"])
```

(target-selection-latest)=
## `latest` and `cutting-edge`: the newest release anywhere

`latest` and `cutting-edge` take the newest release on the whole ladder, and `ossiq upgrade` writes it.
Neither tier withholds a package. The selector applies the same rules to both tiers.
`cutting-edge` differs in one input: prereleases are among the candidates. To add one package's
prereleases at any tier, pass `--allow-prerelease-package <name>`.

| The package has | Newer releases | Pick | Result |
|---|---|---|---|
| Drift only | at least one aged release | the newest aged release | **Bumped in range**, written. Outside the range: **widened within the major** or **crossed the major**, written after the second prompt |
| Drift only | all younger than the cooldown | none | **Held** |
| An exploitable CVE or an end-of-life motive | a CVE-clear release anywhere | the newest CVE-clear release, aged or not | The same results as for drift |
| An exploitable CVE | every release is still affected | the newest release | Flagged in `strategy.escalation`, and written all the same, because the tier reaches that far |
| Any motive | all published after uv's cutoff | none | **Held** |
| Any motive | none | none | **No target** |

The same decisions as a flowchart:

```mermaid
flowchart TD
    any{"Any newer release<br/>that uv's cutoff admits?"}
    any -- "none exists" --> none(["No target"])
    any -- "all are past the cutoff" --> heldCutoff(["Held by uv exclude-newer"])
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
    where -- "outside it, same major" --> widened(["Widened within the major<br/>written after the second prompt"])
    where -- "in a newer major" --> crossed(["Crossed the major<br/>written after the second prompt"])
```

## What the selector does not decide

The selector answers one question for one package. Four decisions sit outside it:

- **Which releases are candidates.** Compatibility checks run first and can remove a release.
  They cover the runtime a release supports ([Engine constraints](engine-constraints.md)),
  ESM-only releases for a CommonJS project
  ([The module-system line](update-pyramid.md#the-module-system-line)), and releases that break a
  transitive dependency. `rejected_candidates` names the newest release they removed at each rung.
  On npm and pnpm, a release whose dependency range names a prerelease (`^2.0.0-rc.25`) stays a
  candidate, because they install that prerelease. On PyPI, it stays one only if you allow that
  dependency's prereleases.
- **Peers (npm and pnpm).** After every package has a pick, OSS IQ sends back any pick whose peer ranges
  clash with another package's final version. The selector then runs again without that release.
  See *Held by peer dependencies* in the [catalogue](catalogue.md#the-non-recommendations).
- **Transitive dependencies.** The solver picks their versions. The selector runs for direct
  dependencies only.
- **Forced versions.** `--override pkg==version` sets the version and skips the selector.
  `--strategy-override pkg=tier` keeps the selector and runs it for that package at another tier.
