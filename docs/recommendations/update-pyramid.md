---
title: Update tiers
description: "The five update strategy tiers: which motives let a package move, how far each tier can reach, when OSS IQ goes past it, and what choosing a tier risks."
---

(the-pyramid)=
# Update tiers

Part of [Explanation](../explanation/index.md).

**`--update-strategy` picks one of five tiers. A tier admits every reason to move that the tier under
it admits, and it reaches at least as far.**

[Update rules](../reference/update-rules.md) defines the flags and the fields. This page explains why
they work this way.

```text
        ┌──────────────┐
        │ cutting-edge │  + prereleases
      ┌─┴──────────────┴─┐
      │      latest      │  + widen the declared range to reach newest
    ┌─┴──────────────────┴─┐
    │       standard       │  + any drift, inside the declared range
  ┌─┴──────────────────────┴─┐
  │       deprecation        │  + end-of-life packages
┌─┴──────────────────────────┴─┐
│          security            │  exploitable CVEs only, minimal diff
└──────────────────────────────┘
```

| Tier | Moves a package for | Base reach | Picks | Answers |
|---|---|---|---|---|
| `security` | an exploitable CVE | in-range | the **nearest** CVE-clear version | "What must I patch today?" |
| `deprecation` | + end-of-life | in-range | the **nearest** CVE-clear version, or the **nearest** newer version of an end-of-life package | "What is dying under me?" |
| `standard` *(default)* | + plain drift | in-range | the **newest** version in range | "What would I install today?" |
| `latest` | the same as `standard` | latest | the **newest** version, range rewritten | "What is current?" |
| `cutting-edge` | the same as `standard` | latest, prereleases included | the **newest** release of any kind | "What is about to be current?" |

`security` and `deprecation` **minimize the diff**. The other three tiers **maximize freshness**. A
security patch that also carries six months of unrelated drift is hard to review, and an unreviewed
patch can break production.

## Three questions, answered in order

Every line under *Recommended* or *What's Next*, and every step in `ossiq upgrade plan`, is a decision
OSS IQ takes for you. Three parts of the code make it:

| # | Question | Answer | Decided in |
|---|---|---|---|
| 1 | May this package move at all? | a set of **motives** | [`strategy/motive.py`](https://github.com/ossiq/ossiq/blob/main/src/ossiq/strategy/motive.py) |
| 2 | How far up the version ladder may it go? | a **reach** | [`strategy/pyramid.py`](https://github.com/ossiq/ossiq/blob/main/src/ossiq/strategy/pyramid.py) |
| 3 | May `ossiq upgrade` write the result? | the picked **rung**, compared with the tier's reach | [`service/update/holds.py`](https://github.com/ossiq/ossiq/blob/main/src/ossiq/service/update/holds.py) |

Questions 1 and 2 use only facts the scan already gathered, with no network access and no clock.
Question 3 decides which of the versions you can *read* OSS IQ also *writes*.

Motives and reach stay separate on purpose. "Why did this move" and "how far could it move" are
different questions. An end-of-life package might have to leave its declared range even at
`deprecation`, which otherwise keeps the diff small.

Two rules hold at every tier:

- **No downgrades.** Every candidate is newer than the installed version, whatever the motive. A
  recommendation can be blank, but it never points backwards.
- **A visible recommendation is not an authorized write.** `status` can show a target that
  `upgrade plan` lists under *Requires constraint widening*, and `ossiq upgrade` leaves that package
  alone. See {ref}`The writable/readable split <the-writable-readable-split>`.

## Motives

A motive is evidence that a package *should* change. OSS IQ derives four of them from what the scan
found. Two depend on EPSS, the estimated chance that someone exploits a CVE in the next 30 days.

| Motive | Set when | Evidence source |
|---|---|---|
| `exploitable_cve` | the installed version has a CVE with EPSS ≥ 0.005 **or with no EPSS score at all** | OSV + EPSS |
| `suppressed_cve` | the installed version has a CVE scored below 0.005 | OSV + EPSS |
| `end_of_life` | maintenance state is `abandoned`/`deprecated`, **or** a registry deprecation marker, **or** strong deprecation evidence | registry + changelog IQ + the [maintenance model](../explanation/repository-stability.md) |
| `drift` | always | none |

Which tier admits which:

| Tier | `exploitable_cve` | `end_of_life` | `drift` | `suppressed_cve` |
|---|:---:|:---:|:---:|:---:|
| `security` | ✓ | | | |
| `deprecation` | ✓ | ✓ | | |
| `standard` | ✓ | ✓ | ✓ | |
| `latest` | ✓ | ✓ | ✓ | |
| `cutting-edge` | ✓ | ✓ | ✓ | |

No tier admits `suppressed_cve`. Reports still list the CVE, but it never moves a package on its own.
The `motives` field in `export` and the agent format holds only the motives the tier admitted, so
`suppressed_cve` does not appear there.

### Four rules that can surprise you

**Malicious code counts as exploitable, whatever its score.** OSV lists a malicious release or package
under a `MAL-` ID. OSS IQ treats it as critical and never recommends it.

**An unscored CVE counts as exploitable.** [Triage](https://github.com/ossiq/ossiq/blob/main/src/ossiq/risk/triage.py)
ignores a CVE without a score, and the motives count it. Triage is *advice*: a human reads it and
decides. The motives gate *writes*, where absent evidence must not read as absent risk.

**`winding_down` is not end-of-life.** Maintainers who slow down have not stopped. *What's Next* shows
`Consider alternative` for such a package, unless something more urgent applies. As a motive,
`winding_down` would make `deprecation` move packages whose maintainers still ship fixes.

**`drift` is always set.** Even an up-to-date package carries it. The version ladder, not the motive,
decides whether there is anything newer to move to. That is why `standard` on an up-to-date project
reports "nothing to do" and not a missing motive.

### What motives risk

| Risk | Why | Mitigation |
|---|---|---|
| **A missing source removes a motive.** Without OSV data no package has a CVE, so `security` finds nothing to move | Motives come from fetched evidence, and a failed fetch looks like no evidence | `status`, `upgrade plan` and `export` refuse to answer at `security` and `deprecation`. If you pass `--allow-partial`, check `data_completeness` before you trust an empty result. See [Partial data](partial-data.md) |
| **Triage and the motives can disagree, by design.** Without EPSS data every CVE is unscored. The strategy moves the package, while triage finds no exploit signal and reports `retain` or `refactor` | The motives fail safe because they gate writes. Triage reports only what the evidence shows | Read `triage` as advice, and `motives` as the reason a package moved |
| **`end_of_life` leans on changelog IQ.** Without its maintenance verdicts, only deprecation markers set the motive. That happens when the `maintenance` step fails, or with `--no-stability` or `--cutoff-date` | The verdict needs commit, activity and README observations | Trust `--update-strategy deprecation` only as far as that scan's coverage |

## Escalation: the pyramid refuses to say "stay put"

`exploitable_cve` and `end_of_life` push the reach to `latest` at every tier that admits them. "Stay
inside a range that contains no safe version" is not an answer OSS IQ gives. When the pick lands
outside the tier's base reach, the `escalation` field says why.

OSS IQ also sets `escalation` when *every* reachable version still carries an exploitable CVE. It picks
the newest one and says so, rather than recommend nothing. Unless the tier is `latest` or
`cutting-edge`, `ossiq upgrade` writes that pick only if it is inside the declared range.

These motives lift the cooldown too, but not your package manager's release cutoff. See
[CVE fixes past the release cutoff](../explanation/held-updates.md#cve-fixes-past-the-release-cutoff).

A wider reach does not always change the pick:

- **At `standard`, a CVE alone never rewrites a range that has a fix.** OSS IQ takes the newest
  CVE-clear release in the range. An `end_of_life` motive takes the newest CVE-clear release anywhere.
- **At `latest` and `cutting-edge`,** OSS IQ takes the newest CVE-clear release anywhere, whatever the
  motive.

`standard` has one more way out of the range. If drift alone finds nothing newer in the range, OSS IQ
looks in the installed major version, then in newer ones. So an exact pin such as `pydantic==1.10.13`
gets the newest `1.10.x` release instead of a blank, and `escalation` says why. `ossiq upgrade` does not
write that pick unless you pass `--rewrite-versions`.

[Target versions](target-selection.md) lists every outcome of these rules for
each tier, as a table and a flowchart.

## The module-system line

For a CommonJS npm project, an ESM-only release is a break, however semver numbers it. On older Node.js
versions, `require()` of it fails outright. On a version that supports `require(esm)`, it returns the
module namespace, so code that uses the default export still breaks: `chalk.bold is not a function`.

The manifest can't say which exports a package has. So the tier also decides whether a recommendation
can cross from the installed module system to ESM-only:

| Tier | Can recommend an ESM-only release to a CommonJS project |
|---|---|
| `security`, `deprecation`, `standard` | No |
| `latest`, `cutting-edge` | Only when the runtime can `require()` ESM: Node.js 20.19 or later in the 20 line, 22.12 or later in the 22 line, or any version from 23. `breaking_change` flags the pick |
| Any tier, for a CVE or end-of-life motive it admits | Yes, when no clean release is left on the CommonJS line. `breaking_change` flags the pick |

At the three lower tiers, drift alone never crosses the line. When every newer release is ESM-only, the
recommendation stays blank and `rejected_candidates` names the refused release.

Three fields describe the choice:

- `latest_preserving_module_system` is the newest release your code can load the way it does today.
- `latest_compatible_major` is the newest release without a known break on your Node.js version.
- `module_system_note` says what your Node.js version means for loading the ESM-only releases.

## A real run, two tiers

This is one project ([`testdata/pypi/version-constraint`](https://github.com/ossiq/ossiq/tree/main/testdata/pypi/version-constraint))
at two tiers, scanned on December 26, 2026. A later scan finds newer versions:

| Package | Declared | Installed | `security` | `standard` |
|---|---|---|---|---|
| `requests` | `~=2.31.0` | 2.31.0 | **2.32.4**: nearest CVE-clear, range widened | **2.34.2**: newest, range widened |
| `jsonschema` | `<4.5.0,>=4.0.0a6` | 4.4.0 | no target | **4.26.0**: needs widening, not written |
| `numpy` | `!=1.24.2,<2.0.0` | 1.26.4 | no target | **2.5.5**: needs widening to a new major, not written |
| `pydantic` | `>=2.0.0` | 2.12.5 | no target | **2.14.4** |
| `scikit-learn` | `<2.0.0` | 1.8.0 | no target | **1.10.0** |

At `security`, `ossiq upgrade plan` ends with this line:

```text
4 more updates available under --update-strategy standard.
```

It counts what the tier withheld and names the lowest tier that moves those packages. `status --full`
says the same per package, in the `↳` row of each package marked `Withheld`.

## What tier choice risks

| Tier | The risk you accept | How it surfaces |
|---|---|---|
| `security` | Drift and maintenance debt build up. A package with only low-EPSS CVEs never moves. At `security` and `deprecation` alike, OSS IQ also skips transitive packages that have no CVE. A `--strategy-override` on a direct package doesn't change that, and one on a transitive package exempts only that package | `upgrade plan` ends with "N more updates available under…" and lists the CVEs it leaves under *Still open after this plan*. `status` marks the packages `Withheld by strategy` |
| `deprecation` | The same as `security`, and the maintenance evidence might be missing. See [Partial data](partial-data.md) | A package without a verdict carries no `end_of_life` motive, and the plan doesn't say so. The *Upstream Signal Coverage* panel in `status --full` names the packages it couldn't read |
| `standard` | OSS IQ recommends packages whose only newer releases sit outside the declared range, but does **not write** them | The *Requires constraint widening* block in `upgrade plan` |
| `latest` | OSS IQ rewrites declared ranges. Someone chose each range, possibly for an incompatibility OSS IQ cannot see | A `⚠` on the step, which `upgrade all` names in the question it asks before it starts |
| `cutting-edge` | Prereleases become candidates. The cooldown still applies, but a prerelease is by definition unproven | The picked version itself |

```{note}
`--strategy-override pkg=tier` runs one package at a different tier. `--override pkg==version` forces an
exact version and wins over it. A forced version skips the solver, the cooldown, the widening hold **and**
the question `upgrade all` asks about widened ranges. OSS IQ does not check that it is compatible.
```
