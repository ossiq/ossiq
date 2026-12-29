---
title: Recommendations
description: "What each OSS IQ recommendation means and what it doesn't: the target version, next_action, the health verdict, the add decision, and the updates it holds back."
---

(recommendations)=
# Recommendations

Part of [Explanation](../explanation/index.md).

**Five kinds of output tell you to do something, and none of them ranks the others.** Each answers its
own question from its own evidence, so read them together.

## Reading any recommendation in five questions

1. **Why did it move?** Read [`motives`](update-pyramid.md#motives) in the JSON export or the agent payload.
2. **How far did it reach?** Read `recommended_from_rung` in the export. On `in_major` or `latest`, the
   target is outside the declared range.
3. **Will `ossiq upgrade` write it?** Run `ossiq upgrade plan`. It writes the numbered steps. It doesn't
   write a release listed under *Requires constraint widening*, *Held for cooldown* or a *Held by* section.
4. **Did every source answer?** Read `data_completeness`. An empty result can mean a clean project or a
   source that didn't answer, and the labels look the same either way.
5. **Can every package load its peers?** (npm and pnpm) Read `unresolved_peers` on the package. A package
   can read `no action needed` and still be unable to load a peer. `peer_repairs` lists the fixes
   `ossiq upgrade` can make.

## The target — `recommended_version` + `recommended_from_rung`

`recommended_version` is the version to move to. `recommended_from_rung` says which rung of the
[version ladder](../reference/update-rules.md#version-ladder) it came from:

| Rung | Where the target sits | Can `ossiq upgrade` write it? |
|---|---|---|
| `solver` | The solver's pick for a transitive package, inside every range that applies to it | Yes |
| `in_range` | Inside the declared range | Yes |
| `in_major` | Outside the declared range, on the installed major line | Only when the run may widen the range |
| `latest` | Outside the declared range, on a newer major | Only when the run may widen the range |

`latest` names how far the pick reached, not the newest release. A pick on that rung can stop short of
a newer release that your project can't load.

(the-writable-readable-split)=
The rung, not the version, decides whether `ossiq upgrade` may write the target. A pick on `in_major` or
`latest` needs the declared range rewritten first. The plan lists it under *Requires constraint widening*
unless one of these is true:

- The run's tier reaches that rung, as `latest` and `cutting-edge` do.
- A CVE or end-of-life motive carried the pick there, which sets `widening_authorized`.
- The declared range is an exact pin, and you passed `--rewrite-versions`.

`status` shows the target either way. The JSON export and the agent payload mark every pick outside the
range with `requires_constraint_widening: true`, including the ones `ossiq upgrade` writes.

## `next_action` — the one-line headline

Each package gets one label. The rules run in a fixed order and the first match wins.
[What's Next labels](../reference/reports.md#whats-next-labels) lists the order and the exact rules. This
table says how to read each label:

| Label | It tells you | It doesn't tell you |
|---|---|---|
| `Check for the Fix` | Someone is likely to exploit a CVE here (EPSS of 0.10 or more), or your release cutoff refuses the fix | That a fix exists |
| `Review provenance` | The installed version breaks your [supply-chain policy](../how-to/set-a-supply-chain-policy.md), or the policy left no newer version to recommend | That the version is malicious. It has less build or source evidence than you required |
| `Find alternative` | The registry retired the package, or you have its latest version and nobody maintains it | That an update would help |
| `Consider alternative` | Upstream is winding down | That it is abandoned, or that you must act now |
| `Wait for cooldown` | Every newer version in reach is too new to take | That anything is wrong with the package |
| `Check Release Notes` | The package is a major version behind | That the update will break your code, or that this run makes it |
| `Update Immediately` | `ossiq upgrade` writes a minor or patch update | That the update stays inside the declared range. Look for `⚠` on the step |
| `Constrained. Check newer version` | The package is a minor or patch version behind, and this run can't write a newer one | That the declared range is always the cause |
| `Withheld by strategy` | A minor or patch update is available, and this run's tier has no reason to take it | That the range blocks it |
| *(none)* | Nothing is due | |

`Constrained. Check newer version` and `Withheld by strategy` are easy to mix up:

- **`Constrained` is about your project.** Usually the declared range admits nothing newer, so the next step is
  to widen it. Another package can cause it too. If you declare `pydantic-core>=2.41`, it still reads
  `Constrained`, because `pydantic` requires one exact version of it.
- **`Withheld` is about this run.** `security` and `deprecation` move a package only for a CVE or an
  end-of-life motive, however far behind it is.

With `status --full`, the `↳` row under the package names the cause. For a withheld package it names the
lowest tier that would move it, so you don't need a second run to find out.

When the registry retires a package, `Find alternative` ignores drift: no newer release of it helps. npm retires one by deprecating its `latest` release. PyPI does it by marking the project
`deprecated`, `archived` or `quarantined` ([PEP 792](https://peps.python.org/pep-0792/)). A deprecated
*release* of a live package, such as `uuid@3`, keeps the drift labels, because an update fixes it.

An agent can receive a [different label](../reference/export-and-agent-format.md#next_action) for the same package.

## `dependency_health` (triage) — the operational verdict

`dependency_health` answers "is this dependency healthy long-term?". `next_action` answers "what do I do
now?". The verdict is `retain`, `patch`, `refactor` or `evict`, from the
[triage matrix](../explanation/repository-stability.md#the-triage-matrix) of EPSS and maintenance state.
**It is advice only**: it changes no recommendation and fails no build.

`ossiq info` shows the verdict as *Triage*, and the HTML report shows a badge unless it is `retain`. The agent
payload calls it `dependency_health`, and the JSON export `dependency_health_action`. The console `status`
report doesn't show it.

## The add decision — `install` / `install with caution` / `do not install`

OSS IQ judges a package before you add it. Every command and tool uses the same rules, with different words:

| Where | Verdicts |
|---|---|
| `ossiq check` and `ossiq add` with `--format agent`, and the `ossiq_check` MCP tool | `allow`, `warn`, `block` |
| `ossiq info --format agent` and the `ossiq_evaluate_dependency` MCP tool | `install`, `install with caution`, `do not install` |
| `ossiq check` and `ossiq add` in the terminal | No box; a *NOTICES* box, or a CVE under *Security Advisories*; a *WARNINGS* box |

One critical warning is enough for `do not install`. `ossiq add --force` installs the package anyway. These
warnings are critical:

| Warning | Raised when |
|---|---|
| `MALWARE` | OSV lists the release as malicious |
| `PACKAGE_QUARANTINED` | PyPI flags the project as unsafe to use |
| `PACKAGE_DEPRECATED` | npm deprecated the package's `latest` release, or PyPI marked the project `deprecated` or `archived`. The warning quotes the registry's note, which can name a replacement |
| `VERSION_DEPRECATED` | The release you asked for with `--version` is deprecated, and the package is otherwise live |
| `MAINTENANCE_DEPRECATED` | changelog IQ judges the upstream project deprecated, and `PACKAGE_DEPRECATED` doesn't already say so |
| `POLICY_VIOLATION` | The release breaks your [supply-chain policy](../how-to/set-a-supply-chain-policy.md) |
| `GATE_DENIED` | Your `.ossiq.yaml` lists the name under `gate.deny` |
| `NOT_FOUND` | The registry has no package of that name |
| `SINGLE_VERSION` | The package has one published version, not counting pre-releases. That can signal typosquatting |

`install with caution` covers the rest:

| Warning | Raised when |
|---|---|
| `MAINTENANCE_ABANDONED`, `MAINTENANCE_WINDING_DOWN` | changelog IQ judges the upstream project abandoned or winding down. A quiet but stable library can read as abandoned, so these only warn |
| `SINGLE_MAINTAINER` | One person maintains the package |
| `COOLDOWN_PERIOD` | The latest release is younger than the cooldown |
| `LOOKALIKE` | changelog IQ finds the name close to a popular package. It isn't asked about a private package |
| `PRIVATE_NOT_CHECKED` | The package is private, so OSS IQ didn't ask OSV about it |
| `ADVISORIES_NOT_CHECKED` | OSV didn't answer in full |
| *(no warning id)* | A CVE affects the version OSS IQ judged, or the recommended version is not the latest |

A `gate` block in `.ossiq.yaml` can [change which signals block](../how-to/set-a-supply-chain-policy.md#tune-the-install-gate).

When `ossiq add` picks a version, it skips the deprecated releases of a live package. If the registry retired
the whole package, a forced add installs the version OSS IQ would otherwise pick.

## The non-recommendations

OSS IQ also says what it did not recommend, and why. These outputs matter as much as the targets and are
easier to miss.

### What the plan holds back

Each reason has its own section in `ossiq upgrade plan`:

| Section | Why the release is held |
|---|---|
| *Held for cooldown* | It is younger than `--cooldown-period`, 7 days by default. A CVE or end-of-life motive, or a policy exception, [lifts the wait](../explanation/held-updates.md#a-cve-or-end-of-life-outranks-the-wait) |
| *Held by* a package manager setting, such as uv's `exclude-newer` | Your package manager refuses releases past its cutoff, [even a CVE fix](../explanation/held-updates.md#cve-fixes-past-the-release-cutoff) |
| *Requires constraint widening* | It is outside the declared range, and [nothing lets this run rewrite the range](#the-writable-readable-split) |
| *Held by overrides you wrote* | An `overrides` rule (npm and pnpm) or an `override-dependencies` entry (uv) of yours forces another version. OSS IQ never rewrites one it didn't write |
| *Held by peer dependencies* | An installed package's `peerDependencies` range rules it out (npm and pnpm). [An `overrides` entry doesn't change that](../reference/constraints.md#peers-are-held-to-what-the-package-declares-overrides-or-not) |
| *Held by your supply-chain policy* | A rule in your `.ossiq.yaml` rules it out. Only you can relax the policy |
| *Held by .ossiq.yaml* | You [held the package](../how-to/upgrade-step-by-step.md#hold-a-package-out-of-later-runs) under `upgrade.holds` |
| *Still open after this plan* | The plan leaves this CVE in place. The line says whether a fix exists |

A tier that withholds packages gets a last line: `N more updates available under --update-strategy X`. The
reason for each package is `withheld_reason` in the export's `strategy` object and
`strategy_withheld_reason` in the agent payload.

`rejected_candidates` records the newest refused release on each rung, with the reason. `status --full` prints
it as a `↳ … rejected` row, `info` prints it under *Policy Compliance*, and the agent payload adds it to
`reasons`. [Target versions](target-selection.md) lists the checks that refuse a release.

A blank *Recommended* cell means OSS IQ has no target, not that the package is current. The default `status`
report prints only the label, so run `status --full` to see the reason. For example, a CommonJS project on the
last CommonJS release of `chalk` gets `↳ 6.0.1 rejected: ESM-only from 6.0.0`. See
[The module-system line](update-pyramid.md#the-module-system-line).

### What is wrong in the tree you have

| Output | What it means | Where |
|---|---|---|
| `[NO RESOLUTION]` | No version satisfies every constraint on the package | `status`, with a `↳ no version satisfies` row in every mode. `info` says `NO VALID VERSION` |
| `unresolved_peers` | The package declares a peer that it can't load (npm and pnpm) | `status` in every mode, `info`, export, agent |
| `peer_repairs` | `ossiq upgrade` can fix an unresolved peer by [adding it to the manifest](../reference/reports.md#unresolved-peers) | A step in `upgrade plan` that reads `<peer> add → <range>`, export, agent |
| `policy_violations` | The version you have installed breaks your supply-chain policy | `↳ policy:` row in `status` in every mode, export, agent |

### What to check in a pick

| Output | What it means | Where |
|---|---|---|
| `escalation` | The pick went past the tier's usual reach, or every version in reach still has a CVE | Export `strategy` |
| `widening_authorized` | A CVE or end-of-life motive carried the pick past the tier's usual reach, so `ossiq upgrade` writes it as a `⚠` step | Export `strategy`, agent |
| *New transitive dependencies*, with `⚠` | An update adds a package that is younger than the cooldown. Your package manager picks its version, so OSS IQ can't hold it back. [pnpm does](../explanation/held-updates.md#pnpm-holds-new-dependencies-to-the-cooldown) | `upgrade plan`, `status` |

## What the recommendation catalogue risks

- **Mistaking advice for a gate.** `next_action` and the triage verdict change no exit code. `ossiq status`
  exits 0 on a project full of `evict` verdicts. To fail a build, [check the JSON export](../basics/reports-and-ci.md#fail-a-build-on-known-cves).
  A `security` or `deprecation` run does exit non-zero when OSV or EPSS didn't answer in full, because its
  empty result would look clean. `ossiq html` doesn't. See [Partial data](partial-data.md).
- **Reading one surface only.** The default `status` report shows the target but not the reason for it. The
  reason is in `status --full`, in `info` under *Policy Compliance*, and in the agent payload's `reasons`.
- **Assuming the label covers the package.** `next_action` is one label, chosen by priority. A package can have
  a CVE, be deprecated and be three majors behind, and print only `Check for the Fix`.
