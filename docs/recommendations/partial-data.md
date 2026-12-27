---
title: Partial data
description: "What each external source feeds into a scan, what gets quieter when one fails, and where OSS IQ shows that a report is incomplete."
---

(partial-data)=
# Partial data

Part of [Explanation](../explanation/index.md).

**A scan step can finish without succeeding.** OSS IQ reads four external sources: the package
registry, changelog IQ, OSV and EPSS. A firewall, a rate limit or an outage can cut off any of them.
A report built on missing data must never look like a clean one.

## What is tracked

Every fetch returns a status along with its data:

| Status | Meaning |
|---|---|
| `ok` | The source delivered |
| `partial` | Some requests failed. The rest of the data is real |
| `unreachable` | Nothing came back: a connection, timeout or HTTP failure |
| `rate_limited` | The source's quota ran out mid-scan. Data that arrived before that is real |

Five of the eight scan steps report one:

| Step | Reports a status | What it reads |
|---|---|---|
| `packages` (package registry) | Yes | One request per package. OSS IQ leaves out a package the registry does not return, and lists it under the ignored dependencies |
| `repositories` (changelog IQ) | Yes | Repository facts for every dependency, in requests of up to 500 names |
| `maintenance` (changelog IQ) | Yes | One request per direct dependency. A package changelog IQ doesn't know, such as an internal one, is not a failure |
| `vulnerabilities` (OSV) | Yes | Known CVEs, in requests of up to 50 packages, then the details one advisory or package at a time |
| `epss` (api.first.org) | Yes | Exploit scores, in requests of up to 100 CVEs |
| `versions` | No | The documents `packages` already fetched, so it has no outcome of its own |
| `project`, `solver` | No | No external source |

With `--cutoff-date` or `--no-stability`, a scan asks for no maintenance verdicts. The `maintenance`
step doesn't run, and the scan is not degraded. With `--cutoff-date`, `status` says so in one line.

```{note}
OSS IQ combines statuses in two ways, on purpose:

- **Within one source**, a mix of success and failure is `partial`. One failed request out of four
  does not mean the source was unreachable. The exception is `rate_limited`, which always wins,
  because the quota applies to every later request too.
- **Across all sources**, the report takes the worst status, so one failed source marks the whole
  report. From worst to least, the order is `rate_limited`, `unreachable`, `partial`.
```

## What breaks when each source degrades

A degraded source does not produce errors. It produces *quieter* output:

| Degraded | Direct effect | The recommendation you get |
|---|---|---|
| **OSV** (`vulnerabilities`) | Missing CVEs, or none at all | Nothing moves for a CVE that OSS IQ never saw. `Check for the Fix` does not appear, and triage cannot reach `patch` or `evict`. The `security` and `deprecation` tiers [refuse to answer](../reference/update-rules.md#incomplete-security-data) unless you pass `--allow-partial` |
| **EPSS** (`epss`) | CVEs without a score | The strategy treats an unscored CVE as exploitable and moves **more** packages than usual. Triage finds no exploit signal and falls back to `retain` or `refactor`. The two disagree on purpose. `security` and `deprecation` refuse here too |
| **changelog IQ** (`repositories`) | No source level, archived flag, last push, description or topics for the affected packages | OSS IQ has less evidence that a package is deprecated, so `--update-strategy deprecation` can miss one. A `policy.source.minimum` rule does not apply to these packages |
| **changelog IQ** (`maintenance`) | No maintenance state or stability for the affected packages | Triage cannot reach `refactor` or `evict` for them. The state does not count toward an `end_of_life` motive, so `--update-strategy deprecation` relies on deprecation markers alone |
| **Registry** (`packages`) | No record, CVE check or recommendation for a package the registry did not return | The package stays at its installed version. OSS IQ names it under *Ignored Dependencies* with the cause, and in a warning. `security` does not refuse over it. If no package comes back, or a registry [refuses your login](../private-registries/how-it-works.md), the scan stops with an error |
| **Registry**, installed version not listed | The package loads, but the registry's metadata lacks its installed release | A warning says the registry may have blocked or removed the release. The package keeps its CVEs and gets a recommendation as usual |

## Where degradation is visible

| Surface | What it shows |
|---|---|
| Console, during the scan | A degraded step ends in `⚠` or `✗`, never in `✓`. Some modes [draw less, or nothing](../reference/reports.md#progress-display) |
| Console, after the scan | A [warning on stderr](../reference/reports.md#partial-data-warning): one line, or each step and its cause with `--verbose`. It prints with `--silent` too, and when a scan stops partway |
| `--format agent`, MCP | `data_completeness` in the payload, with `overall`, `sources[]` and `api_budgets[]`. Each degraded source lists its `failures`. Nothing goes to stderr |
| `export` | `metadata.data_completeness`, with the same fields. `api_budgets[]` needs `--full` |
| HTML report | An **Incomplete data** banner, which names each degraded source and lists the scan's other warnings |
| Exit code | Non-zero when `status`, `upgrade plan` or `export` refuses to answer (MCP: a titled error). Every other tier exits 0. `html` never refuses: it exits 0 at every tier and relies on its banner |

Each entry in `failures` counts the requests or names that failed for one `reason`:

| Reason | Meaning |
|---|---|
| `not_found` | The source has no such package or repository, or hides it from you |
| `rate_limited` | The source's quota ran out |
| `unavailable` | Timeouts, connection errors or server errors, even after retries |
| `unauthorized` | A `401`: the source doesn't accept the login. `export` reports it as `rejected`, because the released schemas don't list `unauthorized` |
| `rejected` | Any other `4xx`, such as a `403` for a package you can't read |
| `empty_response` | The source answered with no usable data |
| `aborted` | OSS IQ never sent the request, because the run was cut short |
| `unknown` | The answer arrived, but OSS IQ could not read it |

```{note}
These surfaces do not say it equally well. The agent format, MCP and `export` carry the status
*inside* the document, so a consumer gets the caveat with the result. The console warning and the
HTML banner sit beside the result, where a reader can scroll past them. If you automate on top of
OSS IQ, read `data_completeness` rather than trusting that someone saw the banner.
```

## The governing rule

> **Unknown is not zero.**

Triage and the strategy both follow it, in opposite directions, and both are correct:

- **Triage is conservative about accusing.** It never marks a package for refactoring when OSS IQ
  could not measure the repository. Unknown is not unstable.
- **The strategy is conservative about writing.** A CVE with no EPSS score counts as exploitable.
  Absent evidence must not read as absent risk when the output is a change to your manifest.

The difference is the consequence of being wrong. Triage produces advice a human reads. The strategy
produces a version a tool writes.
