---
title: Repository stability
description: "How OSS IQ judges whether a package is still maintained and whether a CVE is being exploited, and how the two meet in one triage verdict."
---

# Repository stability

Part of [Explanation](index.md).

**A dependency can fail two ways, so OSS IQ asks two questions and never averages the answers into one
score.**

| Signal | Metric | Measured by | Question | Action |
|---|---|---|---|---|
| Tactical | EPSS | FIRST | Is a known CVE being exploited right now? | Patch or bump |
| Strategic | Maintenance state | changelog IQ | Will this project still be maintained? | Refactor or replace |

The answers meet in one place only: the [triage matrix](#the-triage-matrix). It turns the pair into one
recommended action: `retain`, `patch`, `refactor` or `evict`.

## Why they stay separate

EPSS (Exploit Prediction Scoring System) scores published CVEs only. A package with no CVE has an
*undefined* EPSS, not a zero. An abandoned package isn't safe because nobody filed an advisory against it.

The units don't mix either. EPSS is the probability of an exploit in the next 30 days. A maintenance state
says how much capacity the upstream project has left. One number made from both hides both.

## Where the verdict comes from

**[changelog IQ](https://changelogiq.dev/) measures every verdict, and OSS IQ only reads it.** changelog IQ
is a separate service, like OSV. It reads a package's source repository and serves the result to every
scan. OSS IQ calls no source host itself, so there is no token and no login.

OSS IQ asks `api.changelogiq.dev` for two things:

- **Repository facts, for every dependency**, direct and transitive. They say whether the repository is
  archived, when its last push was, its license, and how its default branch is protected. The repository
  can be on any host.
- **A maintenance verdict, for each direct dependency**, from the
  [`getMaintenance`](https://changelogiq.dev/docs#/default/getMaintenance) endpoint. It holds the state and
  its probabilities, the observations behind them, the stability numbers and the deprecation signals. OSS
  IQ uses the verdict as it arrives.

What that means for your scan:

- **Transitive dependencies have no verdict.** Their maintenance state is `null`, and triage never marks
  them for refactoring. OSS IQ still shows their registry and repository deprecation markers.
- **A verdict is up to 7 days old**, or older while the server measures the package again. OSS IQ caches
  verdicts for `--cache-ttl` hours, and repository facts for up to 30 minutes.
- **A verdict can rest on the release date alone.** changelog IQ reads repositories on GitHub only. For a
  package hosted elsewhere, or with no repository link in its registry, it has only the release date and
  the registry's deprecation markers. A last release more than two years old is then enough to read as
  `abandoned`. `maintenance_coverage` shows how much evidence a verdict had.
- **A missing answer stays missing.** The server can be down, or still measuring a package when the
  3-minute wait ends. That package stays unassessed, and the scan reports the step as degraded. To pick up
  what the server has measured since, run the scan again.

A scan with `--cutoff-date` reads repository facts as they are now, but no verdicts, because the server
holds only the current week.

**Privacy.** OSS IQ sends changelog IQ the name of every dependency in your graph, and your direct
dependencies' names again for their verdicts. `ossiq upgrade` also sends package names and versions, to
fetch changelogs. `ossiq check` and `ossiq add` send the name they are about to judge. changelog IQ has no
off switch. To keep a name from it, list the package in `registries.private-packages`: OSS IQ
[holds private names back](../reference/configuration.md#what-leaves-your-machine).

The next sections explain the theory behind a verdict. changelog IQ runs the model and calibrates it, so
the model can change without an OSS IQ release. The numbers on this page describe model version `0.1.15`.
Each `getMaintenance` answer names its own version in `model_version`.

## The maintenance-state model

changelog IQ computes one naive-Bayes posterior over four states, healthiest first:

`maintained` → `winding_down` → `abandoned` → `deprecated`

$$
P(S \mid o_1 \dots o_k) \;\propto\; P(S) \prod_{i=1}^{k} P(o_i \mid S)
$$

$P(S)$ is how common each state is. $P(o_i \mid S)$ is how likely a project in that state is to show the
observation $o_i$.

Five observations feed the model. It drops each one that it can't measure:

| Observation | Values | Source |
|---|---|---|
| `deprecation_strength` | weak / strong | [Deprecation evidence](#deprecation-evidence) |
| `has_stopped` | true / false | [Commit-gap estimator](#the-commit-gap-estimator) |
| `push_age` | fresh $<45$d / recent $<90$d / aging $<365$d / stale $<730$d / ancient | Days since the last push |
| `flow_trend` | improving / stable / declining | [Engagement-flow channel](#the-engagement-flow-channel) |
| `release_age` | current $<90$d / recent $<365$d / stale $<730$d / ancient | Days since the latest release |

The first four describe the *repository*, and `release_age` describes what reached *users*. A package can
be quiet on one clock and active on the other. It takes both to tell a finished library from a dying one.

A missing deprecation marker is not an observation. `deprecation_strength` reaches the model only when at
least one signal fires. The model scores a repository that nobody has flagged on its activity, and the
absence of a notice doesn't push it toward `maintained`.

### Three independence gates

Naive Bayes assumes that the observations are independent within each state. The activity observations
aren't, so three gates drop a correlated signal instead of counting it twice:

- **`deprecation_strength = strong`** drops every other observation. An archived repository with fresh CI
  commits is still deprecated.
- **`push_age = fresh`** drops `flow_trend`. A repository with a push in the last 45 days is active,
  whatever its issue backlog does. In a mature library, issue flow follows releases, so a decline isn't
  decay.
- **`push_age = fresh`** also drops `release_age`. The push already proves that someone works on the
  project, and a recent release says the same thing twice.

### What it reports

The "not maintained" risk is the combined probability of the last two states:

$$
P(\text{not maintained}) = P(\text{abandoned}) + P(\text{deprecated})
$$

At $0.5$ or more, OSS IQ's triage treats the package as not maintained.

$$
\texttt{maintenance_risk} = P(\text{not maintained})
\qquad
\texttt{maintenance_coverage} = \frac{\text{observations used}}{5}
$$

Coverage counts the observations that reached the model. A `strong` deprecation marker scores $0.2$,
because its gate drops the rest on purpose, not for lack of data. Both fields are `null` when the model had
nothing to observe.

## The commit-gap estimator

This channel supplies `has_stopped`. A stopped commit stream doesn't mark a project as abandoned by itself:
`push_age` and `deprecation_strength` do most to separate `abandoned` from `winding_down`.

The channel samples the **last 100 commits** and measures the gaps between them. That is a fixed number of
events over a random length of time. In a memoryless process, such gaps are exponentially distributed, and
their coefficient of variation is $1$ at *any* rate. So

$$
\texttt{gap_cv} = \frac{\sigma(g)}{\bar{g}}, \qquad g_i = t_{i+1} - t_i
$$

doesn't depend on volume: a busy repository and a quiet one with the same rhythm score alike. Read
$\texttt{gap_cv} > 1$ as bursty, $\approx 1$ as memoryless, and $< 1$ as more regular than chance.
The server reports it only from 20 gaps up, the same floor that the dormancy test uses.

```{warning}
`gap_cv` is a **diagnostic, not a model input.** Release cadence distorts it. A low-churn library that
commits in bursts around releases looks the same as a decaying one.
```

### The dormancy test

Let $d$ be the days since the most recent sampled commit, over $n$ historical gaps $g_1 \dots g_n$:

$$
\texttt{silence_p} = \hat{S}(d) =
\begin{cases}
\dfrac{\left|\{\, i : g_i > d \,\}\right|}{n} & n \ge 20 \\[1.4em]
e^{-d / \bar{g}} & n < 20
\end{cases}
$$

$$
\texttt{has_stopped} \iff \texttt{silence_p} < 0.05 \;\wedge\; d \ge 90\ \text{days}
$$

With 20 gaps or more, $\hat{S}(d)$ is the share of past gaps that were longer than the current silence. The
test counts them directly because real gaps vary more than a fitted exponential predicts. With fewer gaps
there is too little history to count, so the exponential stands in.

Both conditions matter:

- **The p-value clears calm but active repositories.** When a package's typical gap is 60 days, a silence
  of 90 days is unremarkable *for it*.
- **The 90-day floor clears ordinary lulls**, such as a busy repository's long weekend or a quiet library's
  month or two without a commit.

The comparison is with the repository's own history, not with a fixed calendar window. A finished library
that gets a commit every few months has long gaps in its history, so another long gap isn't unusual *for
it*. The test fires only when the silence outgrows that history.

Even then, the flag is one observation among five. In December 2026, `benjaminp/six` had been silent for
306 days ($\texttt{silence_p} \approx 0.01$), so `has_stopped` was true. The model still read it as
`winding_down`, with a risk of 0.17. Its last push was under a year old, and its issues and pull requests
were still moving.

### Sampling

The server reads the repository's last 100 commits, newest first. Before it computes the gaps, it drops
commits by bots: `dependabot`, `renovate`, `pre-commit-ci`, `github-actions` and any `*[bot]` account. A
weekly dependabot commit otherwise gives a dead repository a perfectly regular rhythm. Timestamps use the
committer date, because author dates survive a rebase and are sometimes in the future.

## The engagement-flow channel

This channel supplies `flow_trend`, from the repository's issues and pull requests on GitHub. It covers 180
days in six buckets of 30 days. Issues and pull requests share one ratio per bucket $b$:

$$
r_b = \frac{\text{issues closed}_b + \text{PRs closed}_b}{\max(\min(\text{opened}_b,\; 2\tilde{o}),\, 1)}
$$

The numerator counts items *finished* in that bucket, whenever they were opened, so slow items count too. A
pull request counts when it **closes**, merged or not, because a rejected pull request is also a response
from the maintainer. Read $r_b > 1$ as a shrinking backlog, $\approx 1$ as keeping pace, and $\to 0$ as
falling behind.

Two corrections keep the ratio from inverting. Both need the whole series, not a single bucket:

- **A cap on the denominator**, at twice $\tilde{o}$, the median `opened` across measured buckets. Without
  the cap, a *burst of incoming work* drives $r_b$ toward zero and looks like a maintainer going silent.
  One contributor who files a dozen pull requests in two weeks is enough, and a bot filter can't catch a
  human. With the cap, a burst lowers the ratio but can't fake a collapse. A median under one item
  sets no cap.
- **A minimum volume.** A bucket with fewer than three items is unmeasured, not $0.0$. One issue opened and
  none closed says no more than an empty bucket. It must not weigh as much as a bucket of thirty items.

`flow_trend` is the direction of the least-squares slope $\hat{\beta}$ of $r_b$ against the bucket index,
with one override for a sharp recent drop:

$$
\texttt{flow_trend} =
\begin{cases}
\texttt{declining} & \operatorname{mean}(r_{n-1}, r_n) < 0.6 \cdot \operatorname{median}(r_1 \dots r_{n-2}) \\
\texttt{declining} & \hat{\beta} \le -0.03 \\
\texttt{improving} & \hat{\beta} \ge +0.03 \\
\texttt{stable} & \text{otherwise}
\end{cases}
$$

The override exists because a shallow slope hides work that stopped only recently. Unmeasured
buckets leave the fit but keep their index, so a run of quiet months stretches the fit instead of
collapsing it. With fewer than three measured buckets, `flow_trend` is `null`.

Like `has_stopped`, the trend compares a repository with its own recent history. A project that has always
closed 30% of its issues is stable. One that closed 90% and now closes 10% is declining.

The JSON export carries the raw buckets in `engagement_buckets`, so you can fit the trend yourself. Each row
is `[issues_opened, issues_closed, prs_opened, prs_closed]`, oldest first.

## Deprecation evidence

Eight markers reduce to one strength, `weak` or `strong`. changelog IQ collects all eight when it measures
a verdict. For a package without a verdict, OSS IQ reads the registry and repository markers itself. The
README banner and the pinned-issue notice come only with a verdict.

| Signal | Source | Strong on its own |
|---|---|---|
| `archived` | The repository is archived or read-only | ✅ |
| `registry_deprecated` | npm deprecated the `latest` release, PyPI marked the project `deprecated` or `archived` ([PEP 792](https://peps.python.org/pep-0792/)), or every PyPI release is yanked | ✅ |
| `inactive_classifier` | PyPI trove `Development Status :: 7 - Inactive` | ✅ |
| `topic_tagged` | Repository topic `deprecated` / `unmaintained` / `abandoned` / `obsolete` / `eol` | |
| `description_marked` | deprecation phrase in the repo description or registry summary | |
| `readme_marked` | deprecation banner in the first screenful of the README | |
| `pinned_notice` | a pinned issue titled like a migration / end-of-life notice | |
| `successor_named` | a replacement package named in metadata, a deprecation message, or the README | |

Any one hard marker makes the evidence `strong`, and so do any two signals. Exactly one soft signal makes
it `weak`. A `strong` marker is close to certain, so it becomes the only observation the model sees (see
[Three independence gates](#three-independence-gates)).

## Unknown is not zero

| Situation | `maintenance_state` | Meaning |
|---|---|---|
| No verdict: a transitive dependency, a private package, no answer from changelog IQ, `--no-stability` or `--cutoff-date` | `null` | Not assessed |
| A verdict from changelog IQ | a state | Assessed on what the server measured |

OSS IQ **never** marks an unassessed package for refactoring. The package keeps the action that its CVEs
call for, so it can reach `patch` but never `evict` or `refactor`.

## The triage matrix

| Exploit signal | Repository | Action | Why |
|---|---|---|---|
| EPSS $\ge 0.10$ | not maintained | `evict` | Exploited, and no upstream fix is coming. Replace it. |
| EPSS $\ge 0.10$ | maintained or unassessed | `patch` | Exploited, but a fix can ship. Bump it. |
| EPSS $< 0.10$ | not maintained | `refactor` | No exploit pressure, but real maintenance debt. Schedule it. |
| otherwise | | `retain` | No significant exploit or maintenance signal. |

"Not maintained" means $P(\text{abandoned}) + P(\text{deprecated}) \ge 0.5$ from the model, not a calendar
rule.

A CVE that scores under $0.005$, a 0.5% chance of exploitation, doesn't count toward the exploit signal. The
agent format reports how many there were as `suppressed_cves`. A `retain` with suppressed CVEs also says so
in its reason: "N CVE(s) scored below EPSS 0.005".

```{note}
The action is **advisory** and changes no exit code. You see it in `ossiq info`, the HTML report, the JSON
export (`dependency_health_action`) and the agent and MCP output (`dependency_health`). To gate a build on
it, write your own check over the `ossiq export` JSON. *Mistaking advice for a gate* in
[What the recommendation catalogue risks](../recommendations/catalogue.md#what-the-recommendation-catalogue-risks)
says why.
```

## Reading the output

`ossiq status` reports counts, never one score, because maintenance doesn't add up across a dependency tree:

```text
Unmaintained deps: 1 (1 deprecated) of 22 assessed  |  Unassessed: 88
```

Transitive dependencies have no verdict, so they count as unassessed.

The unmaintained count uses the *most probable* state, `abandoned` or `deprecated`. Triage asks a softer
question: is $P(\text{not maintained}) \ge 0.5$? Take a package at 40% `winding_down`, 35% `abandoned` and
25% `deprecated`. Triage says `refactor`, but the package isn't in the unmaintained count.

For the numbers behind one verdict, run `ossiq info <package>`.
[Health Metrics](../reference/reports.md#health-metrics) explains each row. The JSON export carries the same
numbers, some of them only with `--full`: see
[Security and maintenance fields](../reference/export-and-agent-format.md#security-and-maintenance-fields).

**A field is `null` when nothing could measure it. That means "unknown", never "no risk".** The exception is
`deprecation_signals`, which is an empty list when OSS IQ found no marker.

`--no-stability` (or `OSSIQ_STABILITY=false`) skips the verdicts. Repository facts still load.
