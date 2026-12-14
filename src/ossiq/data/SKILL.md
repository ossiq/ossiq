---
name: ossiq-dependency-check
description: >-
  Check open-source dependency health with OSS IQ before adding a new dependency
  or updating existing ones. Use whenever you are about to add a package to a
  project (pip/uv/npm install, pnpm add, editing pyproject.toml / package.json) or bump
  dependency versions. Returns a per-package `next_action` (what to do next), a
  recommended version, known CVEs, and supply-chain warnings.
---

# OSS IQ dependency check

OSS IQ is a **local CLI tool** — it runs entirely on your machine and does not
send any project data to external services. All analysis is performed locally.

Run OSS IQ as `{{ossiq}}`, exactly as the commands below spell it; it works from any directory.

**GitHub rate limits:** Without a login, GitHub's API allows 60 req/hr; logged in it allows 5 000. If you hit rate limits, or OSS IQ prints a GitHub login code, log in with a one-time code. Never ask the user for a token or put one on a command line.

1. Run `{{ossiq}} auth login --no-wait`. It prints a URL and a code and exits with status 75, which means "waiting for approval", not failure.
2. Show the URL and code to the user exactly as printed, and wait until they say they approved it on GitHub.
3. Run `{{ossiq}} auth login --resume`. Exit 0 means logged in; 75 again means it is not approved yet. A code expires after about 15 minutes: go back to step 1 for a new one.

Through the MCP server, a tool result with `auth_status: PENDING_USER_ACTION` carries the same URL and code. Relay them, wait for the user, then call the same tool again. The login is kept in the system keyring (`{{ossiq}} auth status` shows it, `{{ossiq}} auth logout` removes it). Without a keyring, or in CI, set `OSSIQ_GITHUB_TOKEN` in the environment instead.

**Private registries:** OSS IQ scans against the registry the project installs from, with the login its package manager sends. "Registry Refused Access" means that login is missing or wrong: tell the user what the hint says, and don't retry or change their `.npmrc` or index settings. A warning that private packages are not checked against public advisories means OSS IQ never asked OSV about them, so never report those packages as free of CVEs.

OSS IQ scores dependency health: drift, CVEs, maintainer/bus-factor risk,
typosquat signals, and a solver-recommended version. Run it **before** you
change a project's dependencies and do what the `next_action` says.

Either call the CLI (below) or, if an MCP server named `ossiq` is connected, call
the equivalent tools `ossiq_evaluate_dependency` / `ossiq_evaluate_updates`. Prefer these (or
`--format agent`). If you need a file to hand over instead, `{{ossiq}} export` writes the standard
profile - every direct dependency, the transitives that need attention, decision fields only.
`{{ossiq}} export --full` adds every transitive, the dependency tree and raw upstream signals; it is for
dashboards and archives and several times larger, so don't feed it to an agent.

## Tell OSS IQ which runtime the project runs on

Recommendations depend on the runtime (which Node can `require()` an ESM-only package, which
Python a release supports). Don't let OSS IQ guess it:

- **MCP:** every tool **requires** `runtime`, keyed by the project's registry:
  `{"node": "22.12.0"}` for npm, `{"python": "3.11"}` for PyPI. Take the version from the same
  shell that runs the project's own tests: `node -v` next to `npm test`, `python --version` inside
  the project's environment. If you can't tell, pass `"unknown"`; OSS IQ then assumes no runtime
  beyond the project's declared floor. **Never guess a version.**
- **CLI:** OSS IQ probes the runtime on `PATH` by default. When that isn't the project's runtime
  (nvm, fnm, volta, a different venv), pass `--engine node=<version>` / `--engine python=<version>`.

The runtime you state is still held to the project's declared floor (`engines.node`,
`requires-python`). If it disagrees with a version pin the project keeps (`.nvmrc`,
`.node-version`, `.tool-versions`, `mise.toml`, `volta.node`, `.python-version`, `.venv`),
`runtime_context.runtime_mismatch` says so. Re-check which shell you read the version from.

## When adding a new dependency

Before introducing a package, run:

```bash
{{ossiq}} info <package> <project_path> --format agent
```

Example output:

```json
{
  "schema_version": 1,
  "operation": "add",
  "registry": "pypi",
  "package": "requests",
  "next_action": "install with caution",
  "recommended_version": "2.31.0",
  "latest_in_range": null,
  "latest_in_major": null,
  "reasons": ["recommend 2.31.0 rather than latest 2.32.0", "single maintainer — bus factor risk"],
  "cves": [],
  "warnings": ["SINGLE_MAINTAINER"]
}
```

`latest_in_range`/`latest_in_major` are only populated for a package already
installed in the project (not a prospective add) — see the version ladder below.

`next_action` for an add is `install`, `install with caution`, or `do not install`.

`do not install` includes a package its registry deprecated, archived or quarantined, and a
deprecated release requested by `version`. `reasons` quotes the registry's own note, which
usually names the replacement: look for that alternative instead of forcing the install.

A `POLICY_VIOLATION` in `warnings` also means `do not install`. The user set a supply-chain policy
in their OSS IQ config file, and the version being judged (the one requested by `version`, else
`recommended_version`) has less build or source evidence than it requires. `reasons` says which
rule. Don't add the package with `--force`; ask the user, since only they can relax the policy.

## When updating existing dependencies

Before bumping versions, run:

```bash
{{ossiq}} status <project_path> --format agent
```

By default this targets the `standard` tier of the update pyramid (plain drift, inside each
package's declared range). Pass `--update-strategy security` for the smallest diff that clears
known CVEs, or `latest`/`cutting-edge` to also widen constraints / admit prereleases — see
`{{ossiq}} status --help`. The MCP tool `ossiq_evaluate_updates` takes the same `update_strategy`
argument.

Example output:

```json
{
  "schema_version": 1,
  "operation": "update",
  "registry": "npm",
  "update_strategy": "standard",
  "next_action": "Check for the Fix",
  "updates": [
    {
      "package": "lodash",
      "next_action": "Check for the Fix",
      "from": "4.17.15",
      "to": "4.17.21",
      "latest_in_range": "4.17.15",
      "latest_in_major": "4.17.21",
      "reasons": ["CVE-2021-23337 (HIGH)", "recommend updating 4.17.15 -> 4.17.21"],
      "cves": [{"id": "CVE-2021-23337", "severity": "HIGH", "summary": "...", "epss": 0.2133, "fixed_in": ["4.17.21"]}],
      "transitive_impact": []
    },
    {
      "package": "pydantic",
      "next_action": "Constrained. Check newer version",
      "from": "1.10.13",
      "to": "1.10.26",
      "latest_in_range": "1.10.13",
      "latest_in_major": "1.10.26",
      "requires_constraint_widening": true,
      "reasons": [
        "declared range ==1.10.13 caps this below 2.13.5",
        "declared range ==1.10.13 must be widened to reach 1.10.26"
      ],
      "cves": [],
      "transitive_impact": []
    }
  ]
}
```

The top-level `next_action` is the most urgent one across the `updates` list, or
`no action needed` when no entry has an action due. Each entry's `next_action` is one of:

- **Check for the Fix** — a known CVE that `to` does not clear (or there is no `to`); check for a
  patched release. When the top-level `held_cve_fixes` names the package, the fix exists but the
  project's own release cutoff (uv `exclude-newer`, pnpm `minimumReleaseAge`, npm `min-release-age`) refuses it; read
  `held_cve_fixes` before you act.
- **Review provenance** — the installed version breaks the user's own supply-chain policy (for
  example it was published without the build attestation earlier versions had), or the policy ruled
  out every newer version. `policy_violations` lists the reasons. Don't bump past it; tell the
  user, since a version that lost its provenance may have been published by someone else.
- **Find alternative** — the package is gone, its registry deprecated, archived or quarantined it,
  or its upstream is abandoned/deprecated; migrate off it. A newer release of such a package does
  not help.
- **Consider alternative** — the upstream is winding down; plan a migration.
- **Check Release Notes** — a major version behind; review breaking changes before the bump.
- **Update Immediately** — a minor/patch behind, or a recommended version exists; bump it. An
  entry that also carries `requires_constraint_widening: true` reads this way when `apply` writes
  the wider range itself, after a confirmation.
- **Constrained. Check newer version** — a minor/patch behind, but the declared range
  (e.g. `~7.3.0`) admits no newer version, or the CVE fix in `to` needs it widened and `apply`
  would not widen it on its own; widening the range is the real next step.
- **Withheld by strategy** — a minor/patch behind, and the range admits a bump, but the run's
  `--update-strategy` tier admitted no motive to take it. Nothing is wrong with the package;
  `strategy_withheld_reason` names the lowest tier that would move it.

`latest_in_range` (newest version satisfying the declared constraint) and
`latest_in_major` (newest version sharing the installed major line) are always
present — equal to `from` when that step has nothing newer, never omitted.

`dependency_health` (when present) is **advice, not the action**. It answers "is this dependency
healthy long-term?" (`retain` / `patch` / `refactor` / `evict`, from exploit probability ×
upstream maintenance). `next_action` is what to do now. A `retain` next to a CVE doesn't mean
"don't update": `suppressed_cves` counts CVEs scored below the EPSS noise floor, and each CVE's
own `epss` is listed under `cves`.

Each CVE's `fixed_in` lists the releases that close it, one per fixed line (uuid's
GHSA-w5hq-g745-h8pq: `["11.1.1", "12.0.1", "13.0.1"]` - so 12.0.0 is still affected). If you pick
a target other than `to`, check it against `fixed_in`, or ask `update_context` for its verdict;
don't bisect the release history one version at a time.

`policy_violations` appears only when the installed version breaks the user's supply-chain policy.
An entry that carries it never reads `no action needed`.

`held_cve_fixes` (top level) lists CVE fixes that only the project's release cutoff keeps out, for
direct and transitive packages alike. Each item names the `package`, the `fix` release, the CVE IDs
it `fixes`, the `exception_setting` it writes and the `command` that exempts only that release.

**Ask the user before you run the command**: it lifts their own supply-chain control for that
release. Tell them the fix, the CVEs and the setting it writes. If they agree, run the command's
arguments with `{{ossiq}}` (the `command` starts with `ossiq`). Never edit `exclude-newer` or
`minimumReleaseAge` yourself.

`dependency_name` appears only when the manifest declares the package under a different key
than its registry name — npm aliases (`"uuid-v7": "npm:uuid@^7.0.0"`) are the only case today.
Two aliases of one package produce two entries sharing `"package"`, so `dependency_name` is what
tells you which declaration an entry answers for and which line to edit.

`unresolved_peers` appears (npm only) when the package declares a peer that nothing within its
reach can satisfy, so the package may fail to load. It appears whatever the entry's `next_action`
says, `no action needed` included. Each item gives the peer's `package` and `spec`, whether it is
`optional`, and `installed_elsewhere`: the versions installed out of reach, empty when the peer is
installed nowhere. When a copy that satisfies `spec` is installed elsewhere, the top-level
`peer_repairs` lists what `{{ossiq}} apply` adds to the manifest to fix it. Don't read
`no action needed` as clean for such a package: run `{{ossiq}} plan` to review the repair, then
`{{ossiq}} apply`.

### Module-system and API breaks

A recommended version is not always drop-in. Semver alone can't see an npm package going
ESM-only. For a CommonJS project (no `"type": "module"`), OSS IQ keeps `to` on the installed
module system:

- `security`, `deprecation` and `standard` never recommend an ESM-only release. When every newer
  release is ESM-only and the only reason to move is drift, `to` equals `from`, and
  `rejected_candidates`/`reasons` say `"<version> rejected: ESM-only from 5.0.0"`.
- `latest` and `cutting-edge` may recommend an ESM-only release, but only when the stated runtime
  can `require()` ESM (Node ≥ 20.19 / ≥ 22.12 / ≥ 23). The pick then carries `breaking_change`
  and `carries_known_break: true`.
- **Exception:** when a CVE (or end-of-life) has no fix left on the CommonJS line, the ESM-only
  fix is recommended at every tier, flagged the same way. Security beats build convenience.

```json
{
  "package": "chalk",
  "next_action": "Check Release Notes",
  "from": "4.0.0",
  "to": "4.1.2",
  "latest_in_major": "4.1.2",
  "latest_compatible_major": "6.0.0",
  "latest_preserving_module_system": "4.1.2",
  "module_system": "cjs",
  "recommended_module_system": "cjs",
  "breaking_change": null,
  "module_system_note": "ESM-only: require() on Node 22.12.0 returns the module namespace, so it works only if the package has named exports; a default-export-only package still breaks",
  "reasons": ["major version drift behind 6.0.0", "5.6.2 rejected: ESM-only from 5.0.0"]
}
```

- `latest_preserving_module_system` is the newest release your code can keep loading as it
  does today, whatever the runtime.
- `latest_compatible_major` is the newest release the stated runtime *might* load.
- `module_system_note` explains the gap between the two. `require()` of an ESM-only package
  returns its namespace, so `const { v4 } = require("uuid")` works on a capable Node, but
  `require("chalk").bold` does not, because chalk only has a default export.

Whenever `breaking_change` is non-null, don't treat `to` as safe to `require()` until the
project's own tests pass on it.

Pin to `recommended_version` (`to`) when it is set — it is the solver's safe
choice (avoids known-CVE and too-fresh versions) — **unless the entry also carries
`"requires_constraint_widening": true`**. That flag means `to` is only reachable by
widening the manifest's declared range first (`==1.10.13` admits nothing past
1.10.13, so `1.10.26` needs a wider specifier, not just a straight rewrite of the
pin). `latest` and `cutting-edge` write such picks after a confirmation prompt. At the other
tiers `{{ossiq}} update`/`{{ossiq}} apply` will not write one on their own — widen the
constraint by hand, then re-run the command — unless the entry also carries
`"widening_authorized": true`. That means a CVE or end-of-life motive carried the pick past
the tier, so they write it after the same prompt.

### Engine/runtime compatibility

`to` also routes around a package version whose declared runtime requirement (npm `engines.node`,
PyPI `requires-python`) conflicts with the runtime actually checked, the same way it routes around
a module-system break — `engine_requirement`/`engine_compatible`/`engine_context_source` report the
result for whichever version `to` ended up being:

```json
{
  "package": "some-pkg",
  "to": "1.1.0",
  "engine_requirement": {"node": ">=16.0.0"},
  "engine_compatible": true,
  "engine_context_source": "detected",
  "reasons": []
}
```

`engine_compatible` is checked against the **lower** of two versions per engine: the runtime (the
one you stated, or, on the CLI, the one probed on this machine) and the project's own manifest floor (`engines.node`/`requires-python`). The
floor counts even when a newer runtime is installed, because a release that outruns it breaks the
project's own users and will fail resolution — `uv` resolves every Python version in the declared
range, not just the one you are on. `engine_context_source` says which side is binding:
`"provided"` (the runtime you stated, for every engine), `"detected"` (the CLI probe, for every
engine), `"declared"` (the manifest floor, for at least one), or `"none"` — neither was available, and `engine_compatible` is `null` in that case, absence of
evidence rather than evidence of compatibility. When every reachable version conflicts, `to` still
lands on the newest one and `engine_compatible: false` names the concrete requirement and the
version it was checked against instead of leaving it a silent runtime failure.

## Before applying an update to a specific version

`to` above is OSS IQ's own recommendation. If you (or the user) want to go to a *different*
version — one `{{ossiq}} status`/`ossiq_evaluate_updates` didn't propose — check it first instead of
discovering a break via test failure:

```bash
{{ossiq}} update-context <package> <project_path> --to <version>
```

or, over MCP, `ossiq_update_context` with `{"package": ..., "target_version": ..., "runtime": ...}`. `target_version`
is optional and defaults to the recommended version, so the same call also works as "explain the
recommendation in detail" with no `--to` at all.

Example — asking about `chalk 6.0.0` on a CommonJS project that's currently on `4.1.2`:

```json
{
  "package": "chalk",
  "registry": "npm",
  "from_version": "4.1.2",
  "to_version": "6.0.0",
  "module_system": {"from": "cjs", "to": "esm-only", "project_declares_esm": false},
  "comparison": {
    "verdict": "breaking",
    "reasons": ["6.0.0 crosses a known break: ESM-only from 6.0.0"],
    "recommended_version": "4.1.2",
    "better_available": "4.1.2"
  },
  "breaking_change": "ESM-only from 6.0.0",
  "module_system_note": "ESM-only: won't load via require() on Node 20.11.0",
  "latest_compatible_major": "4.1.2",
  "engine": {
    "requirement": {"node": ">=20.19.0"},
    "context_version": "20.11.0",
    "context_source": "provided",
    "compatible": false
  },
  "package_manager": "npm",
  "package_manager_version": "10.2.4",
  "rejected_candidates": [{"version": "5.0.0", "reason": "ESM-only from 5.0.0"}]
}
```

**Read `comparison.verdict` first.** It holds the target up against OSS IQ's own recommendation:

- `recommended`: it *is* the recommendation.
- `suboptimal`: clean, but older than the recommendation.
- `breaking`, `vulnerable`, `deprecated`: the target has that problem. `reasons` lists every
  problem found.
- `beyond_recommendation`: clean, but past what OSS IQ recommends; check what held the
  recommendation back.

Any verdict other than `recommended` means take `better_available` unless you have a reason not
to. A diff with no `breaking_change` is **not** an approval on its own: a deprecated release older
than the recommendation has none.

This says: going to `6.0.0` hits the same ESM-only break as `5.0.0` (`module_system.to`), and
separately its `engines.node` requirement (`>=20.19.0`) is newer than what's actually installed
locally (`20.11.0`) — two independent reasons this specific version is risky, neither of which
`recommended_version` alone would have surfaced for an arbitrary target. `latest_compatible_major`
(`4.1.2`) is where `recommended_version` would fall back to instead. `rejected_candidates` lists
versions at or below the requested target that a normal scan already rejected along the way — use
it for "what else already failed on the path here", not as an exhaustive audit of every release.

For a package not yet installed, `from_version` is `null` and the payload otherwise has the same
shape — useful for previewing a brand-new dependency's own module-system/engine story before
adding it.

## Upgrading several packages, one step at a time

When the user wants to bring a project up to date and have you fix what each update breaks, don't
apply the whole plan at once. Step through it, so one failing package stops one step:

```bash
{{ossiq}} upgrade start <project_path> --format agent --test-command "<the project's test command>"
```

Every `upgrade` subcommand takes `--format agent` and prints one JSON document on stdout; npm,
uv and the test command write to stderr. Every agent document starts with `schema_version`; this
guide describes version `1`, so stop and tell the user if you read another. `start` runs the test command once first and refuses to
begin if it already fails, so a failure later always belongs to the step you just applied. Ask the
user to commit or stash first, so your code edits are easy to revert: `rollback` and `abort`
restore only the manifest and the lockfile, never code.

Read `step.packages` before you apply. Each package has `from`, `to`, `cves` (ids), `is_security`
(a CVE fix), `needs_ack` (it widens the declared range or carries a known break),
`requires_constraint_widening` (`to` lies outside the declared range), `crosses_major` and
`is_repair` (it adds a missing peer, and `to` is a range). A direct package also has
`breaking_change` (the module-system break the target carries, or `null`), `engine_compatible`
(`false` when the runtime the scan checked does not meet the target's engine requirement) and
`changelog`: `risk_level`, `breaking_change` and `migration_guides` to open when `crosses_major`
is `true`. `changelog.status` other than `ok` means the changelog was not available; read the
release notes yourself. `off` means changelog IQ is switched off (`--disable-ossiq-api`) and
`changelog.web_url` is the registry's release history: open it and read the changes between the
installed and target versions. When `changelog.breaking_change` is `true`, run
`{{ossiq}} upgrade changelog --format agent` for the breaking items by version
(`changelogs[].breaking`) and the whole text (`changelogs[].markdown`). The full entry of a
package, with its ladder, motives and health, is what `{{ossiq}} status --format agent` prints.

Then loop:

1. `{{ossiq}} upgrade apply --format agent` installs the step and runs the test command.
2. Exit status `0` and `step.status` `AWAITING_REVIEW`: run `{{ossiq}} upgrade continue --format agent`.
3. Exit status `3` means the step needs attention (`needs_attention` is `true`, and `message` says why).
   With `step.status` `AWAITING_REFACTOR` the tests failed: read `step.last_test.output_tail`, fix the
   project's code for the new version, and run `{{ossiq}} upgrade test --format agent` until it
   exits `0`, then `continue`. A message that the versions changed means a newer release appeared:
   read the new step and `apply` again.
4. If the fix is not worth it, `{{ossiq}} upgrade rollback --format agent` puts the step back to its
   preview, and `{{ossiq}} upgrade skip --reason "<why>" --format agent` leaves it out. Tell the
   user which packages you skipped and why.

`commands` in every response lists the subcommands that make sense next. `outcome` is
`IN_PROGRESS` while a step is open and `COMPLETED` once every step is kept or skipped; the session
is still open then, and `commands` is `finish` and `abort`. Run `finish` to keep the result, or
`abort` to restore the project files to where they were at `start`; either ends the session.
`NOTHING_TO_DO` means the plan is empty. Use `finish` to stop early too. Do not delete `.ossiq/`;
it holds the session.

To see the steps without starting a session, run `{{ossiq}} upgrade plan <project_path> --format agent`.
It prints `outcome` `PLANNED` and `steps`, each package with `is_security` (a CVE fix),
`needs_ack` (it widens the declared range or carries a known break) and `crosses_major`, and
changes nothing. `steps` is `null` in a response that is not asked for the queue; only `plan` and
`status` list it, and `session.pending` counts the steps left. Every `upgrade` response also
carries `held_cve_fixes`; ask the user before you run its `command`.
