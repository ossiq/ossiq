# Manual QA

Pre-release validation process for ossiq. One person, under 45 minutes.

## Structure

| File | Area | Cases |
|------|------|-------|
| [01-general.md](manual/01-general.md) | CLI basics, verbosity, ecosystem detection, helpers group | TC-G01–G08 |
| [02-console-scan.md](manual/02-console-scan.md) | `scan` + `package` commands, all package-state variations | TC-C01–C10 |
| [03-html-report.md](manual/03-html-report.md) | HTML scan output, dependency table, explorer | TC-H01–H05 |
| [04-solver.md](manual/04-solver.md) | HPDR solver correctness (solver always active) | TC-S01, TC-S03–S10 |
| [05-export.md](manual/05-export.md) | JSON export | TC-E01–E06 |
| [06-transitive-impacts.md](manual/06-transitive-impacts.md) | `--security`/`--full` flags, impact sub-rows, update command | TC-T01–T07 |
| [07-plan-apply-command.md](manual/07-plan-apply-command.md) | `upgrade plan` and `upgrade all` (and the deprecated `plan` and `apply`), `--pin-all`, `--rewrite-versions`, `--override`, `--ignore`, UV specifier rewrite, rollback of a failing step, pip sessions | TC-U01–U25 |
| [10-llm-integration.md](manual/10-llm-integration.md) | `install skills`, the MCP server, the agent JSON contract, the MCP login challenge | TC-L01–L10 |
| [12-private-registries.md](manual/12-private-registries.md) | Scans against Artifactory, GitHub Packages and GitLab.com: logins, refusals, private names, the CI snippets in the docs | TC-R01–R06 |
| [release-checklist.md](manual/release-checklist.md) | Abbreviated checklist for GitHub Issues | — |

## Release Process

1. Create a new GitHub Issue — paste the content of `release-checklist.md` as the body
2. Title it `Release QA — v[VERSION]`
3. Work through the checklist against the release branch
4. Link the issue in the release PR body
5. Close the issue when all items pass, then tag and merge

## Running the full suite

All commands run from the repo root:

```bash
# Unit tests first
uv run just qa

# Then work through each SOP file in order
```

## Update-Strategy Regression

### What it is and why it exists

`qa/update_strategies_regression.py` checks that each `--update-strategy` tier does what it
promises, on real registry data, through the real CLI:

| Tier | Promise checked |
|------|-----------------|
| `security` | Moves only packages with an exploitable CVE, by the smallest diff that clears it |
| `standard` | Moves on any drift, and `apply` writes nothing outside the declared constraint |
| `latest` | Widens constraints to reach the newest stable release, and `apply` writes the widening |
| `cutting-edge` | As `latest`, with prereleases admitted |

The projects live in `testdata/regression/update-strategies/<name>/`: a real manifest and lockfile
with deliberately old dependencies, plus an `expectations.toml` that records, per package and per
tier, what OSS IQ should recommend and why that package is in the fixture. Each project pins
`--cutoff-date`, so releases published later are invisible and the expected versions hold for
good. The script also pins the cooldown, passes an empty `--config`, `--no-stability` (this week's
maintenance state can't be frozen) and `--no-probe-runtime` (the manifest's `engines` /
`requires-python` floor decides), and strips every `OSSIQ_*` variable from the environment. That
leaves two things that can move a result: OSS IQ's code, and the advisory databases.

### Running it

```bash
just qa-strategies                                   # every fixture, every tier, apply included
just qa-strategies --fixture npm --tier security     # narrow it down while debugging
just qa-strategies --skip-apply                      # no npm/uv needed
just qa-strategies --fresh                           # --no-cache: live registry + advisory data
just qa-strategies --ossiq-cmd "uvx --from dist/ossiq-X.Y.Z-py3-none-any.whl ossiq"   # a built wheel
```

It needs network, and `npm` / `uv` on `PATH` unless you pass `--skip-apply`.
A full run takes about a minute with a warm cache.
For a release, run it with `--fresh` against the built artifact.

For every fixture and tier it runs `export`, `status --format agent` and `upgrade plan` (console and
`--format agent`) against a pristine copy, then `upgrade all --yes` against a throwaway copy, and checks:

- **Expectations**: each export verdict (recommended version, withheld, needs widening, escalated)
  matches `expectations.toml`.
- **Invariants** that hold for any project: `security` moves only on `exploitable_cve`; a withheld
  package has no target and isn't labelled "Update Immediately"; no tier recommends or applies a
  lower version than the tier below it; no prerelease below `cutting-edge`; no downgrade; the
  widening flag agrees with a reference range check (`packaging` for PEP 440, `univers` plus npm's
  prerelease rule).
- **Surfaces agree**: the moves of `upgrade plan`'s steps, its widening table, the agent JSON and the
  lockfile `upgrade all` left behind all match the export, and `export`/`status`/`upgrade plan` don't
  touch the project.

### Reading the result

The console ends with one matrix per fixture: the target per tier, `^` when it needs widening, `!`
when the selector escalated past the tier's reach, and the cell's worst status. Every non-passing
check is listed below the matrix.

| Status | Meaning | Fails the run |
|--------|---------|---------------|
| `PASS` | As expected | no |
| `FAIL` | A regression, or an expectation that needs updating | **yes** (exit 1) |
| `XFAIL` | A failure in a cell marked `known_issue` | no |
| `XPASS` | A `known_issue` cell no longer fails: remove the marker | no |
| `WARN` | Advisory IDs for an installed version changed since the expectations were written | no |

Exit status 2 means the run couldn't start: invalid `expectations.toml`, or `npm`/`uv` missing.

Logs go to `qa_logs/update_strategies/<timestamp>/`: `summary.log`, `report.json` (every
observation and check, for diffing two runs), and `<fixture>/<tier>/` with each command's
transcript plus the raw `export.json`.

**When something FAILs**, check for a WARN on the same package first. A new advisory against an
old release can legitimately change what `security` picks, and the summary calls that out. If
the advisories didn't change, it's the code. Either way, if the new behaviour is correct, update
`expectations.toml` (including `advisories`) in the same change.

### `expectations.toml`

```toml
ecosystem = "npm"            # npm | pypi
cutoff_date = "2024-12-20"   # --cutoff-date: releases after this are invisible
cooldown_period = 7          # --cooldown-period

# Why this package is in the fixture: the tier behaviour it exercises.
[packages.semver]
installed = "5.7.1"          # must match the lockfile
declared = "^5.7.1"          # must match the manifest
advisories = ["GHSA-c2qf-rxjj-qqgw"]   # CVE IDs export reports for `installed`
security = { recommended = "5.7.2" }
standard = { recommended = "5.7.2", known_issue = "why it currently fails" }
latest = { recommended = "7.6.3", widening = true }
cutting-edge = { recommended = "7.6.3", widening = true }
```

Each tier cell takes `recommended` (version string) or `withheld = true` (the tier admits no motive
for this package), plus `widening`, `escalation` (both default `false`) and an optional
`known_issue`. Unknown keys are an error, so a typo can't silently skip a check. Write the cell as
the behaviour *should* be. When it doesn't yet, add `known_issue` instead of recording the bug as
expected. `tests/test_update_strategies_regression.py` loads every fixture offline as part of
`just qa`, so a fixture edited without its expectations fails CI before anyone runs the
regression.

### Adding a package or a fixture

Prefer packages without dependencies of their own, so a difference between tiers comes from the
strategy alone. Pick a `cutoff_date` that makes the case you need visible. A prerelease must be
older than `cooldown_period` at the cutoff, or the cooldown holds it back.

To get a lockfile with old versions installed under a range: declare exact versions, lock, then
relax the manifest to the ranges you want and lock again. Both npm and uv keep a locked version
that still satisfies the new range:

```bash
npm install --package-lock-only --ignore-scripts   # package.json with exact versions
# edit package.json to ranges
npm install --package-lock-only --ignore-scripts

uv lock                                            # pyproject.toml with == pins
# edit pyproject.toml to ranges
uv lock
```

Don't use uv's `--exclude-newer` for this: it ends up in `uv.lock`, where OSS IQ treats it as a
release cutoff the installer enforces. Then run `just qa-strategies --fixture <name> --keep-workdirs`
and write the expectations from the matrix, after checking each value against the registry
yourself. The matrix shows what OSS IQ does, not what it should do.

---

## Automated Matrix

### What it is and why it exists

`just qa` runs against synthetic `testdata/` and can't catch what only the real CLI, the real
registries and the real package managers produce. `qa/smoke_matrix.py` is the regression engine for
that: it automates the cases from `qa/manual/` that don't need a browser or a person. It runs `ossiq` against tiny projects (one or two dependencies, locked at an old version) and
checks what it printed and what it left in the manifest, lockfile and export. It covers `status`,
`plan`, `apply`, `add`, `export`, and `ossiq upgrade` (console, `--interactive` and the
`--format agent` loop a coding agent runs) on npm, pnpm and uv, plus pip and pylock projects, which
the CLI can scan but cannot always change.

Every step is one throwaway Docker container (`qa/Dockerfile`: Node 22 with npm 11.20, pnpm, Python
3.12, uv, a pip 26 wheel, the [scenario services](#scenarios-private-registries-and-mock-services)
and ossiq from this checkout). The host only copies files and reads results, so `npm install`, `uv sync` and sdist
builds never run on your machine, and each case gets a fresh HOME, so nothing from `~/.claude` or
`~/.config/ossiq` leaks in.

```bash
just qa-matrix                                   # build the image, then run every case (about 4 minutes)
just qa-matrix --cases npm-security,uv-standard  # a few cases
just qa-matrix --cases 'pnpm-*,*-upgrade-*'      # patterns work too
just qa-matrix --dry-run                         # list the cases and their commands
just qa-matrix --parallel 1                      # if "database is locked" shows up in a log
```

Exit status: 0 when no case failed, 1 when one did, 2 when the run
couldn't start (invalid `cases.toml`, unknown case id, image not built).

### Why the assertions look the way they do

Registries move, so a case says how far a result must have got, not what it is today:

| Check | Example | Use for |
|-------|---------|---------|
| `at_least` / `below` | `locked = { semver = { at_least = "5.7.2", below = "6.0.0" } }` | anything a newer release can change |
| `equals` | `locked = { left-pad = { equals = "1.3.0" } }` | releases that cannot change: left-pad 1.3.0 is the last left-pad, uuid 3.4.0 the last 3.x, attrs 21.1.0 is yanked for good, or a version the step forces (`--override idna==3.7`) |
| `pinned` / `changed` | `declared = { idna = { equals = ">=3.0" } }` | what `apply` did to the manifest |

### What every step checks

Without being asked: the exit code (`rc`, default 0, or `"nonzero"`); no Python traceback (so a
project's own failing test must not print one: see `uv-upgrade/check.py`); `status`, `plan`, `export`,
`info` and the upgrade subcommands that only read (`start`, `status`, `test`, `continue`, `finish`,
`changelog`) leave the manifest, lockfile and `.ossiq.yaml` byte-identical; and after `apply`, `add`,
`upgrade apply`, `upgrade all`, `rollback`, `skip` or `abort` every direct dependency is locked at a version its
declared spec admits. For pnpm the lockfile is `pnpm-lock.yaml`; for pip, which has none, it is the
`.venv` the step installed into.
A step that doesn't run `ossiq` (`uv lock`, `npm ci`, `python -m venv`) is a setup step: it isn't held
to either of those. A case adds `stdout` / `stderr` / `output` text rules (`has`, `lacks`, `once`, `json`), `locked` and
`declared` version rules, an export to read (`report` + `packages`; a field can be dotted, such as
`"cutoff_held_fix.version"`), and `files` under the case
directory (`workspace/...`, `home/...`). A case stops at its first failing step.

### Projects (`qa/smoke/projects/`)

| Project | Declares | Why |
|---------|----------|-----|
| `npm-semver` | `semver ^5.7.1` (locked 5.7.1), dev `ms ^2.0.0` (2.0.0) | a CVE, a major to widen into, a dev dependency |
| `npm-deprecated` | `left-pad ^1.3.0`, `uuid ^3.4.0` | both deprecated; left-pad has no successor |
| `npm-transitive` | `debug ^2.6.9`, which brings `ms 2.0.0` | a transitive package to `--override` |
| `npm-lockstep` | `vue ^3.5.30` (3.5.30), with its exact-pinned `@vue/*` family | `@vue/server-renderer` peer-pins vue back; only vue owns its copy, so the old copy must not hold vue below the renderer's CVE fix |
| `npm-peer-pair` | dev `oxlint ^1.80.0` and `eslint-plugin-oxlint ^1.80.0` (both 1.80.0) | every plugin release peer-requires `oxlint ~<its own minor>`, so two direct packages that npm installs only together |
| `uv-ranges` | `idna>=3.0` (3.4), `urllib3~=1.26.5` (1.26.5) | a bare `>=` is lockfile-only, a `~=` is rewritten |
| `uv-sibling-cap` | `flake8~=6.0.0` (6.0.0), `pycodestyle>=2.10.0` (2.10.0) | flake8 6.0.0 needs `pycodestyle<2.11` and has no other release in its range, so pycodestyle 2.15 must not be recommended. It also needs `pyflakes<3.1`, which 3.0.1 ends for good: the override cases move that transitive package |
| `uv-groups` | `requests[socks]~=2.31.0 ; python_version >= '3.8'` (2.31.0), `idna>=3.4,<4` (3.4), `packaging~=23.1` (23.1); `[dependency-groups]` dev: `packaging~=23.0`, `six~=1.16.0` (1.16.0), `{include-group = "lint"}`; lint: `iniconfig~=1.1.1` (1.1.1) | groups are scanned as dev dependencies; a name in `[project]` and a group is rewritten in both, or `uv lock` refuses; an extra and a marker survive a rewrite; uv.lock's clause order (`>=3.4,<4`) is not "out of sync" |
| `uv-pinned` | `attrs==23.1.0` | `==` pins and `--rewrite-versions` |
| `uv-yanked` | `attrs==21.1.0` | a yanked release |
| `uv-no-lock` | `idna>=3.0`, no lockfile | a PEP 621 project before its first lock |
| `uv-extras` | `requests~=2.32.5` (2.32.5); extras `mkdocs-material~=9.7.1` (9.7.1), `idna~=3.4.0` (3.4) | `~=` ranges in extras; an extra whose newer releases need `requests` past its range |
| `uv-constrained` | `requests~=2.31.0` (2.31.0, brings `urllib3` 1.26.5), `packaging>=21.3` (21.3); `[tool.uv] constraint-dependencies` caps `urllib3<2`, `packaging<22`, `requests<2.33`, and `attrs<23` (not installed) | uv applies the caps to every lock, so no tier may recommend past one: a transitive cap that holds urllib3 on releases that all carry advisories (it stays put, and says why), a direct cap inside a looser range, a direct `~=` that has to widen under its cap, and an `add` under a cap |
| `pnpm-semver` | `semver ^5.7.1` (5.7.1), dev `ms ^2.0.0` (2.0.0) | the npm tier and flag cases on pnpm |
| `pnpm-transitive` | `debug ^2.6.9`, which brings `ms 2.0.0` | a transitive package to `--override` into `pnpm-workspace.yaml` |
| `pnpm-overridden` | `pnpm-semver` plus `overrides: semver: 5.7.1` in `pnpm-workspace.yaml` (recorded in the lockfile) | a user override the plan must hold back |
| `cvefix-uv`, `cvefix-npm`, `cvefix-pnpm`, `cvefix-pip` | `ossiq-fx-cvefix`, with the package manager's own cutoff and the registry in its own config (`pyproject.toml`, `.npmrc`, pip's environment). No lockfile: the case's first step locks | the [`cvefix` scenario](#scenarios-private-registries-and-mock-services) |
| `scoped-npm`, `scoped-pnpm` | `@acme/lib`, `@acme/secret` and `ossiq-fx-public`; `.npmrc` routes the `@acme` scope to the host `acme` and everything else to `verdaccio`, and names no token (the case adds it). No lockfile | the [`scoped` scenario](#scenarios-private-registries-and-mock-services) |
| `private-uv` | `pyproject.toml` with `acme-lib>=1.0.0` pinned to an explicit uv index named `acme`, and `ossiq-fx-open>=1.0.0` | a package pinned to a private index, with its `UV_INDEX_ACME_*` login |
| `private-pip` | `requirements.txt` with an `--extra-index-url` whose login is `${ACME_USER}:${ACME_PASSWORD}`, `acme-lib==1.0.0` and `ossiq-fx-open==1.0.0` | an extra index asked before the default one |
| `npm-prerelease` | `ossiq-fx-host ^1.0.0`, whose next release asks `ossiq-fx-env ^2.0.0-rc.2`, and `ossiq-fx-beta ^1.0.0`. No lockfile: the case's first step locks | the [`prerelease` scenario](#scenarios-private-registries-and-mock-services) |
| `pip-classic` | `requirements.txt` with `idna==3.4` | pip detection |
| `pip-pinned` | `requirements.txt` with `idna==3.4`, `urllib3==1.26.5` | pip scan, `add`, and `upgrade` into a venv |
| `pip-constrained` | `requirements.txt` with `-c constraints.txt` and `idna>=3.4`; `constraints.txt` caps `idna<3.8` | pip intersects a `-c` range with every requirement: the scan takes 3.7 as installed and recommends nothing past the cap |
| `uv-widen`, `npm-widen`, `pnpm-widen`, `pip-widen` | One package per kind of range that has to widen: a cap (`toml>=0.9,<0.10`), `<=`, `==2.3.*`, `1.x`, a hyphen range, a `\|\|` range, a `0.x` caret, a peer range, a `catalog:` entry, one that a peer range shares, `~=` beside `!=`, and a requirement in single quotes | what a step writes past a range. All but `sqlparse` (a CVE fixed past its cap) published their last release between 2016 and 2021, so a case names the exact range. OSS IQ counts most of them as abandoned, which lets every tier but `security` widen: use `--no-stability` to see drift alone |
| `npm-alias`, `pnpm-alias` | `is-number ^7.0.0` beside `is-number-v6: npm:is-number@^6.0.0`, and aliases of `object-assign` (`~4.0.1`) and `wrappy` (`^1.0.1`) | a step rewrites the range inside an alias, in range and past it, and leaves the plain copy alone |
| `npm-specs` | `mkdirp: legacy`, `is-number-v6: npm:is-number@^6.0.0`, `isarray >=9`, `sibling: workspace:*`, no lockfile | what the registry can resolve without a lockfile, and what it can't |
| `pylock` | `pyproject.toml` and `pylock.toml` with `idna>=3.0`, `urllib3~=1.26.5` | a project OSS IQ can scan but not change |
| `npm-upgrade`, `pnpm-upgrade` | `semver ^5.7.1` (CVE), `escape-string-regexp ^4.0.0`; `test.js` and `fix/test.js` | two upgrade steps: one that passes, one that breaks the test at the latest tier |
| `uv-upgrade` | `idna~=3.4` (CVE), `packaging~=21.3`; `[tool.uv] constraint-dependencies` caps `pyparsing<=3.3.3`, which packaging 21 brings; `check.py` and `fix/check.py` | the same two steps for uv; the cap keeps a new pyparsing release from adding a third |
| `mixed` | an npm and a uv project in one directory | `--registry-type` |
| `empty` | nothing | "Unable to identify Package Manager", and the `install` commands |

### Upgrade cases

`ossiq upgrade` is checked on `npm-upgrade`, `pnpm-upgrade` and `uv-upgrade`, which share one shape.
Their first dependency has a CVE, so it is always step 1 (CVEs queue first). The second has none and
stays put at the standard tier, but at `--update-strategy latest` it moves to a release that breaks
the project's test (`escape-string-regexp` 5 is ES-module only, `packaging` 22 dropped
`LegacyVersion`): that is step 2. The mended test is in `fix/`. A step first installs the project,
because `upgrade start` runs the test command before it changes anything.

The `*-upgrade-agent-loop` cases are the scripted stand-in for an LLM: they call each subcommand with
`--format agent`, check the JSON and the exit status (0, or 3 when the step needs attention), copy
`fix/` over the test with an `sh -c` step the way an agent would edit the code, and run `upgrade test`
until it passes. No model runs, so the cases are free and repeatable. A real agent session
(TC-L09) stays manual; the [skill policy cases](#skill-policy-cases) follow each skill's rules
against the real CLI with a scripted agent instead.

| Case | What it checks |
|------|----------------|
| `*-upgrade-happy` | A one-step session: start, apply, tests pass, continue, session gone |
| `*-upgrade-agent-loop` | The agent contract end to end, including `continue` and `finish` refusing on a failing step |
| `*-upgrade-rollback-skip` | A failing step rolled back, applied again, then skipped with a reason; the kept step stays |
| `*-upgrade-abort` | `abort` restores the manifest and lockfile after a kept step and a failing one |
| `npm-upgrade-rollback-retry` | A rollback npm could not finish runs again and puts back `package.json`, the lockfile and `node_modules` |
| `npm-upgrade-all-stopped-abort` | `upgrade all` stops at step 1 when npm cannot put it back, and `upgrade abort` then reinstalls what was there |
| `*-upgrade-interactive` | The menu drives a session from two keystrokes |
| `npm-upgrade-all`, `pnpm-upgrade-all`, `uv-upgrade-all` | `upgrade all --yes` keeps the step whose tests pass, rolls back and skips the one whose tests fail (exit 3), and leaves no session; the pnpm case reads the agent JSON |
| `npm-upgrade-all-clean` | A run that keeps every step exits 0, and `apply --yes` is the same command with the deprecation notice on stderr |
| `pip-upgrade-all` | `upgrade all --yes` on a pip project: the failing step is put back in the venv and in `requirements.txt`, the other is kept |
| `npm-override-cleanup`, `pnpm-override-cleanup` | `upgrade all` removes the OSS IQ override that holds nothing any more, keeps the one that does and the user's; a clean install and an install without a lockfile then give the same versions |
| `uv-override-moves` | A later update moves the `override-dependencies` entry OSS IQ wrote, so uv doesn't refuse it, and stops at the release the installed flake8 admits |
| `uv-user-override` | An `override-dependencies` entry the user wrote holds the update and is named in the plan; a range that admits the release lets it through, and the entry stays as written |
| `uv-constrained-upgrade` | A session queues no move past a `[tool.uv]` cap, so `upgrade apply` installs instead of being refused |
| `*-widen-latest`, `pnpm-widen-catalog`, `pip-widen` | A move past a range widens it in the style it was written in, and the package manager accepts the result |
| `*-widen-next` | A widened range doesn't freeze the package: the step installs exactly its pick, and the next release arrives at the standard tier with no manifest change |
| `uv-widen-security` | A CVE fix past a cap leaves a range, not a pin |
| `npm-widen-no-lock` | The ranges suggested without a lockfile are the ones `npm-widen-latest` writes |
| `pnpm-tag` | A package declared as `latest` stays put while another package's step installs. The plan and its agent JSON list the tag that becomes a pin |
| `npm-held` | A package under `upgrade.holds` stays although it has a CVE, `status` and the plan give the reason, and the other package still moves |
| `*-raise-caps-*` | `upgrade.raise-caps-to` in `.ossiq.yaml` beats the package manager's default, `--raise-caps-to` beats the file and lasts for the session, and the package manager accepts the result |
| `pip-widen-fresh` | A widened range in `requirements.txt` ends at the version picked: a new venv gets that version although a newer one is out, and a later run raises the range again |
| `npm-plan-ranges`, `uv-plan-ranges` | `upgrade plan` shows the range each `⚠` step writes, and `upgrade all` then writes that range |
| `npm-alias`, `pnpm-alias`, `npm-alias-override` | A step and `--override` install the new version under the alias and keep the alias |
| `npm-no-lock-specs` | A tag and an alias are read without a lockfile, and an entry no release answers is left out by name |
| `npm-peer-pair-upgrade` | A plugin and the host it peer-pins share one step, so `upgrade apply` installs instead of being refused |
| `npm-peer-pair-resync` | A session that queued the pair in two steps (edited into it, as an older plan left it) is re-synced: `apply` shows both again, installs both, and the emptied step is skipped |
| `upgrade-menu`, `upgrade-guards`, `upgrade-config`, `upgrade-scope`, `upgrade-no-tests`, `upgrade-nothing`, `upgrade-baseline-fails`, `upgrade-no-session`, `upgrade-corrupt`, `upgrade-changelog` | What does not depend on the package manager, on `npm-upgrade` |
| `pip-upgrade-happy` | A pip session: start queues both pins, `upgrade apply` installs the first into the venv, `abort` puts the venv and `requirements.txt` back |
| `pip-upgrade-to` | `--to` on a pip project: the plan's trial installs nothing, and the run moves only the package it aimed at |
| `pylock-scan` | A pylock project is scanned and exported, but `plan`, `apply`, `add` and `upgrade` refuse it, and no session is left behind |
| `npm-apply-fails`, `pnpm-apply-fails`, `uv-apply-fails` | When the package manager cannot install and cannot restore the environment, `apply` stops at step 1 with exit 3, and `upgrade abort` ends the session it left |
| `npm-declined`, `pnpm-declined`, `uv-declined`, `pip-declined` | `apply` without `--yes` and without a terminal stops before it scans and changes nothing |

To add a project, write the manifest with exact versions, lock it in the image, relax the versions
to the ranges you want and lock again (both npm and uv keep a locked version that still satisfies
the new range), then check each claim against the registry before writing it into a case:

```bash
docker run --rm -v "$PWD/qa/smoke/projects/NAME":/work -w /work ossiq-qa \
  sh -c 'npm install --package-lock-only --ignore-scripts'   # or: uv lock
```

If a case counts upgrade steps, cap the project's transitive packages (`uv-upgrade` does it with
`constraint-dependencies`): otherwise their next release adds a step once its cooldown is over.

Don't use uv's `--exclude-newer`: it ends up in `uv.lock`, where OSS IQ reads it as a release
cutoff. `tests/test_smoke_matrix.py` checks that every project's lockfile still satisfies its
manifest, and that every case in `cases.toml` is valid, as part of `just qa`.

### Skill policy cases

The skills (`skills/*/SKILL.md`) tell an agent which command to run from which field, enum value, exit
code or message of the last answer. `qa/skill_policy.py` is that agent with the model taken out: in the
image it is `ossiq-policy <skill>`. It runs the real `ossiq` in the project, reads every answer the way the
skill says to, and records a **violation** when the CLI stops answering what the skill promises: a field
gone, an exit code swapped, a message the skill matches on reworded, a next command the answer does not
list in `commands`. The `*-upgrade-agent-loop` cases replay a fixed list of commands; the policy picks each
command from the last answer, so it also fails when the CLI and the skill drift apart without either
changing its own tests. It is free and repeatable; `just skill-intent` is the one that asks a real model
and tests that the skill's *words* work.

```bash
just qa-matrix --cases 'skill-*'
```

A case is one `ossiq-policy` step (after any setup step) whose JSON report it checks:

| Flag | Meaning |
|---|---|
| `ossiq-add` `ossiq-status` `ossiq-security` `ossiq-upgrade` | the skill to follow |
| `--package SPEC` | ossiq-add: the package, as `name` or `name@range` |
| `--test-command CMD` | the project's tests, passed to `upgrade start` |
| `--to SPEC`, `--tier TIER` | ossiq-upgrade: aim at one package; the tier the engineer picked (asked for with `--to`, default `standard`) |
| `--answer TOPIC=ANSWER` | what the engineer says when asked: `install`, `exempt`, `tier`. A question with no answer ends the run as `asked`, the way an agent waits |
| `--fix DIR` | a directory copied over the project as the one code fix of a failing step |
| `--git-init` | make the project a git repository with one base commit, so `git status` is clean and each step can commit |

`outcome` is `done` (the skill reached its end: installed, reported, session finished, declined by the
engineer), `asked` (it stopped on a question for the engineer: a block, a held CVE fix, a blocked plan) or
`stopped` (an error it reported: an unreachable registry, incomplete advisory data, an unsatisfiable
`--to`). Next to it: `commands` (every command it ran), `asked`, `commits`, `moved`, `skipped`, `fixes`
and `violations`, which every case requires to be `[]`. Each command and its answer also go to the step's
log, so `<case>/NN.log` shows the whole conversation. A violation names the command and what is wrong:

```
`ossiq upgrade apply --format agent` answered without `step.last_test.output_tail`, which ossiq-security reads
`upgrade continue` is not in the `commands` of `ossiq upgrade apply --format agent`: ['test', 'rollback', ...]
ossiq-upgrade no longer says 'BLOCKED', which the policy acts on
```

**Change a skill, change the policy.** `READS` and `VALUES` in `skill_policy.py` list every path, enum
value and message prefix the policy acts on, as the skill words them. A run checks each against the
committed `skills/<name>/SKILL.md` (copied into the image) and reports what the skill no longer says, so
removing a rule from a skill fails the matrix until the policy stops relying on it. The policy never reads a
path it has not declared there.

| Case | What it checks |
|---|---|
| `skill-add-block`, `-not-found`, `-deny` | `check` says block (deprecated for good, no such name, `gate.deny`): the agent asks the engineer, never runs `add` or `--force`, and the manifest is untouched |
| `skill-add-allow` | `gate.allow` lifts every signal of `ms`: the agent installs with `add --yes --format agent` |
| `skill-add-warn-declined`, `-unanswered`, `-accepted` | A 100-year cooldown makes every release a warning: the agent asks first, and installs only on a yes |
| `skill-add-unreachable` | An unreachable registry is an error, not a verdict: the agent stops and installs nothing by any other means |
| `skill-status` | `status` and `upgrade plan`, and no file changes |
| `skill-security-npm`, `-uv` | The smallest CVE fix, applied, tested and committed as one step; the package with no CVE stays |
| `skill-security-partial` | Advisory data that does not arrive stops the plan; the agent never passes `--allow-partial` |
| `skill-upgrade-refactor-npm`, `-pnpm`, `-uv` | A step that breaks the tests: one fix, `upgrade test`, continue, and one `deps:` commit per step |
| `skill-upgrade-skip` | One fix attempt that does not help: `skip --reason`, the code put back, the step that passed kept |
| `skill-upgrade-to`, `-to-blocked`, `-to-unsatisfiable` | `--to`: the agent asks for the tier, plans, starts and commits; a downgrade is `BLOCKED` and ends in a question; a range no release satisfies is an error |
| `skill-held-fix-yes`, `-no` | A CVE fix the release cutoff holds back: the agent asks, and only a yes adds `--override <package>==<fix>` (on the `cvefix` scenario) |

The gating cases need a verdict that cannot move on the real registries: `left-pad` is deprecated for
good, a name nobody registered is not found, `gate.allow` lifts everything for `ms`, and a 100-year
cooldown makes `COOLDOWN_PERIOD` a warning whatever changelog IQ says about it. The matrix does not give the
scenario registries a deprecated or a quarantined package, so look-alike names, maintenance verdicts and
the cooldown refusing a release are covered by the unit tests only.

### Scenarios: private registries and mock services

A case with `scenario = "<name>"` runs against registries and data APIs that the matrix starts for it.
Real uv, pip, npm and pnpm then install files in circumstances that repeat exactly, such as a CVE
whose only fix is 3 days old, behind the package manager's 7-day cutoff. The scenario is
`qa/smoke/scenarios/<name>.toml`:

| Key | Holds |
|---|---|
| `[[packages]]` | `name`, `releases` (a `version`, an `age` such as `-3d`, and optional `dependencies` as npm ranges, which only the npm registry carries) and `downloads`. Each package exists on the npm registry and the PyPI index, under the same name; a scoped name (`@acme/lib`) exists on npm only. npm's `latest` tag is the newest stable release |
| `[[advisories]]` | `id`, `aliases` (the CVE ids), `packages`, `fixed` (every earlier release is affected) and `epss` |

Name every package `ossiq-fx-*`. No real registry has one, so a request that escaped the network
can't be answered by accident. The `@acme/*` packages of the `scoped` scenario and the `acme-*` ones of `private-pypi` are the exception: the run's network is what keeps them off the real registry. An age counts back from the start of the run. `run.json` records
that instant as `scenario_seeded_at`, because a cutoff is relative to the day the installer runs.

The matrix creates one Docker network per run with `--internal`, which has no route to the internet,
and starts two containers on it, three when a selected case names the `nexus` scenario:

| Name on the network | What it is |
|---|---|
| `verdaccio` and `acme` | The npm registry: Verdaccio 7.1.2 with no uplinks, over storage the host wrote, with each release published at its age. `acme` is the same server under a second host, so a scope routed there gets its own token. `@acme/*` needs a login, and `@acme/secret` needs alice (the cases register alice and bob through the registry's own API, so no token is committed) |
| `pypi` and `mocks` | One container running `qa/services/serve.py`. For `pypi`: PEP 691 index pages with upload times and PyPI's JSON API, over wheels that pypiserver serves. For `mocks`: OSV, EPSS, pypistats and npm download counts, and changelog IQ's bulk repository answer (`no_repository` for every name, with a 404 for its other routes) |
| `acme-pypi` | The same container, as a private index laid out the way GitLab's is: every request needs the login `ci` / `acme-pypi-pass`, the Simple page is HTML with no upload times, the wheels sit outside the index path and are read by Range request, and there is no JSON API. It holds the `acme-*` packages, which the public host has never heard of |
| `nexus` | Nexus Repository Community Edition 3.99.0, loaded through its REST API once it answers (about 20 s): `npm-all` and `pypi-all`, each a group of a `-private` hosted repository (`@acme/*`, `acme-*`) and a `-public-copy` one, behind npm's token realm with anonymous access off. alice reads everything; a content selector refuses bob `@acme/nexus-secret` with a 403. The setup accepts the Community Edition EULA in each run's container, which Nexus requires before any upload |

Each step of a scenario case joins that network. Its steps get the mock endpoints in `OSSIQ_*_API_URL` variables, and the
case keeps its own HTTP cache in its HOME instead of the shared `ossiq-qa-cache` volume. The registries are not passed in. OSS IQ finds
them where a user's project names them: `.npmrc` for npm and pnpm, `[[tool.uv.index]]` for uv and
`PIP_INDEX_URL` for pip. A call to any other host can't connect, so the scan reports that source as
missing, and the case's checks fail.

`mocks` also records each package name a client sends to a public service: OSV, pypistats, npm
download counts, changelog IQ and the `pypi` host. `GET http://mocks:8080/_received` returns
the names the calling container sent, one `service:name` per line, and forgets them. A step that
must not leak a name empties the list, scans, then fails when `grep acme` finds the name in it.

A project can't carry a lockfile: `uv.lock` records upload times, and every time here moves with the
run. The case's first step locks with the package manager inside the network. It pins the version it
wants, locks, relaxes the pin to the range the project declares and locks again, which keeps the
locked version. For pip it creates a venv, installs the pip 26 wheel from `/opt/wheels`, then
installs the version to start from.

The y/N prompt of `ossiq upgrade start` needs a terminal, which `docker run` with piped input can't
give. The cases run the `--override` command it prints, which is what a yes becomes.
`tests/commands/test_upgrade.py` covers the prompt itself.

The services of a run seed the scenarios of every selected case, merged, so two scenarios can't define one package or advisory. When the run ends,
the matrix saves each container's log as `service-verdaccio.log`, `service-services.log` and `service-nexus.log` next to
`summary.log`, with one line per request, and the seeded files are in `scenario/`. Both containers
and the network are then removed.

| Case | What it checks |
|---|---|
| `cvefix-uv`, `cvefix-pnpm`, `cvefix-npm` | `status` and `export` name the fix the cutoff refuses (`1.2.0`) and recommend `1.1.0`; `upgrade plan --format agent` lists it under `held_cve_fixes`; `upgrade start --override` and `upgrade apply` get the real package manager to install it. uv keeps `exclude-newer` and adds `exclude-newer-package`; pnpm adds `ossiq-fx-cvefix@1.2.0` to `minimumReleaseAgeExclude` next to the user's own entry; npm leaves `.npmrc` alone |
| `cvefix-pip` | pip has no exception, so no fix is held out; `apply --override` warns that the package manager will refuse, real pip does, and the venv stays at `1.0.0` |
| `npm-prerelease-range` | A release whose requirement only a release candidate satisfies (nuxt 4.7.1 and `unenv`) is recommended with no flag, and real npm installs it; a beta no range names is not offered |
| `npm-prerelease-flag` | `--allow-prerelease-package` offers the pre-releases of the package it names and no other; `--allow-prerelease` offers all |
| `uv-local-version`, `pip-local-version` | A range that widens for a build such as `2.0.0+cu118` ends at `2.0.0`, because only `==` may name a local version. uv and pip then read the manifest and install that build |
| `cvefix-lowepss-uv` | A CVE with an EPSS of 0.001 holds out no fix |
| `cvefix-nocutoff-uv`, `-pnpm`, `-npm` | With the cutoff off nothing is held, and `1.3.0` is recommended |
| `scoped-npm`, `scoped-pnpm` | A scope is asked at its own registry with its own token (npm reads it from the project `.npmrc`, pnpm from the user's, since it ignores a `${VAR}` credential in a project file). alice reads all three packages and the private ones are named as not checked against public advisories; bob is refused `@acme/secret` (a 403), which is left out of the report; an unset token or a wrong one stops the scan with "Registry Refused Access" and a hint naming the cause. No `@acme/*` name reaches a public service. All steps share one HTTP cache, so a response is never replayed to another login. npm also checks that a lockfile made against another host is named, that `--debug` never prints the token, and that an installed version the registry doesn't list is reported |
| `private-uv` | A package pinned to an explicit uv index is asked at `acme-pypi` with `UV_INDEX_ACME_USERNAME` and `_PASSWORD`, and named as not checked against public advisories. No login, a username without its password, or a wrong password stops the scan with "Registry Refused Access" and a hint naming the cause. `--debug` never prints the password, and `acme-lib` reaches no public service until `registries.public-packages` clears it; then OSV receives it |
| `nexus-npm` | One Nexus group serves every package, and `.ossiq.yaml` names `@acme/*` private. The token comes from Nexus's npm login. alice reads all three packages, no `@acme/*` name reaches a public service, bob's 403 on `@acme/nexus-secret` leaves it out, a missing or wrong token stops the scan, and `--debug` never prints the token |
| `nexus-uv` | Nexus's `pypi-all` group as uv's default index, with `UV_INDEX_NEXUS_*`. Nexus has no JSON API, so requirements come from `.metadata` files with no "gave no dependencies" line; no `acme-*` name reaches a public service, and a missing or wrong login stops the scan |
| `private-pip` | `--extra-index-url` in `requirements.txt`, with `${ACME_USER}` and `${ACME_PASSWORD}` in its login, is asked before the default index: `acme-lib` is served there and is private, `ossiq-fx-open` falls through to the public index. An unset variable or a wrong password stops the scan naming the cause, `--debug` never prints the password, and `acme-lib` reaches no public service |
| `private-pip-rollback` | A pip step whose tests fail is put back from the index `requirements.txt` names, with its login and `--trusted-host`; the default index does not have the package |

### Adding a case

Add a `[[cases]]` table to `qa/smoke/cases.toml` with an `id`, a `project`, a `why` and `covers` (the
SOP ids it automates). Add `scenario` to run on a [scenario](#scenarios-private-registries-and-mock-services). Unknown keys are an error, so a typo can't silently skip a check. Write the
expectation as the behaviour *should* be; when it isn't yet, add `known_issue = "GH-NNN: ..."`: the
case reports XFAIL instead of failing, and XPASS once it passes so the marker can go.

### Reading the result

```
qa_logs/smoke/<UTC timestamp>/
  summary.log     one line per case; the failing checks are indented under it
  run.json        git sha, dirty flag, image id, ossiq version, every case's status and problems
  <case>/
    workspace/    the project as the last step left it (node_modules and .venv are removed)
    home/         the container's HOME: .claude/, .copilot/, ...
    01.log, ...   one transcript per step: the docker command, exit code, stdout, stderr
```

| Status | Meaning | Fails the run |
|--------|---------|---------------|
| `PASS` | every step passed | no |
| `FAIL` | a check failed: read the indented lines, then `<case>/NN.log` | **yes** |
| `XFAIL` | a case marked `known_issue` still fails | no |
| `XPASS` | a case marked `known_issue` passes: remove the marker | no |

When something fails, re-run that case alone, then replay its command by hand from the transcript's
`CMD:` line. The image holds a snapshot of the checkout, so rebuild it (`just qa-build`) after
changing `src/`.

### Still manual

Not automatable here: everything in a browser (TC-H02, H03, H07-H13), a live agent (TC-L09: the
`*-upgrade-agent-loop` cases replay the contract and the `skill-*` cases follow the skills with a
scripted agent, but no model runs; `just skill-intent` asks one), hosted registries (TC-R01 to R06; the `scoped-*`,
`private-*` and `nexus-*` cases check the same rules against Verdaccio, Nexus and a GitLab-style mock), the published npm package (TC-L12), constraint widening
that needs a major release that doesn't exist yet (TC-C11), a release appearing between two upgrade
commands (`npm-peer-pair-resync` reaches the same "versions to install changed since the preview"
refusal by editing the session instead), the `w` key
of the upgrade menu (it opens a browser), and the repo-root runs of TC-T04 to T06 (the security tier
is covered by the tier cases).

### Known failures

No case is marked `known_issue`. The pnpm `add` cases check less than they could.
`pnpm add ms@2.1.3` saves `2.1.3` where `npm install ms@2.1.3` saves `^2.1.3`. OSS IQ keeps what
the package manager wrote, so the pnpm cases check that the package was written and locked, not its
range.
