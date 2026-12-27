---
title: Configuration
description: "Where OSS IQ reads its settings: global flags, OSSIQ_* environment variables and the config file, plus the hosts a scan calls and what each one receives."
---

# Configuration

OSS IQ reads settings from command-line flags, environment variables and a config file. Part of
the [reference](../reference.md).

| You have | Go to |
|---|---|
| A flag such as `--cooldown-period`, or an `OSSIQ_*` variable | [Settings](#settings) |
| A config file to write or find | [Config file](#config-file) |
| A supply-chain policy to commit with a project | [Project policy file](#project-policy-file) |
| A firewall or proxy to configure | [Data sources](#data-sources) |
| A mirror or private registry to scan against | [Private registries](../private-registries/index.md) |

For each setting, the first source that sets it wins:

1. Command-line flags
2. Environment variables
3. The config file
4. Built-in defaults

The cooldown has one more source: a project's [policy file](#project-policy-file) sets it when none
of those does.

## Configuration directory

OSS IQ keeps its files in `~/.config/ossiq/`, or in `$XDG_CONFIG_HOME/ossiq/` when
`XDG_CONFIG_HOME` is set:

| File | Contents |
|---|---|
| `config` | Optional settings, one `OSSIQ_*=value` per line |
| `cache.sqlite3` | HTTP cache for registry and data-source responses. A response fetched with a login is replayed only to that login. Move it with `--cache-destination`; skip it for one run with `--no-cache` |

## Config file

The config file uses dotenv format: `KEY=value` lines and `#` comments. Any `OSSIQ_*` variable
from the [Settings](#settings) table can go in it:

```bash
# ~/.config/ossiq/config
OSSIQ_COOLDOWN_PERIOD=14
OSSIQ_CACHE_TTL=48
```

To read a different file, pass it before the command: `ossiq --config ./ossiq.conf status`. That
file then replaces the default one.

OSS IQ also reads `~/.ossiq/config`, where the file lived before. When both files set a key, the
one in the configuration directory wins.

## Project policy file

A project's `.ossiq.yaml` holds the supply-chain rules its team agrees on. Commit it next to the
manifest. [Set a supply-chain policy](../how-to/set-a-supply-chain-policy.md) walks through
writing one.

OSS IQ looks for the file in the project directory, then in each parent directory, and stops at
the first directory that holds a `.git`. An unknown key, a wrong value or a missing `version` stops
the command with an "Invalid policy file" message that names each entry.
The JSON Schema ships with OSS IQ as `ossiq/data/project_config_v1.schema.json`.

| Key | Values | Effect |
|---|---|---|
| `version` | `1` | Required. The schema version of the file |
| `policy.cooldown.days` | A whole number, `0` or more | Days a version must age before OSS IQ recommends it. Used only when no flag, environment variable or config file sets the cooldown |
| `policy.build.minimum` | `none`, `provenance`, `trusted-publisher` | The weakest build evidence a version may carry |
| `policy.build.no-downgrade` | `true`, `false` | Refuse a version with less build evidence than an earlier version of its major line |
| `policy.source.minimum` | `version-controlled`, `protected-history`, `reviewed` | The weakest protection a direct dependency's source repository may have on its default branch, as [changelog IQ](#data-sources) read it. A repository it could not read is not a violation |
| `policy.exceptions` | A list | Waivers: packages and releases that a rule skips |
| `registries.private-packages` | A list of package names or globs, such as `@myorg/*` or `acme-*` | Packages whose names OSS IQ keeps off public services. A package routed to a registry or index of its own is private without being listed: an npm scope routed with `@scope:registry` (unless the registry [only mirrors public packages](../private-registries/npm-registries.md#scopes-that-mirror-the-public-registry)), a PyPI package [pinned to an index](../private-registries/python-indexes.md#indexes-beside-the-default-one), and one an extra index serves. A listed name is always private. Write PyPI names as PyPI canonicalizes them: lowercase, with hyphens |
| `registries.public-packages` | A list of package names or globs, such as `torch*` | Routed packages that are public, such as ones an index mirrors from pypi.org. OSS IQ treats them as it treats any public package. A name that `registries.private-packages` lists stays private |
| `registries.share-private-names-with` | A list of `osv`, `changelog-iq`, `downloads` | Public services that may still receive the names of private packages. Empty by default. `github` is accepted and ignored: a scan sends it nothing |
| `upgrade.limit` | A whole number, `1` or more | Queue only this many steps in `ossiq upgrade start` and `ossiq upgrade all`. The `--limit` flag beats it |
| `upgrade.test-command` | A non-empty string | Shell command `ossiq upgrade` runs before the first step and after every install. It runs with `/bin/sh` on macOS and Linux, from the project directory. The `--test-command` flag beats it |
| `upgrade.raise-caps-to` | `version`, `line` or `major` | Where a declared range ends once a step has widened it: at the version picked, at the end of that version's line, or before the next major. The default is `version` on pip and `line` everywhere else. The `--raise-caps-to` flag beats it. [How a step is written](../recommendations/the-cycle.md#how-a-step-is-written) shows each one |
| `upgrade.holds` | A list of `package` and `reason` | Packages every `upgrade plan`, `upgrade start` and `upgrade all` leaves where they are. `ossiq upgrade skip --hold` [adds one](../how-to/upgrade-step-by-step.md#hold-a-package-out-of-later-runs); delete the entry to release it. Reports still show the newer version of a held package, and [say that it is held](reports.md#whats-next-labels) |
| `gate.block`, `gate.warn` | A list of `deprecated`, `abandoned`, `winding-down`, `lookalike`, `single-version`, `single-maintainer`, `cooldown` | Which signals stop `ossiq check` and `ossiq add` and which only warn. See [Tune the install gate](../how-to/set-a-supply-chain-policy.md#tune-the-install-gate) |
| `gate.allow`, `gate.deny` | A list of package names or globs | Names the gate waves through despite their health signals, or always blocks. `gate.allow` never lifts malware, a quarantine or a name the registry does not have |
| `http.pool-size` | A whole number, `1` or more | Connections OSS IQ keeps open to each server. Used only when no flag, environment variable or config file sets the pool size |

A build or source rule is off until you set it. Each entry under `policy.exceptions` takes these keys:

| Key | Required | Values |
|---|---|---|
| `package` | yes | A registry name, or a glob such as `@myorg/*` |
| `reason` | yes | Text |
| `versions` | no | A list of exact versions, quoted. Without it, every version |
| `rules` | no | A list of `cooldown`, `build`, `source`. Without it, all three |
| `expires` | no | `YYYY-MM-DD`, the last day the exception holds |

## Settings

Every setting has a global flag, an environment variable, or both. Global flags go before the
command, for example `ossiq --cutoff-date 2025-01-01 --cooldown-period 14 status`. Supply-chain
rules are not settings: they belong to the project, in its [policy file](#project-policy-file). A
value a setting can't take stops the command with an "Invalid Configuration" message that names
the variable.

| Variable | Flag | Default | Effect |
|---|---|---|---|
| `OSSIQ_CACHE_DESTINATION` | `--cache-destination` | `~/.config/ossiq/cache.sqlite3` | HTTP cache file |
| `OSSIQ_CACHE_TTL` | `--cache-ttl` | `24` | Hours to keep cached responses of EPSS, download counts and changelog IQ maintenance verdicts. Every other response, such as a registry's or OSV's, is kept for at most 30 minutes, so a yank, an unpublish or a new advisory shows up within that time. After that OSS IQ asks the registry whether a package changed, and a registry that sends an `ETag` answers without the body |
| `OSSIQ_HTTP_POOL_SIZE` | `--http-pool-size` | `16` | Connections OSS IQ keeps open to each server it reads. The default covers the parallel requests of every source. With fewer, OSS IQ opens extra connections and closes them after each request. Beats the project's `http.pool-size` |
| `OSSIQ_CUTOFF_DATE` | `--cutoff-date`, `-C` | today | Hide versions published after this date (23:59:59 UTC), to reproduce a past state |
| `OSSIQ_COOLDOWN_PERIOD` | `--cooldown-period` | `7` | Days a new version must age before the solver recommends it. `0` turns the cooldown off. Beats the project's `policy.cooldown.days` |
| `OSSIQ_STABILITY` | `--stability` / `--no-stability` | on | Show the repository stability and maintenance state of direct dependencies, as changelog IQ measured them |
| `OSSIQ_PROBE_RUNTIME` | `--probe-runtime` / `--no-probe-runtime` | on | Detect the installed Python, Node.js and npm or pnpm versions |
| `OSSIQ_NPM_REGISTRY_URL` | — | `https://registry.npmjs.org` | npm registry. See [Which registry OSS IQ asks](../private-registries/npm-registries.md#which-registry-oss-iq-asks) |
| `OSSIQ_NPM_SCOPED_REGISTRIES` | — | none | npm registry for each scope, as JSON: `{"@acme": "https://npm.pkg.github.com"}`. See [Scoped registries](../private-registries/npm-registries.md#scoped-registries) |
| `OSSIQ_PYPI_JSON_URL` | — | Derived from `OSSIQ_PYPI_SIMPLE_URL`: `<prefix>/pypi` for `<prefix>/simple`, none otherwise | PyPI JSON API of the default index. See [Where release data comes from](../private-registries/python-indexes.md#where-release-data-comes-from) |
| `OSSIQ_PYPI_SIMPLE_URL` | — | `https://pypi.org/simple` | PyPI Simple API of the default index. See [Which index OSS IQ asks](../private-registries/python-indexes.md#which-index-oss-iq-asks) |
| `OSSIQ_PYPI_PACKAGE_INDEXES` | — | none | PyPI Simple API for each package pinned to an index, as JSON: `{"acme-lib": "https://pkgs.example/acme/simple"}`. See [Indexes beside the default one](../private-registries/python-indexes.md#indexes-beside-the-default-one) |
| `OSSIQ_PYPI_EXTRA_INDEX_URLS` | — | none | PyPI Simple APIs asked for every package before the default one, in order, as JSON: `["https://pkgs.example/acme/simple"]` |
| `OSSIQ_OSV_API_URL` | — | `https://api.osv.dev/v1` | OSV API |
| `OSSIQ_EPSS_API_URL` | — | `https://api.first.org/data/v1/epss` | EPSS API |
| `OSSIQ_CHANGELOGIQ_API_URL` | — | `https://api.changelogiq.dev` | changelog IQ API |
| `OSSIQ_PYPISTATS_API_URL` | — | `https://pypistats.org/api` | pypistats API |
| `OSSIQ_NPM_DOWNLOADS_API_URL` | — | `https://api.npmjs.org/downloads` | npm download counts API |
| — | `--engine ENGINE=VERSION` | — | State the runtime the project runs on, for example `--engine node=20.11.0` (repeatable). Replaces the probe for that engine |
| — | `--config PATH` | `~/.config/ossiq/config` | Read this config file in place of the default one |
| — | `--no-cache` | off | Skip the HTTP cache for this run |
| — | `--traceback` | off | Print a full traceback on error, in place of the error message |
| `OSSIQ_SILENT` | `--silent` | off | Show one spinner line in place of the step list while a scan runs. `ossiq upgrade` always runs this way unless you pass `--show-progress`. See [Scan progress and warnings](reports.md#scan-progress-and-warnings) |
| `OSSIQ_VERBOSE` | `--verbose`, `-v` | off | Print the settings in use, draw no progress, and print the full [partial-data warning](reports.md#partial-data-warning) |
| `OSSIQ_DEBUG` | `--debug`, `-d` | off | Debug logging |

## Data sources

A scan reads public data from these hosts, and from no other. It never calls GitHub or another
source host, and needs no login or token. Allow them through a firewall or proxy, or point OSS IQ at a
mirror with the variable in the last column:

| Source | Host | Used for | Variable |
|---|---|---|---|
| [npm registry](https://www.npmjs.com/) | `registry.npmjs.org`, `api.npmjs.org` | Package metadata, version history and download counts for JavaScript packages | `OSSIQ_NPM_REGISTRY_URL`, `OSSIQ_NPM_DOWNLOADS_API_URL` |
| [PyPI](https://pypi.org/) | `pypi.org`, `pypistats.org` | Package metadata, version history, project status, per-file build attestations and download counts for Python packages | `OSSIQ_PYPI_JSON_URL`, `OSSIQ_PYPI_SIMPLE_URL`, `OSSIQ_PYPISTATS_API_URL` |
| [OSV](https://osv.dev/) | `api.osv.dev` | Known vulnerabilities (CVEs and security advisories) | `OSSIQ_OSV_API_URL` |
| [EPSS](https://www.first.org/epss/) | `api.first.org` | The probability that a CVE is exploited in the next 30 days | `OSSIQ_EPSS_API_URL` |
| [changelog IQ](https://changelogiq.dev/) | `api.changelogiq.dev` | What each package's source repository says about it, for every dependency (archived flag, last push, license and default-branch protection); the maintenance verdict of each direct dependency; the changelog between two versions shown by `ossiq upgrade`; and the popular packages that the name `ossiq check` or `ossiq add` is about to install looks like | `OSSIQ_CHANGELOGIQ_API_URL` |

When a source is unreachable, the scan still finishes and reports what is missing. See
[Partial data](../recommendations/partial-data.md).

### What leaves your machine

A scan sends package names to these sources. A private package's name goes only to the registry that
serves it, unless `registries.share-private-names-with` names the service:

| Source | What it receives | A private package's name |
|---|---|---|
| Your package registry | Each package name, to read its metadata | Sent: the registry is how OSS IQ reads the package. A private package routed to the default public registry reaches that registry too. With an extra PyPI index, every name not pinned to an index is asked there before the default one, as uv asks it |
| [OSV](https://osv.dev/) | Package name and version | Withheld unless `osv` is shared. The package then shows no CVEs, and the report warns that they weren't checked |
| [EPSS](https://www.first.org/epss/) | CVE IDs only | Never sent: EPSS receives no package names |
| [changelog IQ](https://changelogiq.dev/) | The name of every dependency, direct and transitive; for a changelog, also the version range | Withheld unless `changelog-iq` is shared. The package reads "Private, not sent to changelog IQ" in the signal coverage panel, and `ossiq upgrade` shows no changelog or link for it |
| Download counts (`api.npmjs.org`, `pypistats.org`) | Package name, for `info` and `add` | Withheld unless `downloads` is shared |

A private package also gets no registry page link in the report, because the public registry has no page for it.

## Private registries and mirrors

A scan follows the registry your package manager installs from, with the login it sends, and never
falls back to the public registry. The rules for each package manager, setups for common registries
and CI, and what isn't supported are in [Private registries](../private-registries/index.md).
