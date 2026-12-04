---
title: Configuration
description: "Where OSS IQ reads its settings: global flags, OSSIQ_* environment variables and the config file, plus GitHub token precedence, storage and the hosts a scan calls."
---

# Configuration

OSS IQ reads settings from command-line flags, environment variables and a config file. Part of
the [reference](../reference.md).

| You have | Go to |
|---|---|
| A flag such as `--cooldown-period`, or an `OSSIQ_*` variable | [Settings](#settings) |
| A config file to write or find | [Config file](#config-file) |
| A supply-chain policy to commit with a project | [Project policy file](#project-policy-file) |
| A question about which GitHub token a scan uses | [Token precedence](#token-precedence) |
| A scan that asks for a login, or should not | [When a scan logs in](#when-a-scan-logs-in) |
| A firewall or proxy to configure | [Data sources](#data-sources) |
| A mirror or private registry to scan against | [Private registries and mirrors](#private-registries-and-mirrors) |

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
| `cache.sqlite3` | HTTP cache for registry and GitHub responses. A response fetched with a login is replayed only to that login. Move it with `--cache-destination`; skip it for one run with `--no-cache` |

The GitHub login is not in this directory; it lives in the [system secret store](#storage).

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
| `policy.source.minimum` | `version-controlled`, `protected-history`, `reviewed` | The weakest protection a direct dependency's GitHub repository may have on its default branch |
| `policy.exceptions` | A list | Waivers: packages and releases that a rule skips |
| `registries.private-packages` | A list of package names or globs, such as `@myorg/*` | Packages whose names OSS IQ keeps off public services. An npm scope routed to its own registry with `@scope:registry` is private without being listed, unless the registry [only mirrors public packages](npm-and-pnpm.md#scopes-that-mirror-the-public-registry). A listed name is always private. Write PyPI names as PyPI canonicalizes them: lowercase, with hyphens |
| `registries.share-private-names-with` | A list of `osv`, `changelog-iq`, `github`, `downloads` | Public services that may still receive the names of private packages. Empty by default |
| `upgrade.limit` | A whole number, `1` or more | Queue only this many steps in `ossiq upgrade start`. The `--limit` flag beats it |
| `upgrade.test-command` | A non-empty string | Shell command `ossiq upgrade` runs before the first step and after every install. It runs in your shell from the project directory. The `--test-command` flag beats it |
| `http.pool-size` | A whole number, `1` or more | Connections OSS IQ keeps open to each server. Used only when no flag, environment variable or config file sets the pool size |

A rule is off unless its block is present. Each entry under `policy.exceptions` takes these keys:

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
| `OSSIQ_GITHUB_TOKEN` | `--github-token`, `-T` | — | GitHub token, for CI and containers. See [GitHub token](#github-token) |
| `GITHUB_TOKEN` | — | — | Used when `OSSIQ_GITHUB_TOKEN` is unset |
| `OSSIQ_GITHUB_AUTH` | — | `auto` | `off` stops scans from offering a GitHub login |
| `OSSIQ_GITHUB_CLIENT_ID` | — | OSS IQ's app | Client ID of the GitHub OAuth app used for login. Set it only to log in through your own OAuth app, with device flow enabled |
| `OSSIQ_CACHE_DESTINATION` | `--cache-destination` | `~/.config/ossiq/cache.sqlite3` | HTTP cache file |
| `OSSIQ_CACHE_TTL` | `--cache-ttl` | `24` | Hours to keep cached responses of GitHub, EPSS and download counts. Every other response, such as a registry's or OSV's, is kept for at most 30 minutes, so a yank, an unpublish or a new advisory shows up within that time. After that OSS IQ asks the registry whether a package changed, and a registry that sends an `ETag` answers without the body |
| `OSSIQ_STABILITY_CACHE_TTL` | `--stability-cache-ttl` | `168` | Hours to keep GitHub stability data (commits, activity, README). Applies only when maintenance is measured on your machine |
| `OSSIQ_HTTP_POOL_SIZE` | `--http-pool-size` | `16` | Connections OSS IQ keeps open to each server it reads. The default covers the parallel requests of every source. With fewer, OSS IQ opens extra connections and closes them after each request. Beats the project's `http.pool-size` |
| `OSSIQ_CUTOFF_DATE` | `--cutoff-date`, `-C` | today | Hide versions published after this date (23:59:59 UTC), to reproduce a past state |
| `OSSIQ_COOLDOWN_PERIOD` | `--cooldown-period` | `7` | Days a new version must age before the solver recommends it. `0` turns the cooldown off. Beats the project's `policy.cooldown.days` |
| `OSSIQ_DISABLE_OSSIQ_API` | `--disable-ossiq-api` | off | Never call changelog IQ. Measure maintenance on your machine from GitHub, and show a registry link where `ossiq upgrade` would show a changelog. See [Where the verdict is measured](../explanation/repository-stability.md#where-the-verdict-is-measured) |
| `OSSIQ_STABILITY` | `--stability` / `--no-stability` | on | Measure upstream repository stability |
| `OSSIQ_STABILITY_RESPONSIVENESS` | `--stability-responsiveness` / `--no-stability-responsiveness` | on with a token | The GraphQL engagement-flow channel. Applies only when maintenance is measured on your machine |
| `OSSIQ_PROBE_RUNTIME` | `--probe-runtime` / `--no-probe-runtime` | on | Detect the installed Python, Node.js and npm or pnpm versions |
| `OSSIQ_NPM_REGISTRY_URL` | — | `https://registry.npmjs.org` | npm registry. See [Private registries and mirrors](#private-registries-and-mirrors) |
| `OSSIQ_NPM_SCOPED_REGISTRIES` | — | none | npm registry for each scope, as JSON: `{"@acme": "https://npm.pkg.github.com"}`. See [Scoped registries](npm-and-pnpm.md#scoped-registries) |
| `OSSIQ_PYPI_JSON_URL` | — | `https://pypi.org/pypi` | PyPI JSON API |
| `OSSIQ_PYPI_SIMPLE_URL` | — | `https://pypi.org/simple` | PyPI Simple API |
| `OSSIQ_OSV_API_URL` | — | `https://api.osv.dev/v1` | OSV API |
| `OSSIQ_EPSS_API_URL` | — | `https://api.first.org/data/v1/epss` | EPSS API |
| `OSSIQ_GITHUB_API_URL` | — | `https://api.github.com` | GitHub API. The login still uses github.com |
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

## GitHub token

A scan with a GitHub token can make 5,000 GitHub API requests an hour; without one, 60. To log
in, see [`auth`](commands.md#auth) and [Log in to GitHub](../how-to/github-login.md).

### Token precedence

Scans use the first token found, in this order:

1. The global `--github-token` (`-T`) flag. Avoid it: a token on the command line shows up in
   shell history and process listings.
2. The `OSSIQ_GITHUB_TOKEN` environment variable.
3. The `GITHUB_TOKEN` environment variable.
4. The stored GitHub login.
5. `OSSIQ_GITHUB_TOKEN` in the [config file](#config-file). The file is plaintext, so prefer the
   login.

A token from the flag or the environment never touches the secret store. `ossiq auth status` shows
which source won.

### When a scan logs in

A scan that finds no token starts the login itself and shows the code on stderr. With a terminal
it waits for approval; without one it exits with status 75. Only scanning commands log in:
`status`, `html`, `export`, `info`, `add`, `update-context`, `plan` and `apply`.

A scan skips the login, and runs at 60 requests an hour, when:

- `OSSIQ_GITHUB_AUTH` is `off`, in the environment or the config file;
- the `CI` environment variable is set to anything but `0` or `false`;
- the machine has no usable secret store.

In the first two cases the scan ignores the stored login as well. The MCP server offers the login
once per session; after a cancelled or expired code, its scans run without a token.

### Storage

The login lives in the operating system's secret store, through the
[keyring](https://pypi.org/project/keyring/) library:

| Item | Value |
|---|---|
| Secret store | macOS Keychain, Windows Credential Manager, or Secret Service or KWallet on Linux |
| Service name | `dev.ossiq.github` |
| Entries | `oauth_tokens` (the login) and `device_pending` (a login waiting for approval) |
| Timeout | A call with no answer after 3 minutes, such as an unanswered dialog, marks the store unavailable for the rest of the run |

The pending entry holds GitHub's device code, which stays secret until the login is approved.

### Tokens

- **Scope:** none. The token can read public data only.
- **Lifetime:** the access token lasts 8 hours, and OSS IQ refreshes it before it expires. The
  refresh token lasts about 6 months. GitHub replaces both on every refresh.
- **Validation:** OSS IQ checks a stored token with one `GET /user` request, at most once every
  10 minutes per process. A revoked token is discarded, and the next scan offers a new login.
- **Never written or printed:** no token, and no device code, appears in config files, `mcp.json`,
  the HTTP cache, logs, `--verbose` output, exports or HTML reports.

## Data sources

A scan reads public data from these hosts. Allow them through a firewall or proxy, or point OSS IQ
at a mirror with the variable in the last column:

| Source | Host | Used for | Variable |
|---|---|---|---|
| [npm registry](https://www.npmjs.com/) | `registry.npmjs.org`, `api.npmjs.org` | Package metadata, version history and download counts for JavaScript packages | `OSSIQ_NPM_REGISTRY_URL`, `OSSIQ_NPM_DOWNLOADS_API_URL` |
| [PyPI](https://pypi.org/) | `pypi.org`, `pypistats.org` | Package metadata, version history, project status, per-file build attestations and download counts for Python packages | `OSSIQ_PYPI_JSON_URL`, `OSSIQ_PYPI_SIMPLE_URL`, `OSSIQ_PYPISTATS_API_URL` |
| [OSV](https://osv.dev/) | `api.osv.dev` | Known vulnerabilities (CVEs and security advisories) | `OSSIQ_OSV_API_URL` |
| [EPSS](https://www.first.org/epss/) | `api.first.org` | The probability that a CVE is exploited in the next 30 days | `OSSIQ_EPSS_API_URL` |
| [GitHub](https://github.com/) | `api.github.com` | Repository details, releases and how each direct dependency's default branch is protected. With `--disable-ossiq-api` or `--cutoff-date`, also commits, issue and pull request activity and READMEs | `OSSIQ_GITHUB_API_URL` |
| [changelog IQ](https://changelogiq.dev/) | `api.changelogiq.dev` | The maintenance verdict of each direct dependency on GitHub, and the changelog between two versions shown by `ossiq upgrade`. `--disable-ossiq-api` turns both off | `OSSIQ_CHANGELOGIQ_API_URL` |

When a source is unreachable, the scan still finishes and reports what is missing. See
[Partial data](../recommendations/partial-data.md).

### What leaves your machine

A scan sends package names to these sources. A private package's name goes only to the registry that
serves it, unless `registries.share-private-names-with` names the service:

| Source | What it receives | A private package's name |
|---|---|---|
| Your package registry | Each package name, to read its metadata | Sent: the registry is how OSS IQ reads the package. A private package routed to the default public registry reaches that registry too |
| [OSV](https://osv.dev/) | Package name and version | Withheld unless `osv` is shared. The package then shows no CVEs, and the report warns that they weren't checked |
| [EPSS](https://www.first.org/epss/) | CVE IDs only | Never sent: EPSS receives no package names |
| [GitHub](https://github.com/) | The repository each package's registry entry names | Withheld unless `github` is shared. The package reads "Private, not sent to GitHub" in the signal coverage panel |
| [changelog IQ](https://changelogiq.dev/) | Package name and version range | Withheld unless `changelog-iq` is shared. `ossiq upgrade` shows no changelog or link for the package |
| Download counts (`api.npmjs.org`, `pypistats.org`) | Package name, for `info` and `add` | Withheld unless `downloads` is shared |

A private package also gets no registry page link in the report, because the public registry has no page for it.

## Private registries and mirrors

A scan follows the registry your package manager installs from, so a project that uses a mirror gets
its data from that mirror. OSS IQ reads the registry from the project's own config:

| Package manager | OSS IQ reads |
|---|---|
| npm, pnpm | `registry` and `@scope:registry` from the `npm_config_registry` variable, then the project `.npmrc`, your user `.npmrc` and the global `npmrc`. See [Which registry OSS IQ asks](npm-and-pnpm.md#which-registry-oss-iq-asks) and [Scoped registries](npm-and-pnpm.md#scoped-registries) |
| uv | `UV_DEFAULT_INDEX`, then `UV_INDEX_URL`, then the `[[tool.uv.index]]` entry with `default = true`, then `index-url`, in the project's, your user's and the system's uv settings |
| pip | `index-url` from `pip config list`: `PIP_INDEX_URL`, then the `[install]` section of your config, then `[global]` |

A URL you set yourself wins. Set an `OSSIQ_*` variable from the [Settings](#settings) table, in the
environment or the config file, and it replaces what the project names for that source. The other
sources keep following the project.

PyPI has two endpoints, and an index names only one. OSS IQ takes the Simple API from the index URL.
When that URL ends in `/simple`, it also derives the JSON API: `https://mirror.example/simple` gives
`https://mirror.example/pypi`. For any other URL, such as `https://mirror.example/root/pypi/+simple/`,
OSS IQ changes neither PyPI setting. Set `OSSIQ_PYPI_SIMPLE_URL` and `OSSIQ_PYPI_JSON_URL` yourself.

npm and pnpm log in to the registry the way npm does, from the same `.npmrc` lines. See
[Logging in to the registry](npm-and-pnpm.md#logging-in-to-the-registry). OSS IQ asks PyPI indexes
without logging in. The scan keeps its own setting, which is the public registry unless you set one,
when:

- the URL isn't `http` or `https`, for example a `${VAR}` that isn't set;
- the URL is a PyPI index that holds credentials (`https://user:pass@host/`);
- the URL is a PyPI index that doesn't end in `/simple`.

`--debug` logs each registry OSS IQ skips and why.

A registry can still refuse a package it serves to others. OSS IQ leaves that package out of the
report and lists it under *Ignored Dependencies* with the cause: not found, or refused. When the
registry does not list the installed version of a package, the report warns that your registry
may have blocked or removed it. When the registry refuses every package, the scan stops with
"Registry Refused Access" and names the host. See [Partial data](../recommendations/partial-data.md).

These aren't supported:

- `--index-url` lines inside a `requirements.txt`;
- an index that serves only the Simple API, because OSS IQ reads package metadata from the PyPI JSON
  API.
