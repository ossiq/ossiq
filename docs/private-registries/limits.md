---
title: What OSS IQ doesn't support with private registries
description: "Package managers, config options, login methods and index features OSS IQ doesn't follow when it scans against a private registry, what it does instead, and what you can do."
---

# What OSS IQ doesn't support with private registries

OSS IQ follows the registry settings of npm, pnpm, uv and pip, but not every option they have. This
page lists what it doesn't follow, what it does instead, and what you can do. Part of
[Private registries](index.md).

```{warning}
Rows marked **default registry** send package names to the default registry: `registry.npmjs.org`
or `pypi.org`, unless your config or an `OSSIQ_*` variable names another. OSS IQ can't see the
setting your package manager reads there, so it can't stop the scan. For such a project, set
`OSSIQ_NPM_REGISTRY_URL`, `OSSIQ_NPM_SCOPED_REGISTRIES` or `OSSIQ_PYPI_SIMPLE_URL` to your registry.
```

A registry setting that OSS IQ reads but can't ask stops the scan with "Unusable Registry URL". That
happens to a `file://` index and to a URL that names an unset variable.

(limits-package-managers)=
## Package managers and project files

| Not supported | What OSS IQ does instead | What you can do |
|---|---|---|
| Yarn: `yarn.lock` and `.yarnrc.yml`, including `npmRegistryServer` and `npmScopes` | **Default registry.** Reads the project as an npm project, from `package.json` and the `.npmrc` files | Put the registry and its login in `.npmrc`, which Yarn 1 reads too |
| Poetry: `[tool.poetry.source]` and `poetry.lock` | **Default registry.** A project with a `[project]` table is scanned as a plain `pyproject.toml` project, against pip's index. A project that declares its dependencies only under `[tool.poetry]` isn't scanned | Export it to `pylock.toml`, which records each package's index |
| Registry settings in `pnpm-workspace.yaml` | **Default registry.** Reads them from the `.npmrc` files only | Put them in `.npmrc` |
| Index options in a file that `requirements.txt` includes with `-r` or `-c` | **Default registry.** Reads index options from the scanned `requirements.txt` alone | Put `--index-url` and `--extra-index-url` in that file, or in `PIP_INDEX_URL` and `PIP_EXTRA_INDEX_URL` |
| `pip.conf` files when `pip` isn't on your `PATH` | **Default registry.** Reads `PIP_INDEX_URL` and `PIP_EXTRA_INDEX_URL` alone | Set those variables, or run the scan where `pip` is installed |
| A `[tool.uv.sources]` entry given as a list, one per environment marker | Uses the first entry's index for every platform | Give the package one index |

(limits-index-options)=
## Index and registry options

| Not supported | What OSS IQ does instead | What you can do |
|---|---|---|
| pip's choice of the best version across all indexes | Asks the extra indexes first and takes the first index that lists the package, as uv does. pip might install a newer version of the same name from another index | Pin the package to its index with a uv `explicit` index, or use one index that proxies the others |
| uv `index-strategy = "unsafe-best-match"` or `"unsafe-first-match"` | Uses uv's default, `first-index` | Rely on the default, which is also what protects you from dependency confusion |
| pip `--find-links` and `--no-index`; uv `find-links`, `no-index` and `format = "flat"` indexes | **Default registry.** Ignores these options and asks the Simple API of the configured indexes. A `file://` index stops the scan with "Unusable Registry URL" | Serve the files from an index with a Simple API, such as pypiserver |
| uv `ignore-error-codes` and `authenticate` | Treats a `404` as "not here, ask the next index" and any other error as an answer | — |
| `.npmrc` `proxy`, `https-proxy`, `noproxy`, `ca`, `cafile` and `strict-ssl`; pip `proxy`, `cert` and `trusted-host`; uv `native-tls` and `SSL_CERT_FILE` | Connects through the proxy in `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`, and trusts the CA bundle in `REQUESTS_CA_BUNDLE` or `CURL_CA_BUNDLE`. Without those, it trusts the public CAs that ship with it | Set those environment variables for the scan |

(limits-logins)=
## Logins

| Not supported | What OSS IQ does instead | What you can do |
|---|---|---|
| A login of OSS IQ's own, such as a token variable per host | Sends only the login your package manager would send | Set the login where npm, uv or pip reads it. See [Log in from CI](use-cases.md#log-in-from-ci) |
| Client certificates (mutual TLS): `.npmrc` `certfile` and `keyfile`, pip `client-cert` | Connects without a client certificate, so a registry that requires one refuses the connection | — |
| A bare `_authToken` or `_auth` line in `.npmrc`, with no registry address | Ignores it, as npm 9 and later does | Prefix the line with the registry address: `//npm.example.com/:_authToken=...` |
| uv's native credential store, a preview feature that keeps logins in the system keyring | Reads the plaintext `credentials.toml` that `uv auth login` writes | Use the plaintext store, `UV_INDEX_<NAME>_*` variables or `~/.netrc` |
| The keyring for an index where uv or pip wouldn't ask it, and for pypi.org | Asks the `keyring` command only where uv or pip would | Set `keyring-provider` the way uv or pip needs it |

(limits-index-data)=
## What an index can't tell OSS IQ

| Not supported | What OSS IQ does instead | What you can do |
|---|---|---|
| Upload times from an index that answers only in HTML (PEP 503) | Shows the release's age as unknown. The cooldown doesn't hold it back. A uv `exclude-newer` or a pip `uploaded-prior-to` does | Use an index that serves the JSON Simple API (PEP 691) |
| Dependencies of a source distribution with no `.metadata` file, or of a wheel over 128 KiB on a host that ignores Range requests | Checks the release as if it had none, and warns "The index gave no dependencies for ..." | Check updates that move these releases by hand |
| Eggs, `.tar.bz2` source distributions and installers | Ignores those files | — |
| A version the registry lists but refuses to download, as some curation policies do for older blocked versions | Counts it as a candidate, and may recommend it | Have the registry remove blocked versions from the metadata it serves |

(limits-private-packages)=
## What a private package doesn't get

A private package's name stays off public services, so OSS IQ has no public data on it. Unless you
add the service to `registries.share-private-names-with`, a private package gets:

- no OSV advisories, and the report warns that a clean result means nothing;
- no repository facts, source level or maintenance verdict from changelog IQ;
- no changelog in `ossiq upgrade`;
- no download counts in `info` and `add`;
- no link to a public registry page.

`ossiq upgrade` treats every npm scope routed to its own registry as private, even when its packages
are public releases that `status` would clear. See [What leaves your machine](../reference/configuration.md#what-leaves-your-machine).

(limits-by-design)=
## Left out on purpose

| Not done | Why |
|---|---|
| Falling back to npmjs or pypi.org when your registry refuses, or can't be asked | It would send names that may be private to the public registry, and could read another publisher's package under the same name |
| Checking the public registry for a package with your private package's name (dependency confusion) | Asking would leak the names the check protects |
| Comparing your registry with the public one to show how far it lags | It would send every name to the public registry |
