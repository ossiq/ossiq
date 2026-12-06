---
title: Private registries
description: "Scan a project that installs from Artifactory, Nexus, GitHub Packages, GitLab or another private registry or mirror: what OSS IQ follows, how it logs in, and what it doesn't support."
---

# Private registries

OSS IQ scans a project against the registry it installs from, so a project behind Artifactory,
Nexus, GitHub Packages or GitLab needs no extra setup. If `npm install`, `uv sync` or
`pip install` works, `ossiq status` reads the same registry with the same login.

Three rules hold for every package manager:

- **OSS IQ asks the registry your package manager installs from,** with the login it sends.
- **OSS IQ never falls back to npmjs or pypi.org.** A registry that refuses every request stops the
  scan, and so does a registry URL OSS IQ can't ask.
- **OSS IQ keeps private package names on your registry.** OSV, GitHub, changelog IQ and download
  counts receive them only if you allow it.

Coding agents get the same behavior: `ossiq mcp` and the agent skill read the same config.

## Supported at a glance

| | npm and pnpm | uv | pip (`requirements.txt`, `pyproject.toml`, `pylock.toml`) |
|---|---|---|---|
| Default registry | `registry` in `.npmrc` | The `default` index, `UV_DEFAULT_INDEX`, `UV_INDEX_URL` | `index-url` in pip's config or `PIP_INDEX_URL`; `-i` in `requirements.txt` |
| Packages from another registry | `@scope:registry` | `explicit` indexes with `[tool.uv.sources]`, extra indexes, `uv.lock` | `extra-index-url`; the `index` of each package in `pylock.toml` |
| Login | `_authToken`, `_auth`, or `username` and `_password` in `.npmrc` | URL userinfo, `UV_INDEX_<NAME>_*`, `~/.netrc`, `uv auth login`, keyring | URL userinfo, `~/.netrc`, keyring |
| Rules | [npm and pnpm registries](npm-registries.md) | [Python indexes](python-indexes.md) | [Python indexes](python-indexes.md) |

OSS IQ speaks the npm registry API and the PyPI Simple API, as JSON (PEP 691) or HTML (PEP 503). Its
tests run against Verdaccio, pypiserver and Nexus Repository Community Edition. They also cover
the URL layouts of Artifactory, GitLab and GitHub Packages. GitHub Packages has no PyPI registry.

## What isn't supported

These limits matter most. [What OSS IQ doesn't support](limits.md) lists every one, with what to do.

- **Yarn, Poetry and `pnpm-workspace.yaml` registry settings.** OSS IQ doesn't read them, so it asks
  the default registry. Set `OSSIQ_NPM_REGISTRY_URL` or `OSSIQ_PYPI_SIMPLE_URL` to yours.
- **pip's `--find-links` and `--no-index`, and uv's `find-links` and flat indexes.** OSS IQ reads
  only indexes with a Simple API.
- **Client certificates (mutual TLS)** and proxy or CA settings in `.npmrc` or pip's config. OSS IQ
  uses `HTTPS_PROXY` and `REQUESTS_CA_BUNDLE` from the environment instead.
- **Public data for private packages.** A private package gets no CVE check, GitHub signals or
  changelog unless you share its name with that service.
- **A single registry can't mark your own packages private.** On one company registry, OSS IQ treats
  every package as public until you list yours under `registries.private-packages`.

## Pages in this section

| Page | Read it when |
|---|---|
| [Scan a project that uses a private registry](use-cases.md) | You want a working scan for your setup, on your machine or in CI |
| [npm and pnpm registries](npm-registries.md) | You need the exact rules for `.npmrc`, scopes, logins and refusals |
| [Python indexes](python-indexes.md) | You need the exact rules for uv and pip indexes, logins and release data |
| [What OSS IQ doesn't support](limits.md) | You want to know what OSS IQ won't follow, before you rely on it |
| [How OSS IQ treats a private registry](how-it-works.md) | You want to know why there is no fallback, and how a name becomes private |

```{toctree}
:hidden:
:maxdepth: 1

use-cases
npm-registries
python-indexes
limits
how-it-works
```
