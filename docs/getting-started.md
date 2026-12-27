---
title: Install OSS IQ and scan an npm, pnpm, uv or pip project
description: "Install OSS IQ, scan your project, and read which packages to keep, update or replace, in your terminal or through your coding agent."
---

# Get started

OSS IQ scans the packages your project depends on and tells you which to keep, update or replace.
Use it in your terminal or through your coding agent.

```mermaid
flowchart LR
    P[Your project] --> S[ossiq status]
    S --> K[Keep]
    S --> U[Update]
    S --> R[Replace]
```

## Install OSS IQ

Run OSS IQ without installing it, from PyPI or from npm:

```bash
uvx ossiq --version          # PyPI, through uv
npx @ossiq/cli --version     # npm: a native binary, no Python needed
```

To install it permanently, pick one channel:

| Channel | Install | Needs |
|---|---|---|
| PyPI | `uv tool install ossiq` or `pipx install ossiq` | Python 3.12+ |
| npm | `npm install -g @ossiq/cli` | Node.js only |
| Docker | `docker pull ossiq/ossiq-cli` | Docker |

The npm binary runs on macOS and glibc-based Linux (arm64, x64) and on Windows (x64). On Windows on
Arm and on musl-based Linux such as Alpine, install from PyPI.

These pages write `ossiq`. Without an install, type `uvx ossiq` or `npx @ossiq/cli` instead.

## Scan your project

Run the scan in your project directory. It changes no files and needs no account:

::::{md-tab-set}
:::{md-tab-item} Terminal
```bash
ossiq status
```
:::
:::{md-tab-item} Coding agent
[Set up your agent](basics/coding-agents.md) once, then ask:

```text
/ossiq-status What is outdated in this project?
```
:::
::::

OSS IQ finds your npm, pnpm, uv or pip project by its files: `package.json`, `pyproject.toml` with
`uv.lock`, `pylock.toml` or `requirements.txt`. The report lists the packages that need action:

```text
  Package       CVEs    Installed             Latest     Recommended    What's Next
  Production
  uuid           1      8.3.2 [DEPRECATED]    14.0.3     11.1.1         Check Release Notes
  chalk                 4.0.0                 6.0.1      4.1.2          Check Release Notes
  lodash         5      4.17.15               4.18.1     4.18.1         Check for the Fix
...
  semver         2      7.3.5                 7.8.6      7.8.6          Update Immediately
  dayjs                 1.10.0                1.11.23    1.11.23        Constrained. Check newer version
```

## Decide what to do next

*What's Next* names one action for each package:

| What's Next | What to do |
|---|---|
| **Check for the Fix** | Fix it first. It has a CVE that is likely to be exploited, or your own release cutoff holds back the fix |
| **Update Immediately** | [Upgrade](basics/upgrade.md) it. The newer version is a minor or patch release |
| **Check Release Notes** | Read the release notes first. The package is a major version behind |
| **Constrained. Check newer version** | Your declared range blocks the update. Widen the range in your manifest to allow it |
| **Consider alternative**, **Find alternative** | Plan a replacement. The package is losing its maintainers, or is deprecated |

A terminal narrower than 110 columns prints short codes, such as `Check RN`.
[What's Next labels](reference/reports.md#whats-next-labels) lists every label with its code.

If a data source doesn't answer, the scan warns you that results may be incomplete. An empty *CVEs*
column then doesn't mean "no CVEs".

## More details

- [How OSS IQ decides what to update](recommendations/update-pyramid.md)
- [How OSS IQ judges whether a package is maintained](explanation/repository-stability.md)
- [Which services a scan calls](reference/configuration.md#data-sources), and how it works with
  [private registries](private-registries/index.md)
