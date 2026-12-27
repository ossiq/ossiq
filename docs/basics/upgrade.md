---
title: Upgrade npm and Python dependencies one tested step at a time
description: "Preview the updates OSS IQ recommends, then install them one step at a time. Your tests run after each step, and a step that fails is rolled back."
---

# Upgrade your dependencies

OSS IQ installs updates one step at a time and runs your tests after each one. A step that breaks your
tests doesn't stay.

```mermaid
flowchart LR
    I[Install one step] --> T{Tests pass?}
    T -->|Yes| K[Keep it]
    T -->|No| R[Roll it back]
    K --> N[Next step]
    R --> N
```

`ossiq upgrade` works with npm, pnpm and uv, and with pip projects that have a `requirements.txt`.

## Preview the updates

`upgrade plan` lists the steps and changes nothing:

```bash
ossiq upgrade plan
```

```text
       1  lodash 4.17.15 → 4.18.1 CVE ⚠
       2  qs 6.10.1 → 6.17.2 CVE ⚠
       3  get-intrinsic 1.3.0 → 1.3.1
...
  ⚠ widens a declared range or carries a known break
    lodash  4.17.15 → 4.18.1
    qs      6.10.1  → 6.17.2
...
```

The lines under `⚠` show what those steps change in your manifest. Read the release notes of each step
marked `⚠` before you go on.

## Install them

Commit your work first. A rollback restores your manifest and lockfile, not your code.

::::{md-tab-set}
:::{md-tab-item} Terminal
Give your own test command:

```bash
ossiq upgrade all --test-command "npm test"
```

OSS IQ asks before it starts, and again before it keeps the result. It commits nothing.
:::
:::{md-tab-item} Coding agent
[Set up your agent](coding-agents.md) once, then ask, with your own test command:

```text
/ossiq-upgrade Update this project's dependencies. Its tests run with `npm test`.
```

The agent shows you the steps first, then commits each one that passes. When tests fail, it makes one
attempt to fix your code, then skips the step.
:::
::::

The run in your terminal ends with what happened to each step:

```text
    ✓  5  semver 7.3.5 → 7.8.6 CVE ⚠  COMPLETED
    –  6  uuid 8.3.2 → 11.1.1 CVE ⚠  SKIPPED (tests failed (exit 1); rolled back)
...
  5 of 6 steps kept, 1 skipped.
```

:::{warning}
Without a test command, OSS IQ keeps every step that installs. Nothing checks that your code still works.
:::

One run can make more updates possible, so run `ossiq upgrade plan` again until it finds nothing.

## Fix vulnerabilities only

::::{md-tab-set}
:::{md-tab-item} Terminal
```bash
ossiq upgrade all --update-strategy security --test-command "npm test"
```
:::
:::{md-tab-item} Coding agent
```text
/ossiq-security Fix the known vulnerabilities in this project. Its tests run with `npm test`.
```
:::
::::

This run leaves out CVEs that are unlikely to be exploited. `ossiq upgrade plan --update-strategy
security` lists them under *Still open after this plan*.

## More details

- [How far each update strategy goes](../recommendations/update-pyramid.md), from `security` to
  `cutting-edge`
- [Decide each step yourself](../how-to/upgrade-step-by-step.md), or run every step in CI
- [Resolve a blocked update](../how-to/resolve-blocked-updates.md)
