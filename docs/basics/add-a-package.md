---
title: Add a package
description: "Check a new package before you install it. OSS IQ allows it, warns you or blocks it, then installs the version it recommends."
---

# Add a package

Check a package before it enters your project. OSS IQ allows it, warns you or blocks it, then installs
the version it recommends, which is not always the newest.

```mermaid
flowchart LR
    C[Check the package] --> A[Allow]
    C --> W[Warn]
    C --> B[Block]
    A --> I[Install]
    W --> D{You decide}
    D --> I
    B --> N[Nothing is installed]
```

## Check it and install it

::::{md-tab-set}
:::{md-tab-item} Terminal
See the verdict without installing anything:

```bash
ossiq check express
```

Run the same check, then install after you confirm:

```bash
ossiq add express
```
:::
:::{md-tab-item} Coding agent
[Set up your agent](coding-agents.md) once, then ask:

```text
/ossiq-add Add the `request` package to this project.
```

`request` is deprecated on npm, so the agent stops and tells you why. Name the package you want
instead.
:::
::::

## Read the verdict

| Verdict | In your terminal | With a coding agent |
|---|---|---|
| Allow | No warning. `ossiq add` asks, then installs | The agent installs it and names the version |
| Warn | A *NOTICES* box, or a CVE under *Security Advisories*. `ossiq add` still asks | The agent tells you the reason and installs only if you agree |
| Block | A *WARNINGS* box. `ossiq add` installs nothing | The agent installs nothing, tells you why and asks what you want |

A blocked package shows the reason first. `ossiq check left-pad` prints:

```text
╭──────────────────────────────── ⚠  WARNINGS ─────────────────────────────────╮
│   ✗  [PACKAGE_DEPRECATED]  Deprecated on npm: "use                           │
│ String.prototype.padStart()" — look for an alternative                       │
│                                                                              │
╰──────────────────────────────────────────────────────────────────────────────╯
```

On npm and pnpm, the install runs no package scripts. A package that needs one, such as `esbuild`,
needs [one more command](../reference/npm-and-pnpm.md#what-upgrade-and-add-write-and-run).

## Look at a package you already use

To see one package's version drift, CVEs and place in your dependency tree, run:

```bash
ossiq info lodash
```

## More details

- [What blocks a package](../recommendations/catalogue.md#the-add-decision--install--install-with-caution--do-not-install),
  and how to [change what blocks](../how-to/set-a-supply-chain-policy.md#tune-the-install-gate)
- [Why a new release waits](../explanation/held-updates.md#cooldown), 7 days by default, before OSS IQ recommends it
- [Every option of `check` and `add`](../reference/commands.md#check)
