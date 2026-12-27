---
title: How-to guides
description: "OSS IQ guides for tasks past everyday use: blocked updates, supply-chain policy, stepping through upgrades, coding agents, a CI gate and release checks."
---

# How-to guides

Guides for tasks that go past everyday use. If you are new to OSS IQ, start with
[Get started](../getting-started.md). For the reasoning behind the risk model, see
[Explanation](../explanation/index.md).

| You want to | Guide |
|---|---|
| Get an update through that `ossiq status` holds back, or fix a peer it flags | [Resolve a blocked update or a peer problem](resolve-blocked-updates.md) |
| Refuse versions that are too new, or that lack build or source evidence | [Set a supply-chain policy](set-a-supply-chain-policy.md) |
| Install updates one tested step at a time, or move one package to a version you need | [Upgrade one package at a time](upgrade-step-by-step.md) |
| Know what your agent does in each skill, and fix a setup that doesn't work | [Work with a coding agent](work-with-a-coding-agent.md) |
| Fail a pull request on CVEs or outdated packages | [Set up a GitHub Actions quality gate](../tutorials/tutorial-github-actions.md) |
| Check that an OSS IQ file you downloaded came from its release workflows | [Verify a release](verifying-a-release.md) |

```{toctree}
:hidden:
:maxdepth: 1

resolve-blocked-updates
set-a-supply-chain-policy
upgrade-step-by-step
work-with-a-coding-agent
../tutorials/tutorial-github-actions
verifying-a-release
```
