---
title: Explanation
description: "Why OSS IQ reports what it reports: which updates each tier allows, which version it picks, why it holds one back, and what a missing data source changes."
---

# Explanation

These pages explain why OSS IQ reports what it reports. Read them before you trust a
recommendation in CI or hand it to a coding agent. Start with
[Update tiers](../recommendations/update-pyramid.md), which shows the five update strategy tiers in
one diagram. For flags and fields, see the [reference](../reference.md). For tasks, see the
[how-to guides](../how-to/index.md).

| Question | Read |
|---|---|
| Which updates does each tier allow, and what does choosing a tier risk? | [Update tiers](../recommendations/update-pyramid.md) |
| Which version does each tier pick for a package? | [Target versions](../recommendations/target-selection.md) |
| Why is a newer version held back? | [Held updates](held-updates.md) |
| What does each recommendation mean, and what does it not mean? | [Recommendations](../recommendations/catalogue.md) |
| What does an upgrade read, write and ask? | [The upgrade cycle](../recommendations/the-cycle.md) |
| Is a package still maintained, and is its CVE being exploited? | [Repository stability](repository-stability.md) |
| What changes when a data source doesn't answer? | [Partial data](../recommendations/partial-data.md) |

```{toctree}
:hidden:
:maxdepth: 1

../recommendations/update-pyramid
../recommendations/target-selection
held-updates
../recommendations/catalogue
../recommendations/the-cycle
repository-stability
../recommendations/partial-data
```
