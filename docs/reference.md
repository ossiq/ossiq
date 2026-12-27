---
title: Reference
description: "Look up a command, a setting, a report column, an export field or an update rule. Nine pages, and a table of common lookups."
---

# Reference

Look up one fact here: a flag, a column, a field or a rule. For tasks, see the
[how-to guides](how-to/index.md). For the reasoning behind a recommendation, see
[Explanation](explanation/index.md). For registry rules, logins and limits, see
[Private registries](private-registries/index.md).

| Look up | Page |
|---|---|
| A command, with its arguments, options and exit codes | [Commands](reference/commands.md) |
| A global flag, an `OSSIQ_*` environment variable, the config file, or the hosts a scan calls | [Configuration](reference/configuration.md) |
| A column, a marker or a `↳` row of `ossiq status`, `ossiq info` or the HTML report, or a scan's progress and warnings | [Console and HTML reports](reference/reports.md) |
| A field of the `ossiq export` file or the `--format agent` decision, or an MCP tool | [JSON export and agent format](reference/export-and-agent-format.md) |
| An update strategy tier, the version ladder, or a cooldown, CVE, peer or override rule | [Update rules](reference/update-rules.md) |
| One of the five constraint types, a pip or uv constraint setting, npm and pnpm `overrides`, or a package alias | [Constraints, overrides and aliases](reference/constraints.md) |
| How OSS IQ tells npm from pnpm, the files it reads, and what `upgrade` and `add` write and run | [npm and pnpm projects](reference/npm-and-pnpm.md) |
| `scan()`, `ScanResult`, `ScanRecord`, `Settings` or another type you can import | [Python API](reference/python-api.md) |
| What stays the same across releases: the export schema, the CLI interface and repeatable scans | [Stability guarantees](reference/stability.md) |

```{toctree}
:hidden:
:maxdepth: 1

reference/commands
reference/configuration
reference/reports
reference/export-and-agent-format
reference/update-rules
reference/constraints
reference/npm-and-pnpm
reference/python-api
reference/stability
```

## Common lookups

| You have | Go to |
|---|---|
| An option such as `--update-strategy` or `--pin-all` | [Commands](reference/commands.md) |
| An exit status, such as 75 | [Exit codes](reference/commands.md#exit-codes) |
| A label under *What's Next* | [What's Next labels](reference/reports.md#whats-next-labels) |
| `[NO RESOLUTION]`, `↳ … rejected` or another row under a package | [Sub-rows](reference/reports.md#sub-rows) |
| `--silent`, `--show-progress`, or a step list that is missing | [Progress display](reference/reports.md#progress-display) |
| A warning that says *Run again with --verbose* | [Partial-data warning](reference/reports.md#partial-data-warning) |
| `✗ violation` or a `missing peer` row | [Peer Constraint Status](reference/reports.md#peer-constraint-status) |
| "Registry Refused Access" or "Unusable Registry URL" | [Troubleshoot a private registry scan](private-registries/use-cases.md#troubleshoot-a-private-registry-scan) |
| A field that is missing from your export | [Profiles](reference/export-and-agent-format.md#profiles) |
| A `next_action` an agent received | [Agent format](reference/export-and-agent-format.md#agent-format) |
| A recommendation older than the latest version | [Cooldown](reference/update-rules.md#cooldown) |
| `recommended_from_rung`, `latest_in_range` | [Version ladder](reference/update-rules.md#version-ladder) |
| `constraint_type: OVERRIDE` | [The five constraint types](reference/constraints.md#the-five-constraint-types) |
