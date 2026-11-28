# Regression fixtures

Projects whose expected OSS IQ output is written down next to them, checked by scripts under
`qa/` or by tests. Unlike the other `testdata/` projects, these are frozen. Don't edit a dependency or
regenerate a lockfile unless you update its `expectations.toml` in the same change.

| Directory | Checked by | What it pins |
|-----------|------------|--------------|
| `update-strategies/` | `qa/update_strategies_regression.py` (`just qa-strategies`) | What each `--update-strategy` tier recommends, plans and applies |
| `release-cutoff/` | `tests/commands/test_release_cutoff_flow.py` (`just test`) | What each package manager's release cutoff does to a CVE fix: named on every surface, exempted per manager, or only waited out |

How each suite works, and how to add a project to it: [qa/README.md](../../qa/README.md).
