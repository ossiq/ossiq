# Release QA — v[VERSION]

> Create a GitHub Issue with this content before each release. Title: `Release QA — v[VERSION]`.
> Link the issue in the release PR. Close only after all items pass.

## Release branch / tag
<!-- e.g. feature/GH-76 or v0.5.0 -->

---

## 01 — General ([details](01-general.md))

- [ ] TC-G07: `uv run just qa` — all tests pass
- [ ] TC-G01: `--version`, `--help`, `status --help`, `html --help`, `plan --help`, `apply --help` all work; `status --help` lists `--security`, `--ignore` but NOT `--presentation`; `html --help` lists `--output`, `--security`, `--ignore` but NOT `--presentation`; `plan --help` lists `--pin-all`, `--rewrite-versions`, `--override`, `--ignore` (NOT `--script`); `apply --help` lists `--yes`, `--pin-all`, `--rewrite-versions`, `--override`, `--ignore`
- [ ] TC-G03/G04: Ecosystem auto-detected (PyPI and npm)
- [ ] TC-G02: `--verbose` shows settings panel; without it, panel is absent
- [ ] TC-G09: values from `~/.config/ossiq/config` are picked up (visible in `--verbose` settings panel)
- [ ] TC-G10: `--config <custom-file>` loads a custom config file; nonexistent path shows clean error (no traceback)
- [ ] TC-G11: precedence — env var overrides config file; CLI flag overrides env var

## 02 — Console Scan ([details](02-console-status.md))

- [ ] TC-C01: PyPI scan renders table with all expected columns
- [ ] TC-C02: npm scan renders table
- [ ] TC-C03: `--production` flag excludes dev dependencies
- [ ] TC-C04: Yanked packages show `[YANKED]` in Installed column
- [ ] TC-C05: Deprecated npm packages show `[DEPRECATED]`
- [ ] TC-C09: `info` command renders detail view for a known package
- [ ] TC-C10: `info` command on unknown package shows error (no traceback)
- [ ] TC-C11: pip-classic library scan shows "Constraint widening opportunities" section for range-constrained deps with newer majors available

## 03 — HTML Report ([details](03-html-report.md))

- [ ] TC-H00: `html --help` lists `--output`, `--security`, `--ignore`; `--presentation` is absent
- [ ] TC-H01: `ossiq html --output=reports/test_report.html <path>` generates file without crash
- [ ] TC-H02: Page loads in browser, main table renders, no JS errors
- [ ] TC-H03: Dependencies explorer opens detail panel on click
- [ ] TC-H07: Transitive Dependency Explorer renders D3 tree (nodes visible, no JS error, no blank canvas)
- [ ] TC-H10: Click Super Node navigates into subtree; breadcrumb appears; back edge returns to parent

## 04 — Solver ([details](04-solver.md))

- [ ] TC-S01: Recommended column appears in scan output on PyPI project with pending updates
- [ ] TC-S03: Constrained packages recommended within their declared range; pinned packages have empty Recommended
- [ ] TC-S04: Yanked versions never appear as recommendations
- [ ] TC-S06: npm solver produces valid semver recommendations
- [ ] TC-S09: No crash/traceback on any scan run, including conflict scenarios

## 05 — Export ([details](05-export.md))

- [ ] TC-E02: JSON export produces valid file with `schema_version`, `packages`, and per-package fields
- [ ] TC-E04: npm JSON export has `registry: "npm"`

## 06 — Transitive Impacts ([details](06-transitive-impacts.md))

- [ ] TC-T01: `--security`, `--ignore` in `status --help` (no `--presentation`, no `--full`); `--security`, `--pin-all`, `--ignore` in `plan --help`
- [ ] TC-T02: `status` shows `↳ also updates:` sub-rows under at least one recommendation
- [ ] TC-T03: `status` (no flags) shows all packages including up-to-date ones with no CVEs; table is non-empty on a fully-current project
- [ ] TC-T07: `plan` renders without crash and shows transitive impact sub-rows (`↳ also updates:` / `✗ no actionable update found`)

## 07 — Upgrade Plan and Upgrade All: --pin-all, --rewrite-versions, --override, --ignore ([details](07-plan-apply-command.md))

- [ ] TC-U01: `--ignore` on status — ignored package has no recommendation; still visible in table
- [ ] TC-U02: `--ignore` on `upgrade plan` — ignored package is in no step
- [ ] TC-U05: UV NARROWED (`~=`) — `upgrade all` rewrites the `pyproject.toml` specifier to `~=<new_version>`, preserving the operator
- [ ] TC-U06: UV DECLARED (`>=`) — `upgrade all` leaves the `pyproject.toml` specifier untouched; `uv.lock` still resolves to the recommended version via `uv lock --upgrade-package`
- [ ] TC-U07: UV `--pin-all` — `upgrade all --pin-all` rewrites every updated direct dependency's specifier to `==<ver>` regardless of original operator
- [ ] TC-U08: NPM `upgrade all` — one step per move: rewrites direct dependency specifiers in `package.json`, adds transitive-only changes to `overrides`, and runs `npm install --ignore-scripts` once per step
- [ ] TC-U14: `ossiq upgrade plan --script` and `ossiq plan --script` rejected with "No such option" (flag removed in GH-94; script generation and `ossiq helpers` were dropped)
- [ ] TC-U15: `--override pkg==version` on `upgrade plan` / `upgrade all` — direct dependency gets its specifier rewritten to the exact forced version; a transitive dependency gets a persistent `override-dependencies` (uv) / `overrides` (npm) entry that survives future scans
- [ ] TC-U18: `upgrade all` lists the steps, asks once, runs every step, then asks to keep or roll everything back; answering `n` at the first question changes nothing
- [ ] TC-U19: `upgrade all --yes` asks nothing and ends the session; without `--yes` and without a terminal it refuses; exit code 0 when every step was kept, 3 when one was skipped
- [ ] TC-U21: a step whose tests fail (or whose install is refused) is put back and skipped with a note, and the run goes on
- [ ] TC-U22: `ossiq plan` and `ossiq apply` print one deprecation line on stderr and behave as `upgrade plan` / `upgrade all`
- [ ] TC-U23: `upgrade abort` after a run (or `n` at "Keep what was installed?") restores the project as it was at the start; an interrupted run leaves a session `status` and `abort` can use
- [ ] TC-U24: pip project — a failed step is rolled back in the venv and in `requirements.txt`; pylock is refused

## 08 — Gated Package Add

- [ ] TC-A01: `add --help` lists `--version`, `--force`, `--registry-type`
- [ ] TC-A02: `ossiq add requests testdata/pypi/uv` shows health panel (drift, CVEs, health) then prompts for confirmation; entering `n` exits without installing
- [ ] TC-A03: `ossiq add <critically-unhealthy-package>` blocks install and shows warning; exit code non-zero
- [ ] TC-A04: `ossiq add <critically-unhealthy-package> --force` proceeds past warning to confirmation prompt
- [ ] TC-A05: `ossiq add requests --version 2.28.0 testdata/pypi/uv` shows the fixed version in the install spec, not the solver recommendation
- [ ] TC-A06: `ossiq add <package>` on an npm project (e.g. `testdata/npm/project1`) runs `npm install --ignore-scripts <package>@<version>` (visible in terminal output)

## 09 — Automated Matrix ([details](../README.md#automated-matrix))

- [ ] TC-M01: `just qa-matrix` exits 0; `qa_logs/smoke/<latest>/summary.log` lists no `FAIL` (XFAIL and XPASS are acceptable)
- [ ] TC-M02: `just qa-strategies --fresh` exits 0 ([details](../README.md#update-strategy-regression)); copy any XFAIL/XPASS/WARN lines into Notes

## 10 — LLM Integration: `install skills` & MCP Server ([details](10-llm-integration.md))

- [ ] TC-L01: `install skills --help` lists `--dev` and `--via` (no `--github-token`); unknown tool shows clean error, non-zero exit
- [ ] TC-L02: `install skills claude --dev $(pwd)` writes the four `~/.claude/skills/ossiq-*/SKILL.md` (dev path substituted) and registers `ossiq` with `claude mcp add --scope user` (shown by `claude mcp get ossiq`) keeping other servers; the `codex` run shows it in `codex mcp list`; an old `ossiq` entry in `~/.claude/mcp.json` is removed; re-run is idempotent
- [ ] TC-L03: `install skills` asks for no token, registers none with the agent or writes one to `~/.config/ossiq/config`, and removes one an earlier install stored in `~/.claude/mcp.json`
- [ ] TC-L04: copilot install idempotent — two runs leave the four skills once and no `ossiq-skill:start` block; user content preserved
- [ ] TC-L05: MCP stdio handshake — `initialize` + `tools/list` return valid JSON-RPC listing the four tools `ossiq_check`, `ossiq_evaluate_dependency`, `ossiq_evaluate_updates` and `ossiq_update_context`; notifications get no reply; stdout is JSON-only
- [ ] TC-L05b: MCP `tools/call ossiq_check` on a deprecated package (`request`) returns `verdict: block`
- [ ] TC-L06: MCP `tools/call ossiq_evaluate_dependency` returns add-decision JSON; unknown package → `isError`, server stays alive
- [ ] TC-L07: MCP `tools/call ossiq_evaluate_updates` returns `updates` list; unknown tool name → `isError`, no crash
- [ ] TC-L08: `info <pkg> <path> --format agent` and `status <path> --format agent` emit pure valid JSON matching the agent format the skills read
- [ ] TC-L09: (live) after install, Claude Code `/mcp` shows ossiq connected with its four tools; `just skill-intent` prints PASS for all four skills
- [ ] TC-L11: `install skills` writes `uvx ossiq` commands and a uvx MCP entry by default; `--via npx` / `--via ossiq` switch both; `--via` with `--dev` exits 1
- [ ] TC-L12: `npx --yes @ossiq/cli@X.Y.Z install skills claude` writes `npx --yes @ossiq/cli` commands, no `uvx`, and an npx MCP entry (not an `_npx` cache path)
- [ ] TC-L13: `uninstall skills` removes the four skills and both MCP registrations, and a second run exits 0; `uninstall hooks` removes the hook files

## 12 — Private Registries ([details](12-private-registries.md))

- [ ] TC-R01: Artifactory npm virtual repository: the four checks pass once `private-packages` names the private package (none is private without it); an unset token stops with `Registry Refused Access` naming the variable
- [ ] TC-R02: Artifactory PyPI virtual repository, as the uv default index and as `PIP_INDEX_URL`: the four checks pass, no `The index gave no dependencies for` line; upload times recorded
- [ ] TC-R03: GitHub Packages npm scope with a `read:packages` token: the four checks pass with no `.ossiq.yaml`; `lodash` is still asked at npmjs
- [ ] TC-R04: GitLab.com npm project registry with a deploy token: the four checks pass for npm and pnpm
- [ ] TC-R05: GitLab.com PyPI as an explicit uv index and a pip `--extra-index-url`: the four checks pass; `acme-qa-lib` is asked only at gitlab.com; upload times recorded
- [ ] TC-R06: the GitHub Actions and GitLab CI snippets in `docs/private-registries/use-cases.md` run green as written, and no job log holds a token


## Notes
<!-- Anything unexpected observed during QA -->
