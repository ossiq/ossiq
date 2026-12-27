# 07 — Upgrade Plan and Upgrade All: --pin-all, --rewrite-versions, --override, --ignore

`ossiq upgrade plan` shows every step an upgrade would take and never touches files. `ossiq upgrade all`
runs those steps one after the other: it installs the step, runs the test command, and keeps the step when
the tests pass or puts it back and skips it when they fail. It plans again before every step after the first. Both take the same options.

`ossiq plan` and `ossiq apply` still work as deprecated aliases of these two commands: they print one line
on stderr that names the new command, and then run it with the same options (TC-U22).

Run from the repo root. The specifier-rewrite tests need the network (registry lookups). The cases that
write to a project say how to restore it; run them on a copy when you can.

**Precondition:**

```bash
uv run ossiq upgrade plan --help
uv run ossiq upgrade all --help
uv run ossiq plan --help
uv run ossiq apply --help
```

- [ ] `upgrade plan --help` lists `--pin-all`, `--rewrite-versions`, `--override`, `--ignore`, `--to`, `--format` (NOT `--script`)
- [ ] `upgrade all --help` lists `--yes` / `-y`, `--package`, `--limit`, `--test-command`, `--to`, `--format`, and the options of `upgrade plan`
- [ ] `upgrade all --help` does NOT list `--interactive`
- [ ] `plan --help` and `apply --help` start with "Deprecated: use `ossiq upgrade plan`" and "…`ossiq upgrade all`"
- [ ] `--ignore` / `-i` is listed in `upgrade plan`, `upgrade all`, `plan` and `apply`

---

## TC-U01: `--ignore/-i` on status — recommendation excluded, package still visible

```bash
# Identify a package with a pending recommendation first
uv run ossiq status testdata/pypi/version-constraint

# Now ignore it (substitute actual package name)
uv run ossiq status --ignore requests testdata/pypi/version-constraint
```

- [ ] Ignored package row still appears in the table (not hidden)
- [ ] Recommended cell for the ignored package is empty (no recommendation generated)
- [ ] All other packages retain their recommendations
- [ ] No crash or traceback

---

## TC-U02: `--ignore/-i` on `upgrade plan` — package absent from the steps

```bash
uv run ossiq upgrade plan --ignore requests testdata/pypi/version-constraint
```

- [ ] `requests` is in no step
- [ ] Other packages (if any) still have their steps
- [ ] No crash

---

## TC-U03: `--ignore/-i` on export — flag accepted, no crash

```bash
uv run ossiq export --ignore requests --output=reports/ignore_export.json testdata/pypi/version-constraint
```

- [ ] Export completes without crash
- [ ] Output file is valid JSON

---

## TC-U04: `--ignore/-i` on info — flag accepted, no crash

```bash
uv run ossiq info pydantic testdata/pypi/version-constraint --ignore requests
```

- [ ] Command completes without crash
- [ ] Detail view renders for `pydantic`

---

## TC-U05: UV smart specifier — NARROWED (`~=`): `upgrade all` rewrites in place

> This test modifies `pyproject.toml` and `uv.lock`. Restore with `git checkout` afterwards.

```bash
uv run ossiq upgrade all --yes testdata/pypi/version-constraint
grep 'requests' testdata/pypi/version-constraint/pyproject.toml
```

`requests` is declared as `~= 2.31.0` (NARROWED):

- [ ] `pyproject.toml` specifier rewritten to `requests~=<recommended_version>`, preserving the `~=` operator
- [ ] `uv.lock` resolves `requests` to the recommended version
- [ ] The output ends with "N of N steps kept." and the exit code is 0

```bash
# Cleanup
git checkout testdata/pypi/version-constraint/pyproject.toml testdata/pypi/version-constraint/uv.lock
```

---

## TC-U06: UV smart specifier — DECLARED (`>=`): lockfile-only update

> This test modifies `pyproject.toml` and `uv.lock`. Restore with `git checkout` afterwards.

```bash
uv run ossiq upgrade all --yes testdata/pypi/version-constraint
grep 'pydantic' testdata/pypi/version-constraint/pyproject.toml
```

`pydantic` is declared as `>= 2.0.0` (DECLARED):

- [ ] `pyproject.toml` specifier for `pydantic` is unchanged (no edit — lockfile-only update)
- [ ] `uv.lock` still resolves `pydantic` to the recommended version (applied via `uv lock --upgrade-package`)

```bash
# Cleanup
git checkout testdata/pypi/version-constraint/pyproject.toml testdata/pypi/version-constraint/uv.lock
```

---

## TC-U07: UV `--pin-all` flag — all direct deps pinned exactly with `==`

> This test modifies `pyproject.toml` and `uv.lock`. Restore with `git checkout` afterwards.

```bash
uv run ossiq upgrade all --pin-all --yes testdata/pypi/version-constraint
```

- [ ] Every direct dependency with a pending update is rewritten to `==<version>` (exact pin) in `pyproject.toml`, regardless of its original operator
- [ ] No crash

```bash
# Cleanup
git checkout testdata/pypi/version-constraint/pyproject.toml testdata/pypi/version-constraint/uv.lock
```

---

## TC-U08: NPM `upgrade all` — manifest rewrite + `npm install --ignore-scripts`, step by step

> This test modifies `package.json` and `package-lock.json`. Restore with `git checkout` afterwards.

```bash
uv run ossiq upgrade all --yes testdata/npm/version-constrained
git diff testdata/npm/version-constrained/package.json
```

- [ ] One line per step is printed as it starts and again as it ends (on stderr), each step ends COMPLETED
- [ ] Direct dependency specifiers in `package.json` updated to their recommended versions
- [ ] A transitive-only move has a step of its own, right after the step of the direct package it sits under, and lands in the `overrides` block of `package.json`
- [ ] `npm install --ignore-scripts` runs once per step (visible in the output; `package-lock.json` and `node_modules` updated)
- [ ] No crash

```bash
# Cleanup
git checkout testdata/npm/version-constrained/package.json testdata/npm/version-constrained/package-lock.json
```

---

## TC-U12: NPM `--pin-all` — direct deps pinned to exact versions

> This test modifies `package.json`. Restore with `git checkout` afterwards.

```bash
uv run ossiq upgrade all --pin-all --yes testdata/npm/version-constrained
```

- [ ] Updated direct dependency entries in `package.json` are rewritten to exact versions (no `^`, `~`, or range operators)
- [ ] Exact versions match the ones `upgrade plan` shows
- [ ] No crash

```bash
# Cleanup
git checkout testdata/npm/version-constrained/package.json testdata/npm/version-constrained/package-lock.json
```

---

## TC-U13: NPM caret spec — same major version stays resolvable after `upgrade all`

> This test modifies `package.json`. Restore with `git checkout` afterwards.

```bash
uv run ossiq upgrade all --yes testdata/npm/version-constrained
```

Find a package in `testdata/npm/version-constrained/package.json` that uses `^major.x.x` and whose recommended version is within the same major:

- [ ] No crash
- [ ] `package-lock.json` reflects the recommended version for that package after `npm install`

```bash
# Cleanup
git checkout testdata/npm/version-constrained/package.json testdata/npm/version-constrained/package-lock.json
```

---

## TC-U14: Removed flag `--script` is rejected

`plan --script` and the entire script-generation / `ossiq helpers` surface were removed (GH-94);
`upgrade all` is the way to run every update, and it does so in-process.

```bash
uv run ossiq upgrade plan --script testdata/pypi/version-constraint 2>&1 | head -5
uv run ossiq plan --script testdata/pypi/version-constraint 2>&1 | head -5
```

- [ ] Both commands exit with a non-zero code
- [ ] Error output contains "No such option" or similar — the flag no longer exists
- [ ] No Python traceback

---

## TC-U15: `--override pkg==version` on `upgrade plan` / `upgrade all`

> The second command modifies the project. Restore with `git checkout` afterwards.

```bash
uv run ossiq upgrade plan --override requests==2.31.0 testdata/pypi/version-constraint
uv run ossiq upgrade all --yes --override requests==2.31.0 testdata/pypi/version-constraint
```

- [ ] A direct dependency gets its specifier rewritten to the exact forced version
- [ ] A transitive dependency gets a persistent `override-dependencies` (uv) / `overrides` (npm) entry that survives future scans
- [ ] A forced package that is not in the tree stops the command with exit code 2 and "not found in the dependency tree"

---

## TC-U16: `upgrade plan` lists steps only, never touches files

```bash
uv run ossiq upgrade plan testdata/pypi/version-constraint
uv run ossiq upgrade plan --format agent testdata/pypi/version-constraint
```

- [ ] One line per step is printed (number, lead move, `CVE` and `⚠` markers, `+N more`), with no status column
- [ ] What the plan holds back is listed after the steps
- [ ] The `--format agent` run prints one JSON document on stdout, with `"outcome": "PLANNED"` and a `steps` list
- [ ] No session is created (`.ossiq/` does not exist) and `pyproject.toml` is unchanged (`git diff` is empty)
- [ ] No crash

---

## TC-U17: `upgrade plan --help` shows the plan options

```bash
uv run ossiq upgrade plan --help
```

- [ ] Output lists `--pin-all`, `--rewrite-versions`, `--override`, `--ignore` (NOT `--script`)
- [ ] No Python traceback
- [ ] Exit code is zero

---

## TC-U18: `upgrade all` shows the steps, asks once, runs, and asks to keep (PyPI project)

> This test modifies `pyproject.toml`. Run on a copy or restore with `git checkout` afterwards. It needs a
> terminal: without one, `upgrade all` refuses unless you pass `--yes`.

```bash
uv run ossiq upgrade plan testdata/pypi/version-constraint

# Then run it, answering at the prompts
uv run ossiq upgrade all --test-command 'true' testdata/pypi/version-constraint
```

- [ ] The steps are listed before the question
- [ ] The question reads "Install N steps, each tested and put back if it fails?" (N > 0)
- [ ] Moves marked `⚠` (widening or a known break) are named above the question, with "going on agrees to them"
- [ ] With no test command set, the text above the question says nothing will be tested
- [ ] Answering `n` exits with code 0 and changes no file, and no session is left (`.ossiq/` absent)
- [ ] Answering `y` runs every step, each printed on stderr as it starts and as it ends
- [ ] After the run, the steps are listed with their state and a question asks "Keep what was installed?"
- [ ] Answering `y` ends the session and keeps `pyproject.toml` and `uv.lock` as updated (verify with `git diff`)
- [ ] Answering `n` puts both files back as they were at the start and ends the session ("Session aborted")
- [ ] No crash

```bash
# Restore
git checkout testdata/pypi/version-constraint/pyproject.toml testdata/pypi/version-constraint/uv.lock
```

---

## TC-U19: `upgrade all --yes` skips every question (CI mode)

> This test modifies `pyproject.toml`. Run on a copy or restore with `git checkout` afterwards.

```bash
uv run ossiq upgrade all --yes testdata/pypi/version-constraint < /dev/null
echo "exit $?"
uv run ossiq upgrade all testdata/pypi/version-constraint < /dev/null
echo "exit $?"
uv run ossiq upgrade all --format agent testdata/pypi/version-constraint
echo "exit $?"
```

- [ ] The first command asks nothing, runs every step, and ends the session by itself ("Upgrade: finished")
- [ ] The exit code is 0 when every step was kept, 3 when any step was skipped
- [ ] The second command (no `--yes`, no terminal) stops before it scans: "asks before it starts, and nobody can answer here", hint "Add --yes", exit code 1
- [ ] The third command (agent format, no `--yes`) is refused the same way
- [ ] With `--format agent --yes` stdout is one JSON document with `"outcome": "FINISHED"`, the steps with their notes, and no progress text

```bash
# Restore
git checkout testdata/pypi/version-constraint/pyproject.toml testdata/pypi/version-constraint/uv.lock
```

---

## TC-U20: `--rewrite-versions` includes PINNED deps that are normally frozen

```bash
# Without --rewrite-versions: PINNED deps are frozen and absent from the steps
uv run ossiq upgrade plan testdata/pypi/version-constraint

# With --rewrite-versions: PINNED deps appear in the steps
uv run ossiq upgrade plan --rewrite-versions testdata/pypi/version-constraint
```

- [ ] Without `--rewrite-versions`: packages with `==x.y.z` specifiers do NOT appear in a step (frozen)
- [ ] With `--rewrite-versions`: packages with `==x.y.z` specifiers DO appear in a step (unfrozen)
- [ ] No crash in either case

---

## TC-U21: A step that fails is put back, and the run goes on

> Use the npm fixture `qa/smoke/projects/npm-upgrade`: copy it, run `npm ci --ignore-scripts`, and use
> `--update-strategy latest`. Its second step breaks `node test.js`.

```bash
cp -R qa/smoke/projects/npm-upgrade /tmp/npm-upgrade && cd /tmp/npm-upgrade && npm ci --ignore-scripts
uv run --project <repo> ossiq upgrade all --yes --update-strategy latest --test-command 'node test.js' .
echo "exit $?"
```

- [ ] `semver` is kept (step COMPLETED) and `package.json` / `package-lock.json` hold the new version
- [ ] `escape-string-regexp` stays at `4.0.0` in `package.json`, `package-lock.json` and `node_modules`; its step is SKIPPED with the note "tests failed (exit 1); rolled back"
- [ ] The summary reads "1 of 2 steps kept, 1 skipped." and the exit code is 3
- [ ] The test command's output for the failing step was printed
- [ ] `ossiq upgrade status .` says there is no session (`--yes` ended it)
- [ ] An install the package manager refuses (set `npm_config_registry=http://127.0.0.1:9`) is rolled back and the step is skipped with "install refused: …", or, when the environment cannot be put back too, the run stops: "The run stopped at step 1", exit code 3, and `ossiq upgrade abort .` ends the session it left

---

## TC-U22: `plan` and `apply` are deprecated aliases

```bash
uv run ossiq plan testdata/pypi/version-constraint 2>/tmp/plan.err >/tmp/plan.out
cat /tmp/plan.err
uv run ossiq apply --yes --format agent testdata/pypi/version-constraint 2>/tmp/apply.err | python -m json.tool | head -5
cat /tmp/apply.err
```

- [ ] `plan` prints one line on stderr: "`ossiq plan` is deprecated; use `ossiq upgrade plan`, which takes the same options."
- [ ] `apply` prints one line on stderr naming `ossiq upgrade all`
- [ ] Neither notice appears on stdout: the `apply` JSON parses
- [ ] The output and the changes are those of `upgrade plan` and `upgrade all`
- [ ] Every option of the new command is accepted by its alias (`--to`, `--format`, `--allow-partial`, `--show-progress`, …)

```bash
# Restore
git checkout testdata/pypi/version-constraint/pyproject.toml testdata/pypi/version-constraint/uv.lock
```

---

## TC-U23: A run is rolled back whole with `upgrade abort`, and an interrupted run leaves its session

> This test modifies `package.json`. Use a copy of `qa/smoke/projects/npm-upgrade` as in TC-U21.

```bash
uv run ossiq upgrade all --update-strategy latest --test-command 'node test.js' .   # answer y, then n at "Keep what was installed?"
uv run ossiq upgrade all --yes --update-strategy latest --test-command 'sleep 30' .  # press Ctrl-C during the first step's test
uv run ossiq upgrade status .
uv run ossiq upgrade abort .
```

- [ ] Answering `n` at the end restores `package.json`, `package-lock.json` and `node_modules` to how they were at the start, and ends the session
- [ ] After Ctrl-C, `.ossiq/` still exists and `upgrade status` shows the session, with the step that was running as AWAITING_TEST and `upgrade test` among the next commands; `upgrade finish` and `upgrade continue` refuse it with exit 3
- [ ] `upgrade abort` restores the files as they were at the start and ends the session
- [ ] `upgrade finish` instead keeps what is installed and ends the session

---

## TC-U24: `upgrade all` on a pip project rolls a step back in the venv

> Needs `pip` on `PATH` in a venv. Use a copy of `qa/smoke/projects/pip-pinned`.

```bash
cp -R qa/smoke/projects/pip-pinned /tmp/pip-pinned && cd /tmp/pip-pinned
python -m venv .venv && . .venv/bin/activate
pip install idna==3.4 urllib3==1.26.5
uv run --project <repo> ossiq upgrade all --yes --test-command 'pip list --format=freeze | grep -qx idna==3.4' .
echo "exit $?"
pip list --format=freeze | grep -E "idna|urllib3"
cat requirements.txt
```

- [ ] The step that moves `idna` fails the test command, and `idna` is `3.4` again in the venv and in `requirements.txt`
- [ ] The step that moves `urllib3` is kept: the venv and `requirements.txt` hold the new version
- [ ] Packages the failed step had installed are gone from `pip list`
- [ ] The exit code is 3
- [ ] A project with a `pylock.toml` is refused ("does not support pylock projects") by `upgrade plan`, `upgrade all`, `plan` and `apply`, and nothing changes

---

## TC-U25: A re-plan that adds a move to review skips the step

The first question shows every `⚠` move at the version it will install. A step is skipped, with a note,
when planning again adds a `⚠` move that was not shown, or changes the version of one that was. A version
change on a move without `⚠` is taken. This needs a registry that changes between the question and the
step, so it is covered by `tests/service/upgrade/test_run_all.py`; look for it by hand only when a release
lands during a long run.

- [ ] A skipped step's note starts "the new plan adds a move to review" and names the move and its version
- [ ] The step's files were never touched, and the run went on to the next step
