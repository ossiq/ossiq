# Serve documentation locally with live reload
docs-serve:
    uv run just docs-clean
    uv run --extra docs sphinx-autobuild --port 8001 docs docs/_build/html --open-browser --watch docs

# Build documentation
docs-build:
    uv run --extra docs sphinx-build -b html docs docs/_build/html

# Check documentation for broken links
docs-check:
    uv run --extra docs sphinx-build -b linkcheck docs docs/_build/linkcheck

docs-clean:
    [ -d "docs/_build" ] && rm -rf docs/_build;    

list:
    @just --list

# Run all the formatting, linting, and testing commands. Syncs first because `ty check .` reads
# docs/conf.py, which imports sphinx from the `docs` extra that other uv commands uninstall.
qa:
    uv sync --all-extras
    uv run --group dev ruff format .
    uv run --group dev ruff check . --fix
    uv run --group dev ruff check --select I --fix .
    uv run --group dev ty check .
    uv run --group dev pytest .

qa-integration:
    mkdir reports || echo 'Reports is there already'
    uv run ossiq status testdata/npm/project1
    uv run ossiq status testdata/npm/project1
    uv run ossiq status testdata/npm/project2
    uv run ossiq info ms testdata/npm/project3
    uv run ossiq info chalk testdata/npm/project3
    uv run ossiq info lodash testdata/npm/project3
    uv run ossiq status testdata/pypi/uv
    uv run ossiq status testdata/pypi/pylock
    uv run ossiq status testdata/pypi/pip-classic
    uv run ossiq status testdata/pypi/conditional-constraint
    uv run ossiq status testdata/mixed
    uv run ossiq status testdata/mixed --registry-type=npm
    uv run ossiq status testdata/mixed --registry-type=pypi
    uv run ossiq html --output=./reports/scan_npm.html --registry-type=npm testdata/mixed
    uv run ossiq html --output=./reports/scan_pypi.html --registry-type=pypi testdata/mixed
    uv run ossiq status testdata/npm/project3
    uv run ossiq plan testdata/npm/nested-copies
    uv run ossiq status testdata/pnpm/project1
    uv run ossiq status testdata/pnpm/peers-aliases
    uv run ossiq info chalk testdata/pnpm/peers-aliases
    uv run ossiq status testdata/pnpm/workspace-config
    uv run ossiq info lodash testdata/pnpm/workspace-config
    uv run ossiq export --output=./reports/scan_export_pypi0.json --registry-type=pypi testdata/mixed
    uv run ossiq export --schema-version=1.5 --output=./reports/scan_export_npm_15.json --registry-type=npm testdata/mixed
    uv run ossiq info scipy testdata/pypi/version-constraint
    uv run ossiq info numpy testdata/pypi/version-constraint
    uv run ossiq export --output=./reports/scan_export_pypi_version_constraint.json testdata/pypi/version-constraint
    uv run ossiq export --output=./reports/scan_export_pypi_version_uv.json testdata/pypi/uv
    uv run ossiq export --output=./reports/scan_export_pypi_version_pylock.json testdata/pypi/pylock
    cat ./reports/scan_export_pypi_version_uv.json | jq | grep '"constraint_type": "ADDITIVE"'

# Check every --update-strategy tier (export, plan, agent JSON, apply) against the pinned projects
# in testdata/regression/update-strategies. Needs network, npm and uv; see qa/README.md.
# e.g. just qa-strategies --fixture npm --tier security --skip-apply
qa-strategies *ARGS:
    uv run python qa/update_strategies_regression.py {{ARGS}}

# Build the QA image: Node 22, Python 3.12, uv, and ossiq from this checkout; pull the npm registry
# the scenario cases run against.
# Re-run after changing src/ or qa/Dockerfile (qa-matrix does it for you).
qa-build:
    docker build -f qa/Dockerfile -t ossiq-qa .
    docker pull verdaccio/verdaccio:7.1.2

# The regression engine: drives the real CLI through add, plan, apply and `upgrade` (console, menu and
# the agent loop) on tiny npm, pnpm, uv and pip projects, one throwaway Docker container per step
# (cases in qa/smoke/cases.toml). Rebuilds the image first; that is a cache hit when src/ and
# qa/Dockerfile are unchanged. OSSIQ_GITHUB_TOKEN is optional but avoids GitHub rate limits.
# See qa/README.md.
# e.g. just qa-matrix --cases npm-security,uv-standard   or   just qa-matrix --cases 'pnpm-*,*-upgrade-*'
qa-matrix *ARGS: qa-build
    uv run python qa/smoke_matrix.py {{ARGS}}

# Validate the gap-based repository-stability estimator against a hand-labelled corpus of live
# GitHub repos. Prerequisite: OSSIQ_GITHUB_TOKEN env var set. See docs/explanation/repository-stability-calibration.md
calibrate-stability:
    uv run python qa/calibrate_stability.py

# GH-174 experiment: build the agent image (Node 22, Python 3.12, claude CLI, ossiq from this
# checkout). Re-run after changing src/ or the pinned CLI version. See qa/README.md.
exp-build:
    docker build -f qa/agent_freshness/Dockerfile -t ossiq-exp .

# GH-174 experiment: run agents through the matrix, one container per run; e.g. just exp-run --smoke
exp-run *ARGS:
    uv run python qa/agent_freshness/run.py {{ARGS}}

# GH-174 experiment: score a batch against npm, PyPI and OSV, and lock each manifest; e.g. just exp-eval --batch main
exp-eval *ARGS:
    uv run python qa/agent_freshness/eval.py {{ARGS}}

# Profile scan command with cProfile + snakeviz; e.g. just profile testdata/npm/project1
profile PATH:
    uv run python -m cProfile -o /tmp/ossiq_profile.prof -m ossiq.cli status {{PATH}}
    uv run snakeviz /tmp/ossiq_profile.prof

lint:
    uv run ruff check .
    uv run ruff check --exit-zero --statistics .

# Run all the tests for all the supported Python versions
testall:
    uv run --python=3.12 --group dev pytest
    uv run --python=3.13 --group dev pytest
    uv run --python=3.14 --group dev pytest
    uv run --python=3.15 --group dev pytest

# Run all the tests, but allow for arguments to be passed
test *ARGS:
    @echo "Running with arg: {{ARGS}}"
    uv run --group dev pytest {{ARGS}}

# Run all the tests, but on failure, drop into the debugger
pdb *ARGS:
    @echo "Running with arg: {{ARGS}}"
    uv run --python=3.13  --group dev pytest --pdb --maxfail=10 --pdbcls=IPython.terminal.debugger:TerminalPdb {{ARGS}}

# Run coverage, and build to HTML
coverage:
    uv run --python=3.13 --group dev coverage run -m pytest .
    uv run --python=3.13 --group dev coverage report -m
    uv run --python=3.13 --group dev coverage html

frontend-dataset:
    mkdir frontend/datasets || echo "Frontend -> Datasets is there already"
    uv run ossiq export testdata/npm/deprecated --output frontend/datasets/npm_deprecated.json
    uv run ossiq export testdata/pypi/yanked --output frontend/datasets/pypi_yanked.json
    uv run ossiq export testdata/pypi/version-constraint --output frontend/datasets/pypi_version_constraint.json
    uv run ossiq export . --output frontend/datasets/pypi_ossiq_cli.json
    uv run ossiq export ./frontend --output frontend/datasets/pypi_ossiq_frontend.json
    cd frontend/datasets && gzip *.json

# Build Vue.js SPA frontend and produce the SPA template for HTML reports
# Regenerate src/ossiq/ui/html_templates/spa_app.html from frontend/.
# Mutates the working tree — commit the regenerated template with the change.
frontend-build:
    npm run --prefix frontend inject -- --default
    uv run python frontend_build.py

# Build the project, useful for checking that packaging is correct.
# Deliberately does not run frontend-build: packaging reads the committed
# spa_app.html, so this leaves the working tree untouched and needs no Node.
# --no-build-isolation takes hatchling from uv.lock instead of a fresh resolve.
build:
    rm -rf build
    rm -rf dist
    uv build --no-build-isolation

VERSION := `grep -m1 '^version' pyproject.toml | sed -E 's/version = "(.*)"/\1/'`

# Print the current version of the project
version:
    @echo "Current version is {{VERSION}}"

# Create a new release (dry-run by default)
release *ARGS:
    uv run python release.py {{ARGS}} --dry-run

# Preview what a patch release would look like
release-preview:
    uv run python release.py --patch --dry-run

# Verify a staged npm release and print its approvals in order. Approves nothing.
# Append --approve to make them live; npm asks for your OTP once per package.
npm-approve RUN_ID *ARGS:
    uv run python packaging/npm/approve_staged_release.py --run-id {{RUN_ID}} {{ARGS}}

# remove all build, test, coverage and Python artifacts
clean: 
	uv run just clean-build
	uv run just clean-pyc
	uv run just clean-test

# remove build artifacts
clean-build:
	rm -fr build/
	rm -fr dist/
	rm -fr .eggs/
	find . -name '*.egg-info' -exec rm -fr {} +
	find . -name '*.egg' -exec rm -f {} +

# remove Python file artifacts
clean-pyc:
	find . -name '*.pyc' -exec rm -f {} +
	find . -name '*.pyo' -exec rm -f {} +
	find . -name '*~' -exec rm -f {} +
	find . -name '__pycache__' -exec rm -fr {} +

# remove test and coverage artifacts
clean-test:
	rm -f .coverage
	rm -fr htmlcov/
	rm -fr .pytest_cache