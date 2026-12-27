---
title: GitHub Actions quality gate for dependencies and CVEs
description: "Build a GitHub Actions workflow that scans every pull request with OSS IQ and fails it on known CVEs or dependencies that are too far behind."
---

# Set up a GitHub Actions quality gate

In this tutorial, you build a GitHub Actions workflow that scans every pull request with OSS IQ. The check fails
when an installed package has a known CVE, or when a direct dependency is more than a year behind its latest
version. For a gate in two commands, see
[Reports and CI](../basics/reports-and-ci.md#fail-a-build-on-known-cves).

You need:

- A GitHub repository you can push to, cloned to your machine, with `main` as its default branch
- Node.js, which includes npm

It takes about 20 minutes.

## Step 1: Add a sample project

In your clone, create a `package.json`:

```json
{
  "name": "quality-gate-demo",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "^4.17.21",
    "express": "^4.18.2"
  }
}
```

Then write the lockfile, where OSS IQ reads the installed versions:

```bash
npm install --package-lock-only
```

The workflow is the same for every npm, pnpm, uv or pip project that
[OSS IQ can scan](../getting-started.md#scan-your-project). In a project of your own, commit the lockfile or
`requirements.txt` first.

## Step 2: Create the workflow

Create the file `.github/workflows/dependency-quality-gate.yml`:

```yaml
name: Dependency Quality Gate

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  ossiq-scan:
    name: OSS IQ Dependency Scan
    runs-on: ubuntu-latest

    steps:
      - name: Checkout code
        uses: actions/checkout@v7

      - name: Set up Python
        uses: actions/setup-python@v7
        with:
          python-version: '3.12'

      - name: Install OSS IQ
        run: pip install ossiq

      # The security tier stops with an error when vulnerability data doesn't arrive
      - name: Run OSS IQ scan
        run: ossiq export --update-strategy security --output ossiq-report.json

      - name: Upload scan results
        uses: actions/upload-artifact@v7
        with:
          name: ossiq-report
          path: ossiq-report.json

      - name: Fail on known CVEs
        run: |
          FOUND=$(jq -r '
            .production_packages[], .development_packages[], .transitive_packages[]
            | select(.cve | length > 0)
            | "\(.package_name)@\(.installed_version): \(.cve | length) CVE(s)"
          ' ossiq-report.json)
          if [ -n "$FOUND" ]; then
            echo "Packages with known CVEs:"
            echo "$FOUND"
            exit 1
          fi

      - name: Fail on outdated packages
        env:
          MAX_LAG_DAYS: 365
        run: |
          FOUND=$(jq -r --argjson max "$MAX_LAG_DAYS" '
            .production_packages[], .development_packages[]
            | select(.time_lag_days > $max)
            | "\(.package_name)@\(.installed_version): \(.time_lag_days) days behind \(.latest_version)"
          ' ossiq-report.json)
          if [ -n "$FOUND" ]; then
            echo "Packages more than $MAX_LAG_DAYS days behind their latest version:"
            echo "$FOUND"
            exit 1
          fi
```

The last two steps are the gate:

- **Fail on known CVEs** checks every package, direct or transitive.
- **Fail on outdated packages** checks direct dependencies. It counts the days between the release of the
  installed version and the release of the latest one.

Both steps check the whole project, not only what a pull request changes. When someone publishes a CVE for a
package you already use, the next pull request fails, whatever it contains.

The workflow needs no secret for public packages. For a private registry, give the job
[the login your package manager uses](../private-registries/index.md).

## Step 3: Open a pull request that passes

Commit the project and the workflow to `main`:

```bash
git add package.json package-lock.json .github/workflows/dependency-quality-gate.yml
git commit -m "Add a dependency quality gate"
git push origin main
```

Then push a small change on a branch:

```bash
git checkout -b test-quality-gate
echo "Test" >> README.md
git add README.md
git commit -m "Test the quality gate"
git push origin test-quality-gate
```

On GitHub, open a pull request from that branch. The **OSS IQ Dependency Scan** check runs and passes. If it
fails, read its log: one of these packages can have a CVE that is newer than this page.

## Step 4: Require the check

A failed check doesn't stop anyone from merging until you require it. To require it,
[create a branch ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository#creating-a-branch-or-tag-ruleset)
with these settings:

| Setting | Value |
|---|---|
| Enforcement status | Active |
| Target branches | `main` |
| Branch protections | Require status checks to pass before merging, with the check `OSS IQ Dependency Scan` |

GitHub then refuses direct pushes to `main` too, unless the check has passed on that commit.

In a private repository, rulesets need a paid GitHub plan. Without one, skip this step: the check still shows its
result on every pull request.

## Step 5: See a CVE fail the check

Move `lodash` to an old release with known CVEs, on the same branch:

```bash
npm install --package-lock-only lodash@4.17.4
git add package.json package-lock.json
git commit -m "Use a vulnerable lodash"
git push origin test-quality-gate
```

This is safe to try. `--package-lock-only` changes only the two files, and the workflow reads them without
installing your dependencies.

The **Fail on known CVEs** step now fails and names the package:

```text
Packages with known CVEs:
lodash@4.17.4: 9 CVE(s)
```

Your count can differ, because new CVEs still come out for old releases. For the details of each one, open the
`ossiq-report` artifact on the run's summary page.

## Step 6: See an outdated package fail the check

Put `lodash` back, and add a `chalk` release from 2019 that has no known CVE:

```bash
npm install --package-lock-only lodash@latest chalk@2.4.2
git add package.json package-lock.json
git commit -m "Use an outdated chalk"
git push origin test-quality-gate
```

This time, the **Fail on outdated packages** step fails:

```text
Packages more than 365 days behind their latest version:
chalk@2.4.2: 2821 days behind 6.0.1
```

You have now seen the gate pass and fail for both reasons. Close the pull request without merging it.

## Adapt the gate

- **Change the limit.** Set `MAX_LAG_DAYS`, or compare `releases_lag` to count releases instead of days.
- **Ignore CVEs that have no fix yet.** Replace the first `select` with
  `select(any(.cve[]; .fixed_in | length > 0))`.
- **Find new CVEs between pull requests.** Add a `schedule` trigger to scan the default branch, such as once a
  week.
- **Fail on a supply-chain rule.** See
  [Fail a build on a policy violation](../how-to/set-a-supply-chain-policy.md#fail-a-build-on-a-policy-violation).

[JSON export](../reference/export-and-agent-format.md#json-export) lists every field you can check.

## What the gate can't see

- **CVEs in private packages.** Unless you allow it, OSS IQ doesn't send
  [a private package's name](../private-registries/limits.md#what-a-private-package-doesnt-get) to OSV. The
  package then passes the CVE step unchecked. A direct dependency like this has `is_private` set to `true` in the
  report.
- **Packages the scan leaves out**, such as a dependency on a Git URL or one your registry doesn't return. The
  report lists them in `ignored_packages`.
- **Release dates your registry doesn't give.** Without them, `time_lag_days` is `null`, and the package passes
  the outdated step.
