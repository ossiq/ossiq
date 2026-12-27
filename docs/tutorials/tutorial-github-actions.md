---
title: Set up a GitHub Actions quality gate
description: "Build a GitHub Actions workflow that scans every pull request with OSS IQ and fails it on known CVEs or dependencies that are too far behind."
---

# Set up a GitHub Actions quality gate

In this tutorial, you will create a GitHub Actions workflow that automatically scans your project's dependencies with OSS IQ and blocks pull requests that introduce security vulnerabilities or severely outdated packages. By the end, you'll have a working quality gate that protects your main branch from risky dependency changes.

**What you'll build:**

A CI workflow that:

- Runs OSS IQ on every pull request
- Exports dependency metrics to JSON
- Fails the build if any CVEs are detected or if dependencies are too far behind

**Prerequisites:**

- A GitHub repository with a JavaScript (npm or pnpm) or Python (uv/pip) project
- Basic familiarity with GitHub Actions

**Time to complete:** 15-20 minutes

---

## Step 1: Prepare Your Repository

Use a repository with a project that OSS IQ can [scan](../getting-started.md#scan-your-project), and
commit its lockfile. For a two-line gate, see
[Reports and CI](../basics/reports-and-ci.md#fail-a-build-on-known-cves).

If you're starting fresh or want to follow along exactly, create a simple `package.json`:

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

Run `npm install` to generate the lockfile.

---

## Step 2: Create the Workflow File

Now let's create the GitHub Actions workflow that will run OSS IQ on every pull request.

Create the file `.github/workflows/dependency-quality-gate.yml`:

```yaml
name: Dependency Quality Gate

on:
  pull_request:
    branches: [main]

jobs:
  ossiq-scan:
    name: OSS IQ Dependency Scan
    runs-on: ubuntu-latest

    steps:
      - name: Checkout code
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install OSS IQ
        run: pip install ossiq

      - name: Run OSS IQ scan
        run: |
          # The security tier stops with an error when vulnerability data doesn't arrive
          ossiq export \
            --update-strategy security \
            --output=ossiq-report.json \
            .

      - name: Upload scan results
        uses: actions/upload-artifact@v4
        with:
          name: ossiq-report
          path: ossiq-report.json

      - name: Check for critical issues
        run: |
          echo "Checking OSS IQ results..."

          # Extract metrics from JSON report
          # .summary.total_cves counts direct dependencies only, so count every package here
          ALL='[.production_packages[], .development_packages[], .transitive_packages[]]'
          TOTAL_CVES=$(jq "$ALL | map(.cve // [] | length) | add // 0" ossiq-report.json)
          PACKAGES_WITH_CVES=$(jq "$ALL | map(select(.cve // [] | length > 0)) | length" ossiq-report.json)
          PACKAGES_OUTDATED=$(jq '.summary.packages_outdated' ossiq-report.json)
          TOTAL_PACKAGES=$(jq '.summary.total_packages' ossiq-report.json)

          echo "📊 Scan Summary:"
          echo "   Direct dependencies: $TOTAL_PACKAGES"
          echo "   Packages with CVEs: $PACKAGES_WITH_CVES"
          echo "   Outdated packages: $PACKAGES_OUTDATED"

          # Fail if any CVEs are found
          if [ "$TOTAL_CVES" -gt 0 ]; then
            echo ""
            echo "❌ FAILED: Found $TOTAL_CVES CVE(s) in dependencies"
            echo ""
            echo "Packages with vulnerabilities:"
            jq -r "$ALL | .[] | select(.cve // [] | length > 0) | \"  - \(.package_name)@\(.installed_version): \(.cve | length) CVE(s)\"" ossiq-report.json
            exit 1
          fi

          # Check for severely outdated packages (default: 365 days)
          MAX_LAG_DAYS=${MAX_LAG_DAYS:-365}
          SEVERELY_OUTDATED_COUNT=$(jq "(.production_packages + .development_packages) | map(select(.time_lag_days != null and .time_lag_days > $MAX_LAG_DAYS)) | length" ossiq-report.json)

          if [ "$SEVERELY_OUTDATED_COUNT" -gt 0 ]; then
            echo ""
            echo "❌ FAILED: Found $SEVERELY_OUTDATED_COUNT package(s) more than $MAX_LAG_DAYS days behind latest"
            echo ""
            echo "Severely outdated packages:"
            jq -r "(.production_packages + .development_packages) | .[] | select(.time_lag_days != null and .time_lag_days > $MAX_LAG_DAYS) | \"  - \(.package_name): \(.time_lag_days) days behind\"" ossiq-report.json
            exit 1
          fi

          echo ""
          echo "✅ PASSED: No critical issues detected"
```

This workflow:

1. **Triggers on pull requests** to the main branch
2. **Installs OSS IQ** using pip
3. **Needs no token or secret.** The scan reads the registry, OSV, EPSS and
   [changelog IQ](https://changelogiq.dev/), none of which asks for a login
4. **Exports a JSON report** containing all dependency metrics
5. **Uploads the report** as a build artifact for later review
6. **Checks for CVEs** in direct and transitive dependencies, and fails the build if any are found
7. **Blocks severely outdated packages** that are more than a year old

---

## Step 3: Test Your Quality Gate

Commit and push the workflow file:

```bash
git add .github/workflows/dependency-quality-gate.yml
git commit -m "Add OSS IQ dependency quality gate"
git push origin main
```

Now create a test pull request to see the workflow in action:

```bash
git checkout -b test-quality-gate
# Make any small change to trigger the workflow
echo "# Test" >> README.md
git add README.md
git commit -m "Test quality gate"
git push origin test-quality-gate
```

Open a pull request on GitHub. You should see the "Dependency Quality Gate" check running. If your dependencies have no CVEs and are not severely outdated, the check will pass with a green checkmark.

---

## Step 4: See It Fail

Let's intentionally add a vulnerable or outdated dependency to verify the quality gate blocks it.

### Testing CVEs

Update your `package.json` to include an old version of `lodash` with known vulnerabilities:

```json
{
  "name": "quality-gate-demo",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "4.17.4",
    "express": "^4.18.2"
  }
}
```

:::{note}
`lodash@4.17.4` has several known CVEs including prototype pollution vulnerabilities.
This is a safe way to test your quality gate.
:::

Run `npm install` to update the lockfile, then commit and push:

```bash
npm install
git add package.json package-lock.json
git commit -m "Downgrade lodash (testing quality gate)"
git push origin test-quality-gate
```

The workflow will now fail with output similar to:

```
📊 Scan Summary:
   Direct dependencies: 2
   Packages with CVEs: 1
   Outdated packages: 2

❌ FAILED: Found 9 CVE(s) in dependencies

Packages with vulnerabilities:
  - lodash@4.17.4: 9 CVE(s)
```

The pull request will be blocked from merging until the vulnerability is resolved.

### Testing Outdated Packages

Revert the vulnerable `lodash`, and add an old release without known CVEs, such as `chalk@2.4.2`:

```json
{
  "name": "quality-gate-demo",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "^4.17.21",
    "express": "^4.18.2",
    "chalk": "2.4.2"
  }
}
```

Commit this change and push it. The workflow will fail again, but this time with a message about the package being outdated:

```
📊 Scan Summary:
   Direct dependencies: 3
   Packages with CVEs: 0
   Outdated packages: 2

❌ FAILED: Found 1 package(s) more than 365 days behind latest

Severely outdated packages:
  - chalk: 2821 days behind
```

---

## Next Steps

With the gate working, you can:

- **Adjust thresholds**: Modify `MAX_LAG_DAYS` or add checks for `releases_lag` to match your team's standards
- **Add notifications**: Send Slack or email alerts when scans fail
- **Generate reports**: Use `ossiq html` for detailed HTML reports
- **Scan on schedule**: Add a `schedule` trigger to catch new CVEs in existing dependencies

For more details on OSS IQ's metrics and what they mean, see the [Explanation](../explanation/index.md) documentation.
