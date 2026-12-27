---
title: Reports and CI
description: "Share a scan as one HTML file, or export it as JSON and fail a build when a dependency has a known CVE."
---

# Reports and CI

Write a scan to an HTML file for people, or to a JSON file for your CI. No skill covers this job, but
your coding agent can run the same commands.

## Share an HTML report

`ossiq html` writes one file that opens in any browser:

```bash
ossiq html --output report.html
```

Sort the table by drift or severity to plan your work:

![HTML report with the version, CVE and next-action columns for each dependency](/_static/images/ossiq-html-report-2026-10-14.png)

To see which package pulls in which, open the **Transitive Dependencies** tab and select a node:

![Dependency tree in the HTML report, with the transitive packages under each direct dependency](/_static/images/ossiq-html-transitive-dependencies-2026-10-14.png)

## Fail a build on known CVEs

A scan that finds CVEs still exits with status 0, so your CI has to check the result. These two commands
fail the job when any package, direct or transitive, has a known CVE:

```bash
ossiq export --update-strategy security --output scan.json
jq -e '[.production_packages[], .development_packages[], .transitive_packages[] | .cve[]?] | length == 0' scan.json
```

Keep `--update-strategy security`. With it, `export` fails when the vulnerability data doesn't arrive.
Without it, that scan looks the same as a clean one.

For a complete workflow, follow the
[GitHub Actions tutorial](../tutorials/tutorial-github-actions.md).

## More details

- [Why missing data is not a clean result](../recommendations/partial-data.md)
- [Every field of the JSON export](../reference/export-and-agent-format.md#json-export), and
  [what stays the same across releases](../reference/stability.md#export-schema-stability)
- [Every column of the HTML report](../reference/reports.md#html-report)
