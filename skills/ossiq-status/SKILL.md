---
name: ossiq-status
description: >-
  Use to review a project's dependencies without changing anything: what is outdated, risky or worth
  updating, which have known CVEs, and what an upgrade would do. Read-only. To act on the answer, use
  ossiq-upgrade or ossiq-security.
---

# Review dependencies with OSS IQ

Run OSS IQ as `ossiq`. Not on PATH? Use `uvx ossiq` in its place. This skill only reads: it changes no file and installs nothing.

```bash
ossiq status <project_path> --format agent
ossiq upgrade plan <project_path> --format agent
```

`status` lists every direct dependency with a `next_action`, the most urgent first. `upgrade plan` shows the
steps an upgrade would take, in order, and what is held back. Both start with `schema_version`; this skill
reads version `1`, so stop and tell the engineer if you see another.

Summarize by `next_action`:

- **Check for the Fix**: a known CVE that `to` does not clear. `held_cve_fixes` names fixes that only the
  project's own release cutoff keeps out.
- **Review provenance**: the installed version breaks the supply-chain policy (`policy_violations`).
- **Find alternative**, **Consider alternative**: the package is gone, deprecated or abandoned, or winding down.
- **Check Release Notes**: a major version behind.
- **Update Immediately**: a minor or patch behind, or a recommended version exists.
- **Constrained. Check newer version**: the declared range admits no newer version.
- **Withheld by strategy**: nothing is wrong; the update tier admitted no reason to move it.
- **no action needed**.

Lead with CVEs (`cves`, with `severity`), then the rest. Pass `--update-strategy security` to see only what
the smallest security diff would move.

A `warnings` entry that says private packages are not checked against public advisories names packages OSS IQ
never sent to OSV. Their empty `cves` means unknown, not clean: never report them as free of CVEs.

To act: security fixes only, use ossiq-security; any other version change, use ossiq-upgrade. A new package
goes through ossiq-add.

## When OSS IQ asks for a GitHub login

A command that scans the project can stop with exit `75` and print a GitHub URL and a code on stderr. That is
a login waiting for approval, not a failure. Never ask the engineer for a token, and never put one on a command
line.

1. Show the engineer the URL and the code exactly as printed, and wait until they say they approved it.
2. Run `ossiq auth login --resume`. Exit `0` means logged in: run the command that stopped again. Exit `75`
   means it is not approved yet.
3. If it fails with "GitHub Login Expired", run `ossiq auth login --no-wait` for a new code and go back to
   step 1.

In CI, or on a machine without a system keyring, the engineer sets `OSSIQ_GITHUB_TOKEN` in the environment
instead.
