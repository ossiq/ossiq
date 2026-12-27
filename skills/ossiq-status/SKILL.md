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
- **Held**: behind, and `.ossiq.yaml` keeps it there (`held` gives the reason).
- **no action needed**.

An entry with `held` is a package the team keeps where it is in `.ossiq.yaml`, and why. Report it as held, with
its CVEs, and don't suggest moving it.

Lead with CVEs (`cves`, with `severity`), then the rest. Pass `--update-strategy security` to see only what
the smallest security diff would move.

A `warnings` entry that says private packages are not checked against public advisories names packages OSS IQ
never sent to OSV. Their empty `cves` means unknown, not clean: never report them as free of CVEs.

To act: security fixes only, use ossiq-security; any other version change, use ossiq-upgrade. A new package
goes through ossiq-add.
