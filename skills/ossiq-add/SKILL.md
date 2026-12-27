---
name: ossiq-add
description: >-
  Use before adding any new package to a project: a new npm install, pnpm add, uv add or pip install, a new
  line in package.json or pyproject.toml, or a fix for a missing-module error. OSS IQ judges the package
  (allow, warn or block) before it is installed. Not for a package that is already installed and needs a
  newer version: use ossiq-upgrade.
---

# Add a package through OSS IQ

Run OSS IQ as `ossiq`. Not on PATH? Use `uvx ossiq` in its place. Run it from the project directory. Before you add any dependency,
run the gate and follow its verdict.

```bash
ossiq check <package>[@range] --format agent
```

The answer is one JSON object: `verdict`, `status`, `version`, a one-line `reason` and `warnings`. It starts
with `schema_version`; this skill reads version `1`, so stop and tell the engineer if you see another.

- `allow` (exit 0): install it with `ossiq add <package>[@range] --yes --format agent`. It prints the
  `version` it installed.
- `warn` (exit 0): tell the engineer the `reason` and ask before you install. Install only after they agree,
  with the same `add` command.
- `block` (exit 3): do not install. Tell the engineer the `reason`, which says why, and ask what they want.
  Never pass `--force`. Some blocks have a `status` of their own: `malware` means OSV lists the release as
  malicious, `not_found` means the name is not on the registry (often a mistyped or invented name),
  `quarantined` is the registry's word, and `deprecated` is the registry's or changelog IQ's. Any other
  `status`, even `maintained`, does not clear the package: a rule in the project's `.ossiq.yaml` can block it too.

Any other failure (an unreachable registry, an unreadable project) is an error with a hint: tell the engineer
and stop. It is not a verdict, so do not install by other means.

If the package is already installed and needs a newer version, use ossiq-upgrade.

## Dependencies change only through OSS IQ

Never edit a manifest or a lockfile by hand (`package.json`, `pyproject.toml`, `package-lock.json`,
`pnpm-lock.yaml`, `uv.lock`), and never run a package manager to change dependencies:
`npm install <pkg>`, `npm update`, `pnpm add`, `pnpm update`, `uv add`, `uv remove`, `uv lock --upgrade`,
`pip install`. A new package goes in through `ossiq add`, after `ossiq check`. A version change goes
through `ossiq upgrade`. If neither can do what is needed, tell the engineer instead of working around it. A hook may refuse such a command: follow the
reason it gives instead of trying another way.
