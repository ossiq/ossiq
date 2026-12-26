---
name: ossiq-security
description: >-
  Use to fix known vulnerabilities in a project's dependencies, and nothing else: a CVE, an audit alert, a
  Dependabot or npm audit finding, "security fixes only". OSS IQ moves the smallest set of packages that clears
  the exploitable CVEs, one step at a time, with tests and a commit per step, and names the CVEs it leaves open.
  For other version changes use ossiq-upgrade.
---

# Security fixes through OSS IQ

Run OSS IQ as `{{ossiq}}`.{{path_note}} Run it from the project directory. Only the `security` tier moves
packages here, and only to clear a CVE with an EPSS of 0.005 or more, or with no score. Show the plan first, then start the session:

```bash
{{ossiq}} upgrade plan <project_path> --update-strategy security --format agent
{{ossiq}} upgrade start <project_path> --update-strategy security --test-command "<tests>" --format agent
```

- **CVEs the plan leaves open.** Read `open_cves` in the `plan` answer, before you start. Each item names a
  `package`, the `version` it will have, the advisory `ids` and `fix_versions`, and a `reason`:
  `below_threshold` (too unlikely to be exploited for this tier to move), `held` (a fix exists and the plan does
  not take it) or `no_fix`. Tell the engineer which CVEs stay and why. To fix one they ask for, use
  `upgrade plan <project_path> --to '<package>@<range with the fix>'`.
- **Held CVE fixes.** Read `held_cve_fixes` in the `plan` answer, before you start. Each item is a fix that the
  project's own release cutoff refuses (uv `exclude-newer`, pnpm `minimumReleaseAge`, npm `min-release-age`).
  It names the `package`, the `fix` release and the CVE ids it clears (`fixes`). **Ask the engineer before you
  exempt one**: it lifts their own supply-chain control. Tell them the fix, the CVEs and the setting it writes
  (`exception_setting`). For each fix they approve, add `--override <package>==<fix>` to the `start` command.
  Decide before `start`: once a session is open, `start` refuses to run. Never edit `exclude-newer` or
  `minimumReleaseAge` yourself.
- **Incomplete vulnerability data.** When `plan` or `start` refuses because advisory data is incomplete, stop
  and tell the engineer. Do not pass `--allow-partial` unless they ask for it: an answer built on missing data
  can look clean when it is not.
- **Private packages.** OSS IQ does not send private package names to public advisories unless `.ossiq.yaml`
  allows it, so it cannot see their CVEs. When you report, never call the project free of CVEs: name the CVEs
  the steps cleared.

Then follow the session loop. Each package in `step.packages` carries `cves` and `is_security`.

{{session_loop}}

{{no_raw_installs}}
