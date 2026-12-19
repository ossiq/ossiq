---
name: ossiq-upgrade
description: >-
  Use to update a project's dependencies, other than security-only fixes: "update the dependencies", "bump X",
  "X needs a newer version", a version conflict. OSS IQ plans the order of the updates and applies them one
  step at a time, with tests and a commit per step. For security fixes only use ossiq-security; to review
  without changing anything use ossiq-status.
---

# Upgrade dependencies through OSS IQ

Run OSS IQ as `{{ossiq}}`.{{path_note}} Run it from the project directory.

**The whole project.** Show the plan first, then start the session:

```bash
{{ossiq}} upgrade plan <project_path> --format agent
{{ossiq}} upgrade start <project_path> --test-command "<tests>" --format agent
```

`plan` lists the steps in order and what is held back, and changes nothing. Show the engineer what will move
before you start.

**One package** ("X needs a newer version"). First ask the engineer which tier to use. They are the
[update pyramid](https://ossiq.dev/recommendations/update-pyramid.html): `security`, `deprecation`, `standard`
(the default), `latest` and `cutting-edge`. Only `latest` and `cutting-edge` move another package across a
major version. Then aim at the range the task needs, show the path, and start it:

```bash
{{ossiq}} upgrade plan <project_path> --to <name>@<range> --update-strategy <tier> --format agent
{{ossiq}} upgrade start <project_path> --to <name>@<range> --update-strategy <tier> --test-command "<tests>" --format agent
```

The path holds the package, the peers it needs and the parents whose range rejects it, and pins each to the
exact version. The package can be one another package pulls in. When
`outcome` is `BLOCKED` (exit `3`), `message` names what stands in the way: tell the engineer and ask how to
go on. Never work around it.

Add `--update-strategy <tier>` to the whole-project commands too when the engineer picked one. For security
fixes only, use ossiq-security. A new package goes through ossiq-add.

{{session_loop}}

{{no_raw_installs}}

{{github_login}}
