---
title: Supply-chain policy for npm and Python packages
description: "Commit a .ossiq.yaml with your cooldown, build and source rules and per-package exceptions, so plan, status, add and the MCP tools refuse versions that lack the evidence you require."
---

# Set a supply-chain policy

Commit a `.ossiq.yaml` to your project. Then `upgrade`, `status`, `add` and the MCP tools stop
recommending versions that are too new, or that lack the build or source evidence you require.
The build and source rules hold on every machine and in CI. A developer can still change the
cooldown with a flag or a setting of their own.

A stolen registry token is a known way to publish a malicious version. The attacker can publish,
but cannot reproduce the build pipeline the project normally uses. A version with less evidence
than its predecessors is the sign. For more on these attacks, see
[The Poisoned Well](https://ossiq.dev/journal/the-poisoned-well-ai-supply-chain-attacks.html).

## Add a policy to your project

Create `.ossiq.yaml` in the project root and commit it. CI reads it from the checkout, and so does
everyone who scans the project.

```yaml
# .ossiq.yaml
version: 1

policy:
  cooldown:
    days: 7                       # hold back releases younger than 7 days
  build:
    minimum: provenance           # refuse a version with no signed build attestation
    no-downgrade: true            # refuse a version with less build evidence than an earlier one
  source:
    minimum: protected-history    # refuse a package whose repository lets history be rewritten
```

A build or source rule is off until you set it. Without `policy.cooldown.days`, the cooldown stays
at its default of 7 days.

OSS IQ looks for the file in the project directory, then in each parent directory, and stops at the
first directory that holds a `.git`. A monorepo's root file therefore covers `ossiq status packages/web`.

OSS IQ rejects a file it can't read: an unknown key, a value a rule can't take, or a missing
`version`. The command stops with an "Invalid policy file" message that names each entry
(`policy.build.minimum`) and what is wrong with it. A mistyped key never switches a rule off
unnoticed.

## Choose the rules

| Key | Values | A version or package breaks it when |
|---|---|---|
| `policy.cooldown.days` | A whole number; `0` is no cooldown | The version is younger than that many days. A flag, `OSSIQ_COOLDOWN_PERIOD` or the config file beats this value, so a developer can still pass `--cooldown-period`. A CVE or an end-of-life package [lifts the cooldown](../reference/update-rules.md#cve-and-end-of-life-bypass). |
| `policy.build.no-downgrade` | `true`, `false` | A version has less [build evidence](#build-evidence) than an earlier version in the same major line. Order is publish date. A stable version is compared with earlier stable versions only; a prerelease with everything earlier. |
| `policy.build.minimum` | `none` (default), `provenance`, `trusted-publisher` | A version has less build evidence than the value. |
| `policy.source.minimum` | `version-controlled`, `protected-history`, `reviewed` | The package's source repository protects its default branch less than the value ([source levels](#source-levels)). Direct dependencies only. |
| `policy.exceptions` | A list of [exceptions](#allow-a-known-exception) | Never. Each one lifts the rules it names. |

Turn on `policy.build.no-downgrade` first. It asks nothing of packages that never had build
evidence, so it flags only the ones that lost it.

### Build evidence

OSS IQ reads the evidence from the registry's own record of each version.

| Tier | npm | PyPI |
|---|---|---|
| `none` | No provenance attestation | No attestation on one or more of the version's files |
| `provenance` | A signed provenance attestation | Not used: PyPI accepts attestations only from trusted publishing |
| `trusted-publisher` | An attestation, and the publish went through npm's trusted-publisher flow (OIDC) | An attestation on every file of the version |

The *Bld* column of `status --full` shows the tier of the installed version as a level: `L2` for
`trusted-publisher`, `L1` for `provenance` and `L0` for `none`. The
[HTML report](../reference/reports.md#html-report) shows the words `trusted`, `attested` and `none`.

### Source levels

OSS IQ asks [changelog IQ](../reference/configuration.md#data-sources) which protections each direct
dependency's repository has on its default branch. The answer describes the branch as it is now.

| Level | The default branch |
|---|---|
| `version-controlled` | Allows a force-push or deletion |
| `protected-history` | Blocks force-pushes and deletion |
| `reviewed` | Blocks force-pushes and deletion, and requires a pull request with at least one approval |

The *Src* column of `status --full` shows `L1` for `version-controlled`, `L2` for `protected-history` and `L3` for
`reviewed`. The HTML report shows `vcs`, `protected` and `reviewed`.

## See what the policy does

No update moves a package to a version that breaks a build or source rule, even to fix a CVE. To go
past the policy yourself, pass `--override` to `upgrade plan` or `--force` to `add`. What you see
depends on the command.

| Where | What changes |
|---|---|
| `upgrade plan` and every `upgrade` step | The version is left out. For a direct dependency, the plan lists it under *Held by your supply-chain policy* with the reason. |
| `status` | When the installed version breaks a rule, a `↳ policy:` line gives the reason and *What's Next* reads **Review provenance**. The same label appears when the policy refused a newer version and nothing else is left to recommend. With `--full`, the column for the rule that failed also turns red: `✗L0` in *Bld* for a build rule, `✗L1` in *Src* for the source rule. The HTML report flags the same two columns, *Build* and *Source*. |
| `check`, `add`, `info` for a package you haven't installed, and the MCP tools `ossiq_check` and `ossiq_evaluate_dependency` | If an older version passes, OSS IQ recommends that one instead. If none does, or you name a version that breaks a rule, the critical `POLICY_VIOLATION` warning gives the reason. `check` then returns `block`, and `add` stops unless you pass `--force`, both with exit status 3. `ossiq_evaluate_dependency` answers `do not install`. |
| `update-context` and the MCP tool `ossiq_update_context` | A target that breaks a rule gets the verdict `policy_violation`. Only `vulnerable` outranks it, and the reasons name the rule either way. [`policy_refusals`](../reference/export-and-agent-format.md#update-context-comparison) lists the other releases the policy refuses on the way to it. |
| JSON export (schema `1.7` and later) and agent format | `policy_violations` lists why the installed version breaks the policy, and `next_action` reads `Review provenance`. An export with `--full` also carries `build_provenance` and `source_level`. |

For example, requiring `reviewed` repositories holds back four updates in the `project1` test
project:

```text
Held by your supply-chain policy — newer versions exist, but the policy in .ossiq.yaml rules them out:
  Package        Refused    Why
  @types/node    26.6.12    source repository is protected-history, below the required reviewed
  i18n           0.15.4     source repository is version-controlled, below the required reviewed
  mustache       4.2.0      source repository is version-controlled, below the required reviewed
  vue            3.5.48     source repository is protected-history, below the required reviewed
```

`mustache` has no provenance on any version, so `policy.build.minimum: provenance` stops
`ossiq add mustache`:

```text
╭────────────────────────────────────── ⚠  WARNINGS ───────────────────────────────────────╮
│   ✗  [POLICY_VIOLATION]  Version 4.2.0 breaks your supply-chain policy: no provenance,   │
│ below the required provenance                                                            │
│   !  [MAINTENANCE_ABANDONED]  Maintenance: its upstream project looks abandoned          │
│ (changelog IQ)                                                                           │
│                                                                                          │
╰──────────────────────────────────────────────────────────────────────────────────────────╯
...
╭──────────────────────────────── Blocked ─────────────────────────────────╮
│ Package 'mustache' has critical warnings. Use --force to proceed anyway. │
╰──────────────────────────────────────────────────────────────────────────╯
```

### Fail a build on a policy violation

A scan exits with status 0 even when an installed version breaks a rule, so your CI has to check the
result. These two commands fail the job when any package, direct or transitive, breaks the policy:

```bash
ossiq export --output scan.json
jq -e '[.production_packages[], .development_packages[], .transitive_packages[] | .policy_violations[]?] | length == 0' scan.json
```

## Allow a known exception

List an exception for a package that you have reviewed and accept. Each one lifts the rules it
names for the releases it matches:

```yaml
# .ossiq.yaml
version: 1
policy:
  build:
    minimum: provenance
  exceptions:
    - package: chokidar
      versions: ["4.0.3"]       # omit for every version
      rules: [build]            # omit for every rule: cooldown, build, source
      reason: Published without provenance, unlike 4.0.1; we compared the two by hand.
      expires: 2027-12-31       # optional; the last day the exception holds

    - package: "@myorg/*"       # a glob over registry names
      rules: [cooldown]
      reason: Our own packages; we release and consume them the same day.

    - package: legacy-package
      reason: Its repository allows force-pushes; accepted until we replace the package.
```

| Key | Required | Meaning |
|---|---|---|
| `package` | yes | A registry name, or a glob such as `@myorg/*`. Write npm names as the registry lists them, scoped names included. For PyPI, `Typing_Extensions` and `typing-extensions` are the same entry. |
| `reason` | yes | Why the exception exists. A reviewer reads this in the pull request that adds it. |
| `versions` | no | Exact versions, spelled as the registry lists them and quoted so YAML keeps them as strings. Without it, every version. |
| `rules` | no | `cooldown`, `build` or `source`. Without it, all three. |
| `expires` | no | A date, `YYYY-MM-DD`. After that day the rules apply again, and each scan warns that the exception expired. |

An exception for `build` leaves the same release's `source` and `cooldown` rules in force. A
release that an exception covers still counts as history for `no-downgrade`, so it can't hide a
downgrade in the releases after it.

## Tune the install gate

`ossiq check` and `ossiq add` stop a package on some health signals and only warn on others. A `gate`
block in `.ossiq.yaml` changes which, and can name packages to always allow or always deny:

```yaml
# .ossiq.yaml
version: 1
gate:
  block: [lookalike, abandoned]   # stop the install
  warn: [deprecated]              # only warn
  allow: ["request"]              # ignore these signals for these names
  deny: ["left-pad", "@legacy/*"] # never install these
```

`block` and `warn` take these signals. A signal can't be in both lists:

| Signal | Raised when | By default |
|---|---|---|
| `deprecated` | changelog IQ judges the upstream project deprecated | block |
| `single-version` | the package has one stable version | block |
| `abandoned` | changelog IQ judges the upstream project abandoned | warn |
| `winding-down` | changelog IQ judges its activity is winding down | warn |
| `lookalike` | changelog IQ finds the name close to a popular package | warn |
| `single-maintainer` | one person maintains the package | warn |
| `cooldown` | the latest release is inside the cooldown | warn |

`allow` and `deny` take names and globs over names, without regard to case:

- **`allow`** drops every signal in the table except `cooldown`, and a registry deprecation, such as
  npm's on `request`. It never lifts malware, a missing name or a quarantine. Your
  [supply-chain rules](#choose-the-rules) and the cooldown still apply; waive them with an
  [exception](#allow-a-known-exception). CVEs still give `warn`.
- **`deny`** blocks the name, even when `allow` matches it too.

Malware, a missing name, a quarantine, a registry deprecation and a broken supply-chain rule block
whatever `block` and `warn` say. The gate decides installs only. It doesn't change what `upgrade plan` and the `upgrade` steps recommend.

## What a policy does not do

- **It does not verify attestations.** OSS IQ reads the evidence npm and PyPI report. Both
  registries check an attestation's signature at upload, and OSS IQ doesn't repeat that check.
- **It treats missing data as a pass.** When the registry or changelog IQ can't say, the *Bld* or
  *Src* cell shows `—`, and no rule fires. The scan's data completeness warning names what changelog IQ
  couldn't read. It doesn't name attestation data that a package index leaves out.
- **It believes your mirror.** If an npm mirror drops attestations from its metadata, every version
  reads as `none`, and `policy.build.minimum` refuses them all.
- **It reports the repository as it is now.** The source level describes the default branch today, not
  on the day of a build. changelog IQ counts classic GitHub branch protection as blocking force-pushes,
  because GitHub shows that setting only to repository admins.
- **The solver still prefers older transitive releases.** A cooldown exception stops `upgrade plan`
  from holding a release. It doesn't change which transitive release the solver picks.
- **It governs OSS IQ, not your package manager.** `npm install` and `uv add` still install
  whatever you tell them to. The policy changes what OSS IQ recommends and writes.
- **It judges transitive dependencies by build evidence only.** The source rule covers direct
  dependencies. OSS IQ skips a transitive version the policy rules out, but `upgrade plan` doesn't name it.
- **It doesn't judge a dependency that an update adds.** `upgrade plan` lists the new packages an updated
  package requires. It doesn't check them against the policy, and it doesn't list what they require in
  turn. [Check the export](#fail-a-build-on-a-policy-violation) after the update.

## Related

- [Configuration](../reference/configuration.md#project-policy-file) lists every key in `.ossiq.yaml` and how the cooldown ranks against flags and environment variables.
- [Status report](../reference/reports.md#dependency-table) describes the *Build* and *Source* columns.
- [Verify a release](verifying-a-release.md) shows how to check a specific artifact's signed provenance yourself.
