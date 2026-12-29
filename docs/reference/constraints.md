---
title: npm overrides, uv constraint-dependencies and package aliases
description: "The five constraint types OSS IQ reports, how it reads a package declared in several places, pip ranges and constraint files, uv constraint and override settings and npm and pnpm overrides, and how it tracks package aliases."
---

(constraint-provenance)=
# Constraints, overrides and aliases

**An override forces the version of a package, whatever the packages that depend on it ask for. A
constraint only narrows the versions the resolver can pick.** npm and pnpm have `overrides`. uv has both:
`override-dependencies` forces a version, and `constraint-dependencies` narrows the range without adding
the package as a direct dependency.

OSS IQ records which of them controls a dependency in `constraint_info`. Part of the
[reference](../reference.md).

Most packages are installed the normal way: a manifest declares them, the resolver picks a
version, and the lockfile records it. This page covers the other cases. For why they matter, see
[Constraint provenance](../explanation/held-updates.md#constraint-provenance).

| You have | Go to |
|---|---|
| A `constraint_type` value | [The five constraint types](#the-five-constraint-types) |
| A package in more than one dependency section | [A package declared in several places](#declared-in-several-places) |
| A range in `requirements.txt` | [pip: ranges without a lockfile](#pip-ranges) |
| A `-c constraints.txt` line | [pip: `-c` constraint files](#pip-constraint-files) |
| `constraint-dependencies` or `override-dependencies` | [uv: constraints and overrides](#uv-constraints-and-overrides) |
| An `overrides` block in `package.json` or `pnpm-workspace.yaml` | [npm and pnpm: `overrides`](#npm-overrides) |
| An `npm:<name>@<range>` specifier | [npm and pnpm: package aliases](#npm-package-aliases) |

(declared-in-several-places)=
## A package declared in several places

**Every section counts: the declared range is what all of a package's declarations admit together.** This
covers the dependency sections of `package.json`, and `dependencies`, extras and groups in `pyproject.toml`.

| You declare | OSS IQ reads | What follows |
|---|---|---|
| `>=2` in `dependencies`, `==2.31.0` in a dev group | `==2.31.0` | The package is pinned. It moves only as [a pin does](commands.md#plan-and-apply) |
| `^18.2.0` in `devDependencies`, `>=17` in `peerDependencies` | Both together | `standard` stays on 18 |
| Two lines that markers or `conflicts` keep apart, one of which excludes the installed version | The one that admits it | The other line stays as you wrote it |

When a step moves the package, OSS IQ rewrites each declaration by
[its own row](../recommendations/the-cycle.md#how-a-step-is-written). An override stays as you wrote it.
A project without a lockfile is read from one section for each package.

## The five constraint types

When several rules apply to one package, the highest wins: `OVERRIDE` > `ADDITIVE` > `PINNED` >
`NARROWED` > `DECLARED`.

| `ConstraintType` | Meaning | Set by | What it signals |
|---|---|---|---|
| `OVERRIDE` | A setting forces a version, whatever the dependency graph declares | npm and pnpm `overrides`; uv `override-dependencies` | Removing or changing the override is the only fix |
| `ADDITIVE` | A separate setting narrows the allowed range without adding the package as a direct dependency | uv `constraint-dependencies` | Whoever owns that setting controls the update |
| `PINNED` | Exactly one version is allowed: `==x.y.z` (PyPI) or a bare `x.y.z` (npm) | An exact pin in the manifest | Automatic updates are blocked |
| `NARROWED` | A range with an upper bound: `>=x <y`, `~=x`, `==x.*` or a compound specifier | An upper bound in the manifest | The bound excludes newer versions |
| `DECLARED` | A loose specifier: any version, caret (`^x`), tilde (`~x`) or lower bound only (`>=x`) | The default | No constraint beyond normal resolution |

The same values appear as `constraint_type` in the
[JSON export](export-and-agent-format.md#constraint-fields), as node colors in the
[HTML report](reports.md#html-report), and as *Constraint Type* in
[`ossiq info`](reports.md#policy-compliance). `ConstraintSource` also carries:

| Field | Meaning |
|---|---|
| `source_file` | File that introduced a non-`DECLARED` constraint |
| `scope_path` | Ancestor chain a scoped npm or pnpm override applies under; `None` for a flat override |
| `override_key` | The key of the npm or pnpm override rule that governs the package; `None` on uv |
| `override_value` | What the override forces: the value of the npm or pnpm rule, or the version specifier of the uv entry (`a direct URL` when it names one) |

(pip-ranges)=
## pip: ranges without a lockfile

pip writes no lockfile, so OSS IQ doesn't know which version a range in `requirements.txt` gave you. **It
reads a range as the newest stable release that the range and your `-c` files admit.** So a package inside
its range has nothing to upgrade.

When a step has to widen a range, OSS IQ ends it at the version it installs, such as `toml>=0.9,<=0.10.2`. A
fresh install then gets no newer release. [`upgrade.raise-caps-to`](configuration.md#project-policy-file)
changes that.

A range that a step doesn't widen stays as you wrote it. With `>=2.0`, a later `pip install` can pick a newer
release than the one OSS IQ judged. Pin with `==` to fix the version.

(pip-constraint-files)=
## pip: `-c` constraint files

pip's [`-c` flag](https://pip.pypa.io/en/stable/reference/requirements-file-format/) in `requirements.txt` references a separate constraints file. Packages listed there are not installed as direct dependencies. They only narrow the versions pip can pick.

```text
# requirements.txt
-c constraints.txt
requests==2.31.0
```

OSS IQ follows nested `-c` includes and skips circular ones. A constraint caps the range of a package and
doesn't change its `constraint_type`, because the `requirements.txt` line is still yours to edit. OSS IQ
recommends no release past the cap. If a CVE fix is past it, check the constraints file.

(uv-constraints-and-overrides)=
## uv: `constraint-dependencies` and `override-dependencies`

uv exposes two settings under `[tool.uv]` in `pyproject.toml`:

- [`constraint-dependencies`](https://docs.astral.sh/uv/reference/settings/#constraint-dependencies) — PEP 508 specifiers that narrow allowed versions without adding direct dependencies. These map to `ConstraintType.ADDITIVE`.
- [`override-dependencies`](https://docs.astral.sh/uv/reference/settings/#override-dependencies) — PEP 508 specifiers that force a version regardless of what the dependency graph declares. These map to `ConstraintType.OVERRIDE`.

```toml
# pyproject.toml
[tool.uv]
constraint-dependencies = ["h11>=0.14.0"]
override-dependencies = ["urllib3==1.26.18"]
```

The distinction matters: a `constraint-dependencies` entry cooperates with the normal resolver — it adds a lower bound, an upper bound, or an exclusion. An `override-dependencies` entry *overrules* it. If a package under `override-dependencies` is later found vulnerable in the forced version, no amount of updating its parents will help — the override itself is the thing to remove.

Both lists are read from `pyproject.toml` at scan time. Matched packages in the resolved dependency tree are tagged accordingly, with `source_file` set to `pyproject.toml`.

An `override-dependencies` entry *you* wrote holds back every release it doesn't admit. With `urllib3==2.5.0`, `ossiq upgrade plan` lists `urllib3@2.8.1` under *Held by overrides you wrote*, because uv would refuse to install it. With `urllib3>=2,<3`, the update goes through. OSS IQ never rewrites your entry: update or remove it to let the release through.

(npm-overrides)=
## npm and pnpm: `overrides`

npm's [`overrides`](https://docs.npmjs.com/cli/v9/configuring-npm/package-json#overrides) field in `package.json` forces a specific version (or range) for a matching package anywhere in the dependency tree, regardless of what each package's own `dependencies` declaration says.

```json
// package.json
{
  "overrides": {
    "semver": "^7.5.2",
    "lodash": {
      "dot-prop": "^6.0.1"
    }
  }
}
```

OSS IQ reads the `overrides` block from `package.json` (npm does not copy it into `package-lock.json`) and tags every installed copy of a matching package with `ConstraintType.OVERRIDE`, adding an `overridden` category to its `categories` list.

pnpm reads `overrides` from `pnpm-workspace.yaml`, or from the `pnpm` field of `package.json` in pnpm 9 and 10, and records them at the top of `pnpm-lock.yaml`. OSS IQ reads them from the lockfile. pnpm writes a scoped rule as one flat key, `"debug@4>ms": "2.1.3"`, and OSS IQ treats it like npm's nested form.

A *scoped* override forces a version only when the package appears as a dependency of a specific parent. For these, the `scope_path` field on `ConstraintSource` records the ancestor chain. In the preceding example, `dot-prop` carries `scope_path: ["lodash"]`: the override applies only when `lodash` pulls in `dot-prop`. A flat override like `semver` has `scope_path: null`.

The `scope_path` matters for remediation: a scoped override targeting `dot-prop` inside `lodash` does not affect `dot-prop` when pulled in by other packages. Removing it may leave `dot-prop` under `lodash` unprotected, or free it to resolve a patched version — depending on which direction the version was being forced.

### A rule may be keyed to a version range

`"minimatch@^9.0.0": "9.0.9"` forces only the edges whose range overlaps `^9.0.0`; a nested `minimatch` 10 elsewhere in the tree is left alone. OSS IQ marks each installed copy the rule governs — one the version sits inside the key of, or already at the value of — and records the rule's key and value on `ConstraintSource` (`override_key`, `override_value`). A `$name` value follows the root dependency of that name.

### Overrides decide whether an update is possible

npm nests a further copy of a package when a dependent's range cannot share the installed one, so an ordinary requirement never stops an update. An override does: it forces one version whatever the dependent declares. When a candidate needs a version an override *you* wrote rules out, the release is rejected and the override is named (`@vue/shared is held by an override in package.json`), and `upgrade plan` lists it under *Held by overrides you wrote*. OSS IQ never rewrites those; update or remove them to let the release through. An override OSS IQ wrote itself (recorded under `ossiq:metadata`) moves with the candidate instead, together with every other override that candidate's packages pin to each other.

### An override OSS IQ wrote is not flagged

OSS IQ records the rules it writes under `ossiq:metadata` in `package.json` (npm and pnpm) or `[tool.ossiq.metadata]` (uv). While a rule still holds the recorded value, it is OSS IQ's to move. On npm and pnpm, `ossiq upgrade` retires it and writes a fresh rule for the new version. On uv, it changes the version in the entry. So `status` shows no `⚑ override` marker for it, the Peer Constraint Status table reads `✓ satisfied` instead of `✓ via override`, and the HTML report draws the package as a plain dependency. `ossiq info` still names the rule, as `OVERRIDE (written by OSS IQ, from package.json)`. A rule you wrote, or edited since OSS IQ did, is yours and stays flagged. The JSON export keeps `constraint_type` at `OVERRIDE` and adds `constraint_ossiq_authored`.

### OSS IQ removes its own overrides once nothing needs them

On npm and pnpm, `ossiq upgrade` removes an override it wrote when that override no longer keeps any package at its version. This is a step of its own, before any package moves. `status` counts these as *Overrides written by OSS IQ and no longer needed*. That is the case when:

- nothing in the tree installs the package any more;
- every package that requires it pins that exact version, as `vue-i18n` does with its `@intlify/*` family;
- the ranges that require it start past the override's key. `"ms@2.0.0": "2.1.3"` does nothing for a package that asks for `^2.1.3`.

An override stays while the declared ranges also admit another version. The lockfile alone would hold the installed one, and deleting the lockfile would let it move. So `npm ci` and `pnpm install --frozen-lockfile` keep working after the cleanup, and an install without a lockfile picks the same versions as it would have with the removed override.

An override you wrote, or edited since OSS IQ did, is never removed. On uv, OSS IQ removes no `override-dependencies` entry: take it out yourself.

### Peers are held to what the package declares, overrides or not

npm applies `overrides` to peer edges too. With `"typescript": "$typescript"`, npm installs the version your manifest names beside `@typescript-eslint/*` even when their peer range stops below it, and reports no `ERESOLVE`: the override silences npm's check, it does not make the pair compatible. OSS IQ reads the ranges packages *declare*, not the ones an override leaves them with, so it keeps refusing that release (see *Held by peer dependencies* in the [Recommendations](../recommendations/catalogue.md#the-non-recommendations)). An override whose only job was to quiet that check can be removed.

### Family moves are keyed to a range

When OSS IQ moves a whole lockstep family it writes the key as the range from the old version to the new, `"@vue/shared@3.5.42 - 3.5.43": "3.5.43"`. A key naming only the old version would match nothing once every member of the family asks for the new one, and npm would nest further copies instead of moving the hoisted one.

### Matching is by exact tree name

An override entry is matched against packages by the literal name the lockfile registers them under — not the package's canonical registry name. This matters for [package aliases](#npm-package-aliases): an override keyed `"chalk": "4.1.2"` tags a plain `chalk` dependency, but does nothing to `"chalk-legacy": "npm:chalk@4.1.2"`, because that alias is registered as `chalk-legacy`, not `chalk`. To override an aliased package, key the `overrides` entry with the alias name.

(npm-package-aliases)=
## npm and pnpm: package aliases

npm and pnpm let a `package.json` entry install one real package under a different name, using `"npm:<real-name>@<range>"` as the version specifier:

```json
// package.json
{
  "dependencies": {
    "chalk-legacy": "npm:chalk@4.1.2",
    "chalk": ">4.1.2 <=5.3.0"
  }
}
```

This is how a project runs two versions of the same package side by side — commonly during a major-version migration, or when one dependency needs an old API another consumer has already moved past.

### Each alias is tracked as its own entry, with its own recommendation

`ScanRecord.package_name` holds the canonical name, which is `chalk` for both entries in the preceding example. `ScanRecord.dependency_name` holds the name `package.json` uses: `chalk-legacy` and `chalk`.

The two occurrences never share a recommendation. `chalk-legacy` is held at `4.1.2` because its own alias range pins it there, while plain `chalk` is free to move up to `5.3.0`. The solver still evaluates candidate versions for the underlying `chalk` package once, and both entries draw from the same candidate set.

That per-alias fitting also applies to the solver's [cooldown](#cooldown-rule). When the shared candidate falls outside one alias's own range, OSS IQ re-fits that alias to the newest version that satisfies its range. Like the solver, it still prefers a version older than the cooldown period when one exists. If no published version satisfies an alias's own range, that alias gets no recommendation; it never inherits a sibling's.

### Console output names the alias

The `status` table and the `upgrade plan` tables print the *Package* column as `chalk-legacy (chalk)` — the manifest key, with the canonical name after it — so two occurrences of one package are never two identical rows. `ossiq info <alias-name>` matches on the alias name directly and opens that one occurrence; `ossiq info <real-name>` matches every occurrence — aliased or not — and lists each as a separate `Occurrence n of m` block. In machine-readable output the two names stay separate fields: `package_name` is always canonical, and `dependency_name` carries the manifest key (in the JSON export always, in `--format agent` and the MCP tools only when it differs).

### `--override` accepts either spelling

`--override chalk-legacy==4.2.0` forces that one alias and leaves its siblings on their own recommendations. `--override chalk==4.2.0` names every occurrence at once, so on a project with several aliases of one package OSS IQ says which manifest keys it found and forces none of them — name the key to pick one. `--strategy-override` is canonical-only: `--strategy-override chalk=latest` retiers every occurrence, and an alias key is reported as not found rather than silently ignored.

### `ossiq upgrade` rewrites the range inside an alias

The range inside an alias follows [the same rules](../recommendations/the-cycle.md#how-a-step-is-written) as any other range, and the `npm:<name>@` part stays. For example, `npm:is-number@^6.0.0` becomes `npm:is-number@^7.0.0`, and the new version is installed under the alias. `--pin-all` and `--override` write the exact version inside the alias too: `npm:chalk@4.2.0`. OSS IQ treats an alias with an exact version, such as `npm:chalk@4.1.2`, as it treats [any pinned version](commands.md#plan-and-apply).
