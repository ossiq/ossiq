---
title: npm and pnpm projects
description: "How OSS IQ tells an npm project from a pnpm one, which files and registry it reads, and what upgrade and add write and run for each package manager."
---

# npm and pnpm projects

OSS IQ scans and updates JavaScript projects that use npm or pnpm. Both install from the npm
registry, or from the registry your `.npmrc` names, so the analysis is the same for both. What differs is the files OSS IQ reads and writes,
and the command it runs to install. Part of the [reference](../reference.md).

## How OSS IQ picks the package manager

OSS IQ checks for pnpm first:

1. If `package.json` declares a manager, in `packageManager` (`"pnpm@10.4.1"`) or in
   `devEngines.packageManager`, OSS IQ uses that one.
2. If it declares none, a `pnpm-lock.yaml` or `pnpm-workspace.yaml` beside it makes the project a
   pnpm project.
3. Otherwise, a `package.json` makes it an npm project. The lockfile is optional.

A declaration wins over files, so a leftover `pnpm-lock.yaml` in a project that declares npm
does not make OSS IQ run pnpm. The [JSON export](export-and-agent-format.md#json-export) names the
manager OSS IQ detected, as `npm` or `pnpm` in `runtime_context.package_manager`.

## Files OSS IQ reads

| | npm | pnpm |
|---|---|---|
| Manifest | `package.json` | `package.json` |
| Lockfile | `package-lock.json`, `lockfileVersion` 2 or 3 | `pnpm-lock.yaml`, `lockfileVersion` 9.0 (written by pnpm 9 and later) |
| Overrides you wrote | `overrides` in `package.json` | The `overrides` that pnpm records in `pnpm-lock.yaml` |
| Catalog ranges | — | `catalog:` ranges, as `pnpm-lock.yaml` records them |
| Registry | `registry`, from `npm_config_registry` and the `.npmrc` files. See [npm and pnpm registries](../private-registries/npm-registries.md) | The same as npm |
| Release cutoff | `min-release-age` (npm 11.10 and later) or `before`, less the packages in `min-release-age-exclude`. Read from `npm_config_*` variables, the project `.npmrc`, your user `.npmrc` and the global `npmrc`, with npm's precedence | `minimumReleaseAge`, less the names, patterns and `name@version` entries in `minimumReleaseAgeExclude` |

Overrides and package aliases follow the same rules under both managers. See
[Constraints, overrides and aliases](constraints.md).

## Which registry OSS IQ asks

OSS IQ reads package metadata from the registry npm or pnpm installs from, with the login your
`.npmrc` gives it. The rules for `registry`, `@scope:registry`, logins and refusals are in
[npm and pnpm registries](../private-registries/npm-registries.md).

## What `upgrade` and `add` write and run

| | npm | pnpm |
|---|---|---|
| Direct dependency | Range rewritten in `package.json` | Range rewritten in `package.json`, or in the catalog in `pnpm-workspace.yaml` for a `catalog:` dependency |
| Transitive pick | `overrides` entry in `package.json` | `overrides` entry in `pnpm-workspace.yaml` |
| Record of what OSS IQ wrote | `ossiq:metadata` in `package.json` | `ossiq:metadata` in `package.json` |
| `upgrade` runs, once per step | `npm install --ignore-scripts` | `pnpm install --ignore-scripts --no-frozen-lockfile` |
| `upgrade --to` first tries each step with | `npm install --ignore-scripts --package-lock-only` | `pnpm install --ignore-scripts --no-frozen-lockfile --lockfile-only` |
| `add` runs | `npm install --ignore-scripts <package>@<version>` | `pnpm add --ignore-scripts <package>@<version>` |
| Restored when an install fails | `package.json`, `package-lock.json` | `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml` |
| New dependencies held to the cooldown | No. The plan flags young ones with `⚠` | Yes, through `minimumReleaseAge`. See [Cooldown](../explanation/cooldown.md#pnpm-holds-new-dependencies-to-the-cooldown) |
| A forced version past the release cutoff | Installed when your npm knows `min-release-age-exclude`. `upgrade` adds `--min-release-age-exclude=<name>` to that `npm install` and writes nothing. Otherwise npm refuses it until it is older than the cutoff | Installed. `upgrade` adds `name@version` to `minimumReleaseAgeExclude`. See [CVE fixes past the release cutoff](../recommendations/target-selection.md#cve-fixes-past-the-release-cutoff) |

Both managers run without install scripts. A package that needs a postinstall step (a native build
or a downloaded binary, as with esbuild, sharp or prisma) needs `npm rebuild <name>` or
`pnpm rebuild <name>` afterwards.

Steps go in [install pass](commands.md#install-passes) order, so a package whose peer range would
block another update installs in an earlier step. `upgrade --to` puts the files back after its
lockfile-only trial. When the package manager refuses a step there, `--to` stops and names it.

Under pnpm, `upgrade` also checks that every target of a step landed. When pnpm leaves a package
below the version the plan picked, OSS IQ puts the step back as a refused install. The message says
"pnpm did not install" and names the package and the version that landed.

## Limits

- **`upgrade` and `add` need pnpm 10 or later on your `PATH`.** Without it, the run stops and leaves
  the project files as they were.
- **Some registry settings aren't followed.** See
  [What OSS IQ doesn't support with private registries](../private-registries/limits.md).
- **Older lockfiles are not read.** npm's `lockfileVersion` 1 and pnpm lockfiles older than 9.0
  stop the scan with a parsing error.
- **OSS IQ scans only the root project of a pnpm workspace.** It reads the root importer (`.`) of
  `pnpm-lock.yaml` and skips packages in other workspace folders.
- **OSS IQ reports an override from `package.json` as declared in `pnpm-workspace.yaml`.** pnpm 9
  and 10 also read overrides from the `pnpm` field of `package.json`, and OSS IQ labels those with
  the workspace file too.
