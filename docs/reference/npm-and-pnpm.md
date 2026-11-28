---
title: npm and pnpm projects
description: "How OSS IQ tells an npm project from a pnpm one, which files and registry it reads, and what apply and add write and run for each package manager."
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
does not make OSS IQ run pnpm. The `plan` header names the manager OSS IQ detected:

```text
───────────────────── OSS IQ — Plan: pnpm-workspace-config ─────────────────────
  Package Manager: pnpm  |  Direct: 0  |  Transitive: 0
...
Held by overrides you wrote — OSS IQ never rewrites those; update or remove them
to let these through:
  Override    Forces     Declared in            Keeps back
  lodash      4.17.21    pnpm-workspace.yaml    lodash@4.18.1
```

## Files OSS IQ reads

| | npm | pnpm |
|---|---|---|
| Manifest | `package.json` | `package.json` |
| Lockfile | `package-lock.json`, `lockfileVersion` 2 or 3 | `pnpm-lock.yaml`, `lockfileVersion` 9.0 (written by pnpm 9 and later) |
| Overrides you wrote | `overrides` in `package.json` | The `overrides` that pnpm records in `pnpm-lock.yaml` |
| Catalog ranges | — | `catalog:` ranges, as `pnpm-lock.yaml` records them |
| Registry | `registry`, from `npm_config_registry` and the `.npmrc` files. See [Which registry OSS IQ asks](#which-registry-oss-iq-asks) | The same as npm |
| Release cutoff | `min-release-age` (npm 11.10 and later) or `before`, less the packages in `min-release-age-exclude`. Read from `npm_config_*` variables, the project `.npmrc`, your user `.npmrc` and the global `npmrc`, with npm's precedence | `minimumReleaseAge`, less the names, patterns and `name@version` entries in `minimumReleaseAgeExclude` |

Overrides and package aliases follow the same rules under both managers. See
[Constraints, overrides and aliases](constraints.md).

## Which registry OSS IQ asks

OSS IQ reads package metadata and publish dates from the registry npm or pnpm installs from. For a
project that installs from a mirror or a private registry, the scan sees the same releases the
install does.

OSS IQ reads the `registry` setting from the places npm reads it. The first one that sets it wins:

1. The `npm_config_registry` environment variable, in any case.
2. The project `.npmrc`.
3. Your user `.npmrc`, or the file that `npm_config_userconfig` names.
4. The global `npmrc`.

For example, with this project `.npmrc`, a scan fetches package metadata from
`https://npm.example.com`:

```ini
registry=https://npm.example.com/
```

Under pnpm, OSS IQ reads the same variable and `.npmrc` files, and not `pnpm-workspace.yaml`.

`OSSIQ_NPM_REGISTRY_URL` beats all four. Set it in the environment or the
[config file](configuration.md#config-file) to scan against a different registry than the one npm
installs from.

OSS IQ asks the registry without logging in. It skips the `registry` setting, and asks
`https://registry.npmjs.org` (or `OSSIQ_NPM_REGISTRY_URL`), when:

- an `.npmrc` sets `_authToken`, `_auth` or `_password` for the registry's host, as in
  `//npm.example.com/:_authToken=...`;
- the URL holds credentials, as in `https://user:pass@npm.example.com/`;
- the URL doesn't start with `http://` or `https://`. OSS IQ doesn't expand variables in `.npmrc`,
  so it skips `registry=${NPM_REGISTRY}` too.

`ossiq --debug status` names each registry it skips:

```text
[DEBUG] ... npm registry npm.example.com needs credentials; not following it
```

The registry setting covers package metadata only. Download counts still come from
`api.npmjs.org`, and CVE data from OSV. To move those, see
[Data sources](configuration.md#data-sources). `apply` and `add` run npm or pnpm, which install from
their own `registry` setting; OSS IQ passes them none.

## What `apply` and `add` write and run

| | npm | pnpm |
|---|---|---|
| Direct dependency | Range rewritten in `package.json` | Range rewritten in `package.json`, or in the catalog in `pnpm-workspace.yaml` for a `catalog:` dependency |
| Transitive pick | `overrides` entry in `package.json` | `overrides` entry in `pnpm-workspace.yaml` |
| Record of what OSS IQ wrote | `ossiq:metadata` in `package.json` | `ossiq:metadata` in `package.json` |
| `apply` runs | `npm install --ignore-scripts` | `pnpm install --ignore-scripts --no-frozen-lockfile` |
| Every [install pass](commands.md#install-passes) but the last adds | `--package-lock-only` | `--lockfile-only` |
| `add` runs | `npm install --ignore-scripts <package>@<version>` | `pnpm add --ignore-scripts <package>@<version>` |
| Restored when a run fails | `package.json`, `package-lock.json` | `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml` |
| New dependencies held to the cooldown | No. The plan flags young ones with `⚠` | Yes, through `minimumReleaseAge`. See [Cooldown](../explanation/cooldown.md#pnpm-holds-new-dependencies-to-the-cooldown) |
| A forced version past the release cutoff | Installed when your npm knows `min-release-age-exclude`. `apply` adds `--min-release-age-exclude=<name>` to that `npm install` and writes nothing. Otherwise npm refuses it until it is older than the cutoff | Installed. `apply` adds `name@version` to `minimumReleaseAgeExclude`. See [CVE fixes past the release cutoff](../recommendations/target-selection.md#cve-fixes-past-the-release-cutoff) |

Both managers run without install scripts. A package that needs a postinstall step (a native build
or a downloaded binary, as with esbuild, sharp or prisma) needs `npm rebuild <name>` or
`pnpm rebuild <name>` afterwards.

Under pnpm, `apply` also checks that every target landed. When pnpm installed a different version
than the plan picked, the run ends with "Update Incomplete".

## Limits

- **`apply` and `add` need pnpm 10 or later on your `PATH`.** Without it, the run stops and leaves
  the project files as they were.
- **Scoped registries are not read.** OSS IQ ignores `@myorg:registry=...` lines and looks up
  `@myorg/*` packages in the default registry.
- **Older lockfiles are not read.** npm's `lockfileVersion` 1 and pnpm lockfiles older than 9.0
  stop the scan with a parsing error.
- **OSS IQ scans only the root project of a pnpm workspace.** It reads the root importer (`.`) of
  `pnpm-lock.yaml` and skips packages in other workspace folders.
- **OSS IQ reports an override from `package.json` as declared in `pnpm-workspace.yaml`.** pnpm 9
  and 10 also read overrides from the `pnpm` field of `package.json`, and OSS IQ labels those with
  the workspace file too.
