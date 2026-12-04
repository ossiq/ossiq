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

### Scoped registries

A `@scope:registry` line sends one scope's packages to another registry, as it does for npm. OSS IQ
reads these lines from the same four places as `registry`, and the highest one that sets a scope
wins. With this project `.npmrc`, OSS IQ asks `npm.pkg.github.com` for `@acme/lib` and
`npm.example.com` for every other package:

```ini
registry=https://npm.example.com/
@acme:registry=https://npm.pkg.github.com/
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

Each registry gets only the login whose address matches it, so the GitHub token never goes to
`npm.example.com`. OSS IQ requests a scoped name with its slash escaped (`@acme%2Flib`), as npm does.

`OSSIQ_NPM_SCOPED_REGISTRIES` beats the `.npmrc` lines. Set it to a JSON object, for example
`{"@acme": "https://npm.pkg.github.com"}`.

What happens when a scoped registry misbehaves:

- **It answers 401 to every package asked of it.** The login is the problem, so the scan stops with
  "Registry Refused Access" and names that host. This holds even when the default registry served the
  rest, and even when the scope has a single package.
- **It answers 403 to a package.** The registry knows you and refuses that package: you can't read
  it, or the registry's policy blocks it. The scan leaves it out and lists it under *Ignored
  Dependencies*, whatever the count. A scope whose only package is refused doesn't stop the scan, unless no other package loads.
- **Its URL doesn't start with `http://` or `https://`**, for example `${ACME_REGISTRY}` while the
  variable is unset. The scan stops with "Unusable Registry URL", which names the line and the
  variable, as `npm install` fails on it too. Asking the default registry instead would send the
  scope's names to it and to the public services.
- **Its scope is private**, unless the registry only [mirrors the public one](#scopes-that-mirror-the-public-registry). OSS IQ keeps the names of its packages off OSV, GitHub, changelog IQ and download counts. [What leaves your machine](configuration.md#what-leaves-your-machine) shows what that costs and how to opt in.
- **The lockfile records a package from another host** than the one your config now routes it to.
  The report warns "Installed from another registry than your config asks now", with each
  package and both hosts. The versions in the lockfile might not exist at the new registry. OSS IQ
  compares hosts only, and ignores `registry.npmjs.org` because npm rewrites it to your registry.

### Scopes that mirror the public registry

A proxy such as Artifactory or Nexus serves public packages under a scope as well as private ones.
OSS IQ clears a package of its private status when every installed copy of it is a public release.

1. The lockfile records an `integrity` hash for each installed tarball.
2. The public npm registry signs the name, version and hash of each release it publishes. A proxy
   passes the signature on with the package's metadata.
3. A package is public when every copy carries a valid signature for its own name, version and
   hash. OSS IQ checks the signatures with npm's public keys, which ship with OSS IQ.

The check uses the metadata the scan already fetched, so nothing leaves your machine. The package
stays private when:

- a copy has no SHA-512 hash, as in lockfiles from npm 6 and older;
- the registry drops npm's signatures from the metadata it serves;
- npm signed the release with a key newer than your OSS IQ release.

A name you list under `registries.private-packages` stays private whatever its signature says.

### Logging in to the registry

OSS IQ logs in to the registry the way npm does, from the same `.npmrc` lines, and keeps no secret
of its own. Each line names a registry's address, and a request uses the line whose address matches
its URL longest:

| `.npmrc` line | OSS IQ sends |
|---|---|
| `//npm.example.com/:_authToken=<token>` | `Authorization: Bearer <token>` |
| `//npm.example.com/:_auth=<base64 of user:password>` | `Authorization: Basic ...` |
| `//npm.example.com/:username=<user>` with `//npm.example.com/:_password=<base64 password>` | `Authorization: Basic ...` |
| `registry=https://user:password@npm.example.com/` | `Authorization: Basic ...`, and the URL OSS IQ asks has no credentials |

When a registry has more than one of these, a token beats `_auth`, which beats `username` with
`_password`. A line in a higher layer beats the same line in a lower one. OSS IQ reads only lines
that name an address, as npm 9 and later does, so a bare `_authToken=<token>` sets nothing.

`${VAR}` in an `.npmrc` key or value expands from the environment, as in npm. This is how
`actions/setup-node` passes a token: it writes
`//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}` to a user `.npmrc` that
`npm_config_userconfig` names, and sets `NODE_AUTH_TOKEN` in the job. `registry=${NPM_REGISTRY}`
works the same way once you set the variable.

In a pnpm project, OSS IQ ignores a login line in the project `.npmrc` that names a variable, as
pnpm does. That file is committed, so a pull request could point the line at its own host and
collect the token. Put such a line in your user `.npmrc` instead.

OSS IQ sends a login only to URLs under the address its line names:

- Download counts come from `api.npmjs.org`, so they never carry a private registry's token.
- `requests` drops the header when the registry redirects to another host.
- The token isn't written to the HTTP cache, to `--debug` output or to the `--verbose` settings.

If a line names a variable that isn't set, OSS IQ asks the registry without a token. A public
registry answers, so a repository whose `.npmrc` holds a publish token for `registry.npmjs.org`
still scans on a machine without it. A private registry answers 401, and the scan stops with
"Registry Refused Access" after the first few refused requests. Its hint says what to do next:

| The hint says | Because |
|---|---|
| No `.npmrc` line sets a token for this registry | No line's address matches the registry URL. The hint gives the line to add |
| `<line>` reads the token from `NPM_TOKEN`, which is not set | The line names a variable the environment doesn't have |
| The registry refused the token from `<line>` | The token is expired, revoked or can't read these packages |

When the `registry` URL doesn't start with `http://` or `https://`, the scan stops with "Unusable
Registry URL" instead of asking `https://registry.npmjs.org`. That includes
`registry=${NPM_REGISTRY}` while `NPM_REGISTRY` is unset. `OSSIQ_NPM_REGISTRY_URL` replaces the
`registry` setting, so the scan doesn't stop when you set it. It still gets the login its address
matches, so you can point a scan at a mirror and keep the `.npmrc` token.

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
- **`ossiq upgrade` doesn't check scopes for mirrors.** It treats every scope routed to its own
  registry as private, so a mirrored package gets no changelog there.
- **Older lockfiles are not read.** npm's `lockfileVersion` 1 and pnpm lockfiles older than 9.0
  stop the scan with a parsing error.
- **OSS IQ scans only the root project of a pnpm workspace.** It reads the root importer (`.`) of
  `pnpm-lock.yaml` and skips packages in other workspace folders.
- **OSS IQ reports an override from `package.json` as declared in `pnpm-workspace.yaml`.** pnpm 9
  and 10 also read overrides from the `pnpm` field of `package.json`, and OSS IQ labels those with
  the workspace file too.
