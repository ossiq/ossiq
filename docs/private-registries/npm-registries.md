---
title: npm and pnpm registries
description: "Which registry OSS IQ asks for each npm or pnpm package, how a scope routes to its own registry, how OSS IQ logs in from .npmrc, and what a 401, a 403 or an unusable URL does."
---

# npm and pnpm registries

OSS IQ reads package metadata and publish dates from the registry npm or pnpm installs from, with
the login npm would send. For a project that installs from a mirror or a private registry, the scan
sees the same releases the install does. Part of [Private registries](index.md).

(npm-which-registry)=
## Which registry OSS IQ asks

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

Under pnpm, OSS IQ reads the same variable and `.npmrc` files.

`OSSIQ_NPM_REGISTRY_URL` beats all four. Set it in the environment or the
[config file](../reference/configuration.md#config-file) to scan against a different registry than
the one npm installs from.

The registry setting covers package metadata only. Download counts come from `api.npmjs.org`, and
CVE data from OSV. To move those, see [Data sources](../reference/configuration.md#data-sources).
`ossiq upgrade` and `ossiq add` run npm or pnpm, which install from their own `registry` setting; OSS IQ passes
them none.

(npm-scoped-registries)=
## Scoped registries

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

A scope routed to its own registry is private: OSS IQ keeps the names of its packages off OSV,
changelog IQ and download counts. The exception is a registry that only mirrors the public
one, described in the next section. [What leaves your machine](../reference/configuration.md#what-leaves-your-machine)
shows what that costs and how to opt in.

The lockfile can record a package from another host than the one your config now routes it to.
The report then warns "Installed from another registry than your config asks now", and names each
package with both hosts. The versions in the lockfile might not exist at the new registry. OSS IQ compares
hosts only, and ignores `registry.npmjs.org` because npm rewrites it to your registry.

(npm-mirrored-scopes)=
## Scopes that mirror the public registry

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

A name you list under `registries.private-packages` stays private whatever its signature says. A
name you list under `registries.public-packages` is public without a signature.

(npm-logins)=
## Logging in to the registry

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

Registry answers are cached for 30 minutes, under a key that includes the login, so two logins on
one machine never share a private answer.

(npm-refusals)=
## When the registry refuses or can't be asked

If a login line names a variable that isn't set, OSS IQ asks the registry without a token. A public
registry answers, so a repository whose `.npmrc` holds a publish token for `registry.npmjs.org`
still scans on a machine without it. A private registry answers `401`.

| The registry | What OSS IQ does |
|---|---|
| Answers `401` to every package asked of it | Stops the scan with "Registry Refused Access" and names the host, even when the default registry served the rest and even when the scope has a single package |
| Answers `403` to a package | Leaves that package out and lists it under *Ignored Dependencies*: you can't read it, or the registry's policy blocks it. A scope whose only package is refused doesn't stop the scan, unless no other package loads |
| Doesn't list the version your lockfile installed | Warns "The registry does not list the installed version of `<package>`: it may be blocked or removed there" |
| Has a URL that doesn't start with `http://` or `https://` | Stops the scan with "Unusable Registry URL", which names the line, as `npm install` fails on it too. That includes `@acme:registry=${ACME_REGISTRY}` while `ACME_REGISTRY` is unset |

The hint of "Registry Refused Access" says what to fix:

| The hint says | Because |
|---|---|
| No `.npmrc` line sets a token for this registry | No line's address matches the registry URL. The hint gives the line to add |
| `<line>` names `NPM_TOKEN`, which is not set | The line names a variable the environment doesn't have |
| The registry refused the login from `<line>` | The token is expired, revoked or can't read these packages |

`OSSIQ_NPM_REGISTRY_URL` replaces the `registry` setting, so the scan doesn't stop on an unusable
`registry` line when you set it. It still gets the login its address matches, so you can point a
scan at a mirror and keep the `.npmrc` token.

Asking the default registry instead of an unusable one would send the scope's names to it and to
the public services, which is why OSS IQ stops. [How OSS IQ treats a private registry](how-it-works.md)
explains the choice.
