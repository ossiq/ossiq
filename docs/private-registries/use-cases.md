---
title: Scan a project that uses a private registry
description: "Set up a scan against Artifactory, Nexus, GitHub Packages or GitLab: one company registry, a private npm scope, a private Python index beside PyPI, a vetting registry, and CI logins."
---

# Scan a project that uses a private registry

Configure the registry where npm, pnpm, uv or pip already read it, and `ossiq status` scans against
it with the same login. OSS IQ adds no setting of its own. Each section is one common setup.
Part of [Private registries](index.md).

To see which host each request goes to, run the scan with `--debug`:

```bash
ossiq --debug status .
```

(use-one-registry)=
## Use one company registry for everything

A company registry, such as an Artifactory virtual repository or a Nexus group, proxies the public
registry and adds your private packages. Point the package manager at it, and the scan follows.

For npm and pnpm, set `registry` and its login in `.npmrc`:

```ini
registry=https://artifactory.example.com/artifactory/api/npm/npm-virtual/
//artifactory.example.com/artifactory/api/npm/npm-virtual/:_authToken=${ARTIFACTORY_TOKEN}
```

For uv, make the registry the default index in `pyproject.toml`, and log in with
`UV_INDEX_CORP_USERNAME` and `UV_INDEX_CORP_PASSWORD`:

```toml
[[tool.uv.index]]
name = "corp"
url = "https://nexus.example.com/repository/pypi-group/simple"
default = true
```

For pip, set the index with its login in the environment, or in your pip config:

```bash
export PIP_INDEX_URL="https://ci:$NEXUS_TOKEN@nexus.example.com/repository/pypi-group/simple"
```

Then scan:

```bash
ossiq status .
```

The scan works when it finishes without "Registry Refused Access".

```{important}
With one registry for everything, OSS IQ can't tell your own packages from public ones. It treats
every package as public, and sends its name to OSV and changelog IQ. List your own packages
under `registries.private-packages` to keep their names on your registry. See
[Keep a package name private, or share it](#keep-a-package-name-private-or-share-it).
```

(use-npm-scope)=
## Send one npm scope to its own registry

Keep public packages on npmjs and send your scope to GitHub Packages, GitLab or another registry,
with a `@scope:registry` line:

```ini
@acme:registry=https://npm.pkg.github.com/
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

OSS IQ asks `npm.pkg.github.com` for every `@acme/*` package, with that token, and npmjs for the
rest. The token never goes to npmjs. The report names the scope's packages as private, because their
names stayed off OSV and changelog IQ:

```text
  ! Private packages are not checked against public advisories, so a clean result for them means nothing: @acme/lib, @acme/secret. To check them, add `osv` to `registries.share-private-names-with` in `.ossiq.yaml`.
```

In a pnpm project, a login line that names a variable belongs in your user `.npmrc`. pnpm ignores
such a line in the project `.npmrc`, and so does OSS IQ. See
[Logging in to the registry](npm-registries.md#logging-in-to-the-registry).

(use-python-index)=
## Add a private Python index beside PyPI

Keep public packages on pypi.org and install your own from a private index.

With uv, declare the index as `explicit` and pin each private package to it. OSS IQ then asks that
index alone for those packages, and pypi.org never sees their names:

```toml
[[tool.uv.index]]
name = "acme"
url = "https://gitlab.example.com/api/v4/projects/42/packages/pypi/simple"
explicit = true

[tool.uv.sources]
acme-billing = { index = "acme" }
```

Log in with `UV_INDEX_ACME_USERNAME` and `UV_INDEX_ACME_PASSWORD`.

With pip, add the index to `requirements.txt` or to `PIP_EXTRA_INDEX_URL`:

```text
--extra-index-url https://${ACME_USER}:${ACME_TOKEN}@gitlab.example.com/api/v4/projects/42/packages/pypi/simple
acme-billing==1.4.0
requests==2.32.3
```

OSS IQ asks the extra index first for every package, and pypi.org only for names the extra index
doesn't have.

```{warning}
pip compares the versions of every index and installs the highest. OSS IQ takes the first index
that lists a package, as uv does. If someone publishes `acme-billing` on pypi.org with a higher
version, pip can install it while OSS IQ reports your index's version. Prefer a uv `explicit` index,
or one company registry that serves both.
```

For the full routing rules, see [Indexes beside the default one](python-indexes.md#indexes-beside-the-default-one).

(use-vetting-registry)=
## Scan against a registry that blocks versions

Some registries vet versions before they serve them. Sonatype's
[Policy-Compliant Component Selection](https://help.sonatype.com/en/repository-firewall-best-practices.html)
removes versions that fail policy from npm and PyPI metadata, and JFrog's
[Compliant Version Selection](https://docs.jfrog.com/security/docs/compliant-version-selection)
does the same for npm. OSS IQ plans updates only with the versions the registry lists, so every
recommendation is one the registry lets you install.

When the registry doesn't list a version your lockfile installed, the report says so:

```text
  ! The registry does not list the installed version of ossiq-fx-public@1.0.1: it may be blocked or removed there.
```

When the registry refuses a package, OSS IQ leaves it out of the plan and names it:

```text
  ! Not returned by the registry, so left out of this report with no update recommendation: @acme/secret.
...
──────────────────────────────── Ignored Dependencies ────────────────────────────────

  • @acme/secret  ^1.0.0  (the registry did not return it: refused (no read access, or blocked by policy))
```

A version the registry still lists but refuses to download is a candidate like any other. See
[What an index can't tell OSS IQ](limits.md#what-an-index-cant-tell-oss-iq).

(use-ci-logins)=
## Log in from CI

A CI job logs in the same way: give the package manager's config its token through a secret, and run
the scan.

### GitHub Actions

`actions/setup-node` writes a user `.npmrc` with a `${NODE_AUTH_TOKEN}` login line and points
`NPM_CONFIG_USERCONFIG` at it. OSS IQ reads that file, as npm does:

```yaml
permissions:
  contents: read
  packages: read   # lets GITHUB_TOKEN read GitHub Packages

steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@v4
    with:
      node-version: 22
      registry-url: https://npm.pkg.github.com
      scope: "@acme"
  - uses: astral-sh/setup-uv@v6
  - run: uvx ossiq status .
    env:
      NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

For a uv project, pass the index login as variables:

```yaml
  - run: uvx ossiq status .
    env:
      UV_INDEX_ACME_USERNAME: ci
      UV_INDEX_ACME_PASSWORD: ${{ secrets.ACME_INDEX_TOKEN }}
```

### GitLab CI

GitLab's package registry accepts the job's `CI_JOB_TOKEN`. For npm, write the login line to the
user `.npmrc` with the variable unexpanded, so OSS IQ reads it from the job's environment:

```yaml
scan:
  image: ghcr.io/astral-sh/uv:python3.13-bookworm
  script:
    - echo "@acme:registry=https://gitlab.example.com/api/v4/projects/${CI_PROJECT_ID}/packages/npm/" >> ~/.npmrc
    - echo '//gitlab.example.com/api/v4/projects/${CI_PROJECT_ID}/packages/npm/:_authToken=${CI_JOB_TOKEN}' >> ~/.npmrc
    - uvx ossiq status .
```

For PyPI, the username is `gitlab-ci-token` and the password is the job token. With a uv index named
`gitlab`:

```yaml
  variables:
    UV_INDEX_GITLAB_USERNAME: gitlab-ci-token
  script:
    - export UV_INDEX_GITLAB_PASSWORD="$CI_JOB_TOKEN"
    - uvx ossiq status .
```

With pip, put the login in the index URL:

```yaml
  script:
    - export PIP_EXTRA_INDEX_URL="https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.example.com/api/v4/projects/${CI_PROJECT_ID}/packages/pypi/simple"
    - uvx ossiq status .
```

(keep-names-private)=
## Keep a package name private, or share it

OSS IQ treats a package as private when your config routes it to a registry of its own. List other
names in the project's `.ossiq.yaml`, and say which public services may still receive them:

```yaml
version: 1
registries:
  private-packages:      # always private, wherever they install from
    - "acme-*"
    - "@acme/*"
  public-packages:       # routed to your index, but public releases
    - "torch*"
  share-private-names-with:
    - osv                # check private packages against public advisories
```

- `private-packages` keeps a name private even when a public copy exists.
- `public-packages` clears a routed name, so OSS IQ checks its advisories, repository and changelog
  like any public package.
- `share-private-names-with` takes `osv`, `changelog-iq` and `downloads`. It is empty by default. A
  `github` entry is accepted and ignored: a scan sends GitHub nothing.

[What leaves your machine](../reference/configuration.md#what-leaves-your-machine) lists what each
service receives.

(troubleshoot-private-registries)=
## Troubleshoot a private registry scan

### "Registry Refused Access"

The registry answered `401` to every package OSS IQ asked of it, so the login is missing or wrong.
The hint names where the login came from and what to fix:

```text
╭──────────────────────────────────── Registry Refused Access ─────────────────────────────────────╮
│ 127.0.0.1 refused every package request.                                                         │
│                                                                                                  │
│ Hint: `//127.0.0.1:4873/:_authToken` in the project .npmrc names `ACME_TOKEN`, which is not set. │
│ Set it and run again.                                                                            │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
```

Set the variable, or replace an expired token. For a Python index with no login at all, the hint
lists where to put one: the index URL, `UV_INDEX_<NAME>_USERNAME` and `UV_INDEX_<NAME>_PASSWORD`, or
`~/.netrc`.

### "Unusable Registry URL"

A line in your config names a registry OSS IQ can't ask. Its URL isn't `http://` or `https://`, or it
reads a variable that isn't set. OSS IQ stops instead of asking the public registry:

```text
╭───────────────────────────────────── Unusable Registry URL ──────────────────────────────────────╮
│ `@acme:registry=${ACME_REGISTRY}` in your package manager's config reads `ACME_REGISTRY`, which  │
│ is not set.                                                                                      │
│                                                                                                  │
│ Hint: Set ACME_REGISTRY to the registry URL, then run the command again.                         │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
```

Set the variable, or correct the line. A `file://` index stops the scan the same way. Serve those
files from an index instead, or set `OSSIQ_PYPI_SIMPLE_URL` to one.

### "Not returned by the registry, so left out of this report"

The registry answered `403`, or said it doesn't have the package. Check that your login can read it.
If the registry blocks it by policy, the package stays out of the plan until the policy allows it.

### "The index gave no dependencies for ..."

The index gave OSS IQ no way to read what a release depends on. It has no JSON API and no
`.metadata` file, and OSS IQ couldn't read a wheel. Run with `--debug` to see why for each release, and check
updates that move it by hand.

### "has no upload time on its index"

The index answers only in HTML, which carries no upload times, and your uv `exclude-newer` or pip
`uploaded-prior-to` refuses undated releases. See
[Indexes that send no upload time](python-indexes.md#indexes-that-send-no-upload-time).

### "Installed from another registry than your config asks now"

Your lockfile records a package from another host than the one your config now names. Reinstall with
the current config, so the lockfile matches the registry OSS IQ asks.
