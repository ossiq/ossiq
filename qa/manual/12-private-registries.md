# 12 — Private Registries: scans against hosted registries

Covers the registries users run: Artifactory, GitHub Packages and GitLab.com. The smoke matrix
checks the same rules against Verdaccio, Nexus and a GitLab-style mock (`scoped-npm`, `scoped-pnpm`,
`private-uv`, `private-pip`, `nexus-npm`, `nexus-uv`). These cases catch what a mock can't: a vendor's URL layout, how it
answers a wrong login, and what its index sends.

Run from a scratch directory outside the repo, with `ossiq` installed from the release branch
(`uv tool install /path/to/ossiq`). Every case needs network access and an account on the registry.

**Warning:** these cases use real tokens. Read each one with `read -rs` so it stays out of your shell
history, give it the narrowest read scope the case names, and revoke it when you finish. Search a
`--debug` log for the token before you attach it to an issue.

**Precondition:** no OSS IQ or package-manager registry variable may reach the process, or the scan
skips the config under test. In every shell you use:

```bash
unset OSSIQ_NPM_REGISTRY_URL OSSIQ_NPM_SCOPED_REGISTRIES OSSIQ_PYPI_SIMPLE_URL OSSIQ_PYPI_JSON_URL \
  OSSIQ_PYPI_PACKAGE_INDEXES OSSIQ_PYPI_EXTRA_INDEX_URLS \
  PIP_INDEX_URL PIP_EXTRA_INDEX_URL UV_INDEX_URL UV_DEFAULT_INDEX
```

Each case uses one public package (`lodash` for npm, `requests` for Python) and one private package
that you publish to the registry first. Its name goes in `PRIVATE`, and the variable that holds the
token goes in `TOKEN_VAR`.

---

## The four checks

Every case runs these four checks, in this order:

```bash
ossiq status .                                                    # 1. the scan
env "$TOKEN_VAR=not-a-token" ossiq status .; echo "exit: $?"      # 2. a wrong login
ossiq --no-cache --debug status . > debug.log 2>&1                # 3. and 4.
grep -cF "${!TOKEN_VAR}" debug.log
grep -E 'https://(registry\.npmjs\.org|pypi\.org|api\.osv\.dev|api\.github\.com|api\.changelogiq\.dev|pypistats\.org|api\.npmjs\.org):443 "' debug.log | grep -F "$PRIVATE"
```

(`${!TOKEN_VAR}` is bash. In zsh, write `${(P)TOKEN_VAR}`.)

1. The scan exits 0 and prints neither `Registry Refused Access` nor `Not returned by the registry`.
   The warning `Private packages are not checked against public advisories` names `$PRIVATE`.
2. The scan exits 1 with `Registry Refused Access`, and the hint says `refused the login from`.
   A registry that answers a wrong login with `404` instead, to hide that the package exists, makes
   OSS IQ leave the package out as `Not returned by the registry`. Record that as a failure, with
   the status code from the debug log.
3. The first `grep` prints `0`: the debug log never holds the token.
4. The second `grep` prints nothing: no request to a public host names the private package. The log
   shows only each request's host and path. The smoke matrix checks request bodies, such as OSV's.

---

## TC-R01: Artifactory, npm virtual repository

Set up a JFrog trial with an npm remote repository (npmjs), a local repository, and a virtual
repository over both. Turn anonymous access off. Publish `@acme-qa/lib` to the local repository; the
repository's *Set Me Up* page gives the command. Create an access token that can read the virtual
repository.

```bash
read -rs ARTIFACTORY_TOKEN && export ARTIFACTORY_TOKEN
cat > .npmrc <<'EOF'
registry=https://<server>.jfrog.io/artifactory/api/npm/<virtual-repo>/
//<server>.jfrog.io/artifactory/api/npm/<virtual-repo>/:_authToken=${ARTIFACTORY_TOKEN}
EOF
npm init -y && npm install lodash @acme-qa/lib
TOKEN_VAR=ARTIFACTORY_TOKEN PRIVATE=@acme-qa/lib
ossiq status .
```

- [ ] Without `.ossiq.yaml`, the scan names no private package: one registry for everything makes
      every package public

Then mark the package private:

```bash
printf 'version: 1\nregistries:\n  private-packages: ["@acme-qa/*"]\n' > .ossiq.yaml
```

- [ ] The four checks pass
- [ ] `unset ARTIFACTORY_TOKEN` stops the scan with `Registry Refused Access`, and the hint names
      `ARTIFACTORY_TOKEN`, which is not set

---

## TC-R02: Artifactory, PyPI virtual repository

Set up a PyPI remote repository (pypi.org), a local repository, and a virtual repository over both.
Upload a wheel of `acme-qa-lib` to the local repository. Use the access token as the password.

As the uv default index:

```toml
[project]
name = "r02"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["requests", "acme-qa-lib"]

[[tool.uv.index]]
name = "corp"
url = "https://<server>.jfrog.io/artifactory/api/pypi/<virtual-repo>/simple"
default = true
```

```bash
export UV_INDEX_CORP_USERNAME=<user>
read -rs UV_INDEX_CORP_PASSWORD && export UV_INDEX_CORP_PASSWORD
uv lock
printf 'version: 1\nregistries:\n  private-packages: ["acme-qa-*"]\n' > .ossiq.yaml
TOKEN_VAR=UV_INDEX_CORP_PASSWORD PRIVATE=acme-qa-lib
```

- [ ] The four checks pass
- [ ] The scan prints no `The index gave no dependencies for` line

As pip's index: in a new directory, write a `requirements.txt` that pins `requests` and
`acme-qa-lib`, copy `.ossiq.yaml` into it, and set the index in the environment:

```bash
read -rs TOKEN && export TOKEN
export PIP_INDEX_URL="https://<user>:${TOKEN}@<server>.jfrog.io/artifactory/api/pypi/<virtual-repo>/simple"
TOKEN_VAR=TOKEN
```

- [ ] The four checks pass. For check 2, export `PIP_INDEX_URL` again with a wrong token

Ask the index for its JSON page. curl reads the login from standard input, so the token stays out of
the process list:

```bash
printf 'user = "%s:%s"\n' "<user>" "$TOKEN" | curl -sK - \
  -H 'Accept: application/vnd.pypi.simple.v1+json' \
  https://<server>.jfrog.io/artifactory/api/pypi/<virtual-repo>/simple/acme-qa-lib/ | head -c 300
```

- [ ] Record whether the index sends upload times: the answer starts with `{` and holds
      `upload-time` if it does, and starts with `<` if the index serves HTML only

---

## TC-R03: GitHub Packages, npm scope

Publish `@<owner>/qa-lib` to GitHub Packages, with a token that has `write:packages`. Then create a
classic personal access token with `read:packages` only.

```bash
read -rs NODE_AUTH_TOKEN && export NODE_AUTH_TOKEN
cat > .npmrc <<'EOF'
@<owner>:registry=https://npm.pkg.github.com/
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
EOF
npm init -y && npm install lodash @<owner>/qa-lib
TOKEN_VAR=NODE_AUTH_TOKEN PRIVATE=@<owner>/qa-lib
```

- [ ] The four checks pass, with no `.ossiq.yaml`: the scope routes the package, so it is private
- [ ] `lodash` is asked at `registry.npmjs.org`: the debug log has a request line for it there
- [ ] GitHub Packages has no PyPI registry, so there is no Python case

---

## TC-R04: GitLab.com, npm project registry

In a GitLab.com project, publish `@<group>/qa-lib` to the project's package registry. Create a
deploy token with `read_package_registry`.

```bash
read -rs GITLAB_TOKEN && export GITLAB_TOKEN
cat > .npmrc <<'EOF'
@<group>:registry=https://gitlab.com/api/v4/projects/<project-id>/packages/npm/
//gitlab.com/api/v4/projects/<project-id>/packages/npm/:_authToken=${GITLAB_TOKEN}
EOF
npm init -y && npm install lodash @<group>/qa-lib
TOKEN_VAR=GITLAB_TOKEN PRIVATE=@<group>/qa-lib
```

- [ ] The four checks pass, with no `.ossiq.yaml`
- [ ] Repeat the four checks as a pnpm project (`pnpm install`), with the `_authToken` line in
      `~/.npmrc` instead of the project's: pnpm ignores a `${VAR}` login in a project `.npmrc`

---

## TC-R05: GitLab.com, PyPI project registry

Upload a wheel of `acme-qa-lib` to the same project's package registry. Use the deploy token's
username and token.

As an explicit uv index:

```toml
[project]
name = "r05"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["requests", "acme-qa-lib"]

[[tool.uv.index]]
name = "gitlab"
url = "https://gitlab.com/api/v4/projects/<project-id>/packages/pypi/simple"
explicit = true

[tool.uv.sources]
acme-qa-lib = { index = "gitlab" }
```

```bash
export UV_INDEX_GITLAB_USERNAME=<deploy-token-username>
read -rs UV_INDEX_GITLAB_PASSWORD && export UV_INDEX_GITLAB_PASSWORD
uv lock
TOKEN_VAR=UV_INDEX_GITLAB_PASSWORD PRIVATE=acme-qa-lib
```

- [ ] The four checks pass, with no `.ossiq.yaml`
- [ ] The scan prints no `The index gave no dependencies for` line
- [ ] `requests` is asked at `pypi.org`, and `acme-qa-lib` only at `gitlab.com`
- [ ] Record whether the index sends upload times, as in TC-R02

As pip's extra index: in a new directory, write this `requirements.txt` and export `GITLAB_USER`
and `GITLAB_TOKEN`:

```text
--extra-index-url https://${GITLAB_USER}:${GITLAB_TOKEN}@gitlab.com/api/v4/projects/<project-id>/packages/pypi/simple
acme-qa-lib==<version>
requests==<version>
```

- [ ] The four checks pass, with `TOKEN_VAR=GITLAB_TOKEN`
- [ ] `unset GITLAB_TOKEN` stops the scan with `Registry Refused Access`, and the hint names
      `GITLAB_TOKEN`, which is not set

---

## TC-R06: CI logins from the docs

Copy the snippets from [Log in from CI](../../docs/private-registries/use-cases.md) as written, with
only the host, scope and index names changed:

- GitHub Actions, with the TC-R03 project. Give the workflow's repository read access to
  `@<owner>/qa-lib` in the package's settings.
- GitLab CI, with the TC-R04 project for npm and the TC-R05 project for uv and pip.

- [ ] Each job exits 0, without `Registry Refused Access`
- [ ] Each job's log names the private package in `Private packages are not checked against public advisories`
- [ ] Each job's log holds no token (GitHub and GitLab mask their own, so also check that no
      `_authToken=` value or `https://<user>:<password>@` URL appears)

---

## Recording results

For each case, record in the release issue the registry, the ecosystem, the OSS IQ version and each
check's result. For a failure, attach the `--debug` log after you have searched it for the token.
When you finish, revoke every token these cases created.
