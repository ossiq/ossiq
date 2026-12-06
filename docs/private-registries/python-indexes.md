---
title: Python indexes
description: "Which index OSS IQ asks for each uv or pip package, where it reads release data from, how it logs in, and what a 401, a 403 or an unusable index URL does."
---

# Python indexes

OSS IQ asks each Python package at the index your package manager would install it from, with the
login it would send. It never falls back to pypi.org. Part of [Private registries](index.md).

(python-which-index)=
## Which index OSS IQ asks

OSS IQ reads the default index from the project's own config:

| Package manager | OSS IQ reads |
|---|---|
| uv | `UV_DEFAULT_INDEX`, then `UV_INDEX_URL`, then the `[[tool.uv.index]]` entry with `default = true`, then `index-url`, in the project's, your user's and the system's uv settings |
| pip | `index-url` from `pip config list`: `PIP_INDEX_URL`, then the `[install]` section of your config, then `[global]`. A `-i` or `--index-url` line in `requirements.txt` beats the config's. When `pip` isn't on your `PATH`, as in a `uv venv`, OSS IQ reads `PIP_INDEX_URL` and `PIP_EXTRA_INDEX_URL` alone |
| pip with `pylock.toml` | The `index` each package records |

A URL you set yourself wins. Set `OSSIQ_PYPI_SIMPLE_URL`, `OSSIQ_PYPI_PACKAGE_INDEXES` or
`OSSIQ_PYPI_EXTRA_INDEX_URLS` from the [Settings](../reference/configuration.md#settings) table, in
the environment or the config file, and it replaces what the project names for that source. The
other sources keep following the project.

(python-indexes-beside-the-default-one)=
## Indexes beside the default one

Some packages come from another index than the default one:

- **A pinned package** goes to its index alone. uv pins a package with `[tool.uv.sources]`. OSS IQ also
  counts as pinned a package that `uv.lock` records at a configured index other than the default. In a
  `pylock.toml`, the `index` of a package is its pin.
- **Every other package** goes to the extra indexes first, in order, and then to the default one. The
  first index that lists it serves it. Only a `404` moves a package on. A `401` or a `403` stays with
  the index that sent it, so the default index never receives a name that an index refused.

The extra indexes are pip's `extra-index-url`, a `--extra-index-url` line in `requirements.txt`,
uv's `UV_INDEX` and `UV_EXTRA_INDEX_URL`, and each `[[tool.uv.index]]` entry that is neither
`explicit` nor `default`.

A pinned package, and one an extra index serves, is private, because the public services have never
heard of it. If its index only mirrors a public one, list the package under
`registries.public-packages`.

For example, this uv project sends `acme-lib` to `acme` alone and everything else to the default index:

```toml
[[tool.uv.index]]
name = "acme"
url = "https://pkgs.example/acme/simple"
explicit = true

[tool.uv.sources]
acme-lib = { index = "acme" }
```

Log in with `UV_INDEX_ACME_USERNAME` and `UV_INDEX_ACME_PASSWORD`. To pin `torch` to
`https://download.pytorch.org/whl/cpu` and still check its advisories, list `torch` under
`registries.public-packages`.

(python-release-data)=
## Where release data comes from

PyPI has two endpoints, and an index names only one. OSS IQ lists releases from the Simple API at the
index URL, as pip and uv do. It reads a release's dependencies and project URLs from the first of
these that answers:

1. **The JSON API,** when the URL ends in `/simple`: `https://mirror.example/simple` gives
   `https://mirror.example/pypi`.
2. **The release's `.metadata` file** (PEP 658), when the index serves one beside the package file.
   Nexus 3.93 and later does, and so does Artifactory with PEP 658 turned on.
3. **The `METADATA` inside a wheel,** read with HTTP Range requests, so only the end of the file
   downloads. OSS IQ skips a wheel larger than 128 KiB when its server ignores Range requests.

For any other URL, such as `https://mirror.example/root/pypi/+simple/`, OSS IQ asks no JSON API. It
never pairs your index with pypi.org's, even when you set only `OSSIQ_PYPI_SIMPLE_URL`. Set
`OSSIQ_PYPI_JSON_URL` if the index has a JSON API elsewhere.

A release that none of the three can describe, such as a source distribution on an index with no
`.metadata` files, shows no dependencies. The scan then warns that the index gave no dependencies for
the installed or recommended releases it names, and `--debug` says why for each. OSS IQ checks those
releases as if they had none, so check an update that moves one by hand.

(python-undated-releases)=
## Indexes that send no upload time

An index that answers only in HTML (PEP 503) sends no upload times. OSS IQ then reads each release as
undated, and its age shows as unknown. What happens next depends on your release cutoff:

- Without a cutoff, the cooldown doesn't hold an undated release back, and OSS IQ can recommend it.
- With a uv `exclude-newer` or a pip `uploaded-prior-to`, OSS IQ holds an undated release back. uv drops
  such a file, and pip stops the install. The report says the index sent no upload time, not that the
  release is too young.

OSS IQ offers no exemption for an undated CVE fix. The only way past uv's refusal is
`exclude-newer-package = { <name> = false }` in `[tool.uv]`, which lifts the cutoff for every release of
that package. Add it yourself if you accept that.

(python-logins)=
## Logging in to an index

OSS IQ logs in to an index the way your package manager does, from the same settings. It keeps no
secret of its own:

| Package manager | Where OSS IQ finds the login, in this order |
|---|---|
| uv | 1. The userinfo of the index URL: `https://__token__:<token>@host/simple`<br>2. `UV_INDEX_<NAME>_USERNAME` and `UV_INDEX_<NAME>_PASSWORD`, for an index with a `name` in `[[tool.uv.index]]`<br>3. `~/.netrc`<br>4. The credentials store that `uv auth login` writes<br>5. The `keyring` command, when `keyring-provider` is `subprocess` and the index names a username |
| pip | 1. The userinfo of `index-url` or `extra-index-url`, set in `PIP_INDEX_URL`, in your pip config or in `requirements.txt`<br>2. `~/.netrc`<br>3. The `keyring` command, unless `keyring-provider` is `disabled`, or is `auto` (the default) with `no-input` set |

`<NAME>` is the index name in capitals, with each non-alphanumeric character turned into `_`. An
index named `my-corp` reads `UV_INDEX_MY_CORP_USERNAME`. The `NETRC` variable moves the `.netrc`
file, as it does for pip and uv. `${VAR}` in a `requirements.txt` line expands from the environment,
as pip expands it.

A username without a password, in the URL or in `UV_INDEX_<NAME>_USERNAME`, takes its password from the
first later step that has one for that user. Write an index behind a keyring plugin, such as Azure
Artifacts or Google Artifact Registry, this way: `https://oauth2accesstoken@host/simple`.

Two details of the store and the keyring:

- The store is the plaintext `credentials.toml` in `UV_CREDENTIALS_DIR`, or in the directory that
  `uv auth dir` prints.
- `keyring` is the command of the `keyring` package, so it must be on your `PATH`. OSS IQ also uses it
  for pip's `import` provider. It runs with no input and a 30-second limit, once per index in a scan,
  and never for pypi.org.

A login covers the index and the rest of its host, because an index often serves its package files
from elsewhere on that host. It is never sent to another host, and the scan drops it from a redirect
that leaves the host. It never reaches the HTTP cache, `--debug` output or the `--verbose` settings.

(python-refusals)=
## When an index refuses or can't be asked

| The index | What OSS IQ does |
|---|---|
| Answers `401` to every package asked of it | Stops the scan with "Registry Refused Access" and names the host. The hint names where the login came from, or the variable that isn't set |
| Answers `403` to a package | Leaves that package out and lists it under *Ignored Dependencies* with the cause |
| Doesn't list the version your lockfile installed | Warns "The registry does not list the installed version of `<package>`: it may be blocked or removed there" |
| Has a URL that doesn't start with `http://` or `https://`, such as a `file://` index | Stops the scan with "Unusable Registry URL", which names the setting |
| Is named by a `requirements.txt` line whose address reads an unset variable | Stops the scan with "Unusable Registry URL", which names the variable. An unset variable in the login doesn't stop the scan: the index answers `401`, and the hint names the variable |

`--debug` logs each request with its host, so you can check which index served a package.
