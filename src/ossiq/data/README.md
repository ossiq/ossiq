# Bundled data

Reference data that OSS IQ reads at run time. Each section says what a file holds, where it came from
and how to refresh it. [OPERATIONS.md](../../../OPERATIONS.md) says how often.

## Popular package names

`popular_npm.json` and `popular_pypi.json` each hold the 5,000 most-downloaded package names of one
registry, most popular first. `ossiq check` and `ossiq add` compare the name you are about to install
with them. They warn with `LOOKALIKE` when it is a typo away from a popular package, such as `reakt`
for `react`. [`popular_names`](../service/package.py) loads them and
[`lookalike`](../risk/lookalike.py) does the comparison.

### Where the names come from

| File | Source | What the source ranks |
|---|---|---|
| `popular_pypi.json` | [top-pypi-packages](https://github.com/hugovk/top-pypi-packages) by Hugo van Kemenade (`hugovk`), at `https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json` | The 15,000 most-downloaded PyPI projects of the last month, from the [ClickHouse PyPI dataset](https://clickpy.clickhouse.com/). The source updates on the first of each month |
| `popular_npm.json` | [npm-high-impact](https://github.com/wooorm/npm-high-impact) by `wooorm`, MIT, file `lib/top-download.js` of the npm package | npm's own list of high-impact packages (1,000,000 or more downloads a week, or 500 or more dependents), crawled through [ecosyste.ms](https://ecosyste.ms/) and sorted by downloads. The package publishes a new version every three to six months |

OSS IQ keeps the first 5,000 names of each list and nothing else: no download counts and no dates.

### What the files hold

Each file is a JSON array of strings, one name per line, so a refresh reads as a diff of names.
PyPI names follow PEP 503: lowercase, with each run of `-`, `_` and `.` turned into one `-`. npm
names stay as published, scoped names such as `@types/node` included.

The lists are a heuristic, not a statement that a package is safe:

- A name on the list is never flagged, and neither is a name under 5 characters.
- OSS IQ flags a name that is one edit from a popular one, or two edits for names of 10 or more
  characters. A scoped npm name is also compared by its unscoped part.
- The npm source warns that some entries are false positives, because people can game download counts.
- A package that became popular after the last refresh is not covered until the next one.

### Refresh the files

```bash
uv run just popular-refresh
```

This runs [`qa/refresh_popular.py`](../../../qa/refresh_popular.py), which fetches both sources and
rewrites both files. It exits with an error when a source returns fewer than 5,000 names, which usually
means the source changed its format. Then run the tests that read the files:

```bash
uv run just test tests/risk/test_lookalike.py tests/service/test_package_detail.py tests/test_packaging.py
```

## npm registry signing keys

`npm_registry_keys.json` holds the public keys that the npm registry signs packages with. OSS IQ uses
them to show, without a network call, that an installed tarball came from the public npm registry.

### What the file holds

The file is a copy of the response from `https://registry.npmjs.org/-/npm/v1/keys`. OSS IQ reads three
fields of each entry and skips any key that isn't an elliptic-curve key.

| Field | Meaning | Read by OSS IQ |
|---|---|---|
| `keyid` | The key's identifier, as `SHA256:<base64>`. Each signature on a release names the `keyid` that made it. | Yes |
| `key` | The public key, as base64 DER (SubjectPublicKeyInfo). | Yes |
| `expires` | When the key stopped signing, as an ISO 8601 time, or `null` while it still signs. | Yes |
| `keytype`, `scheme` | `ecdsa-sha2-nistp256` for both keys: ECDSA on the P-256 curve with SHA-256. | No |

OSS IQ doesn't read `keytype` or `scheme`. It always verifies with ECDSA and SHA-256.

### The two keys

| `keyid` | `expires` | Verifies |
|---|---|---|
| `SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA` | `2025-01-29T00:00:00.000Z` | Only releases published before that time |
| `SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U` | `null` | Any release |

### How OSS IQ checks a release

OSS IQ treats a scope routed to its own registry, such as Artifactory or Nexus, as private. But a proxy
also serves public packages under that scope. [`confirm_mirrored`](../service/project/mirrors.py)
clears a package, so that it counts as public, when every installed tarball passes
[`npm_signed`](../adapters/api_npm.py):

1. Build the message `name@version:integrity`, where `integrity` is the tarball hash in the lockfile.
2. Take the `keyid` and `sig` pairs from the release's `dist.signatures`.
3. Skip each `keyid` that isn't in this file.
4. Skip an expired key unless the release predates its `expires` time. A release with an unknown
   publish time fails every expired key.
5. Verify `sig` over the message. One valid signature is enough.

A proxy passes on the signature that npm's public registry made, so a mirrored copy verifies. A package
stays private when OSS IQ can't show it is public: no `integrity` hash, no signature, an unknown key or
a bad signature. The check uses data the scan already fetched, so nothing leaves your machine.

### Why the keys are bundled

OSS IQ never reads the keys from a scope's own registry. A proxy serves its own signing key at the same
path. It signs its private packages with that key, so trusting it makes private packages look public.

### Refresh the file when npm rotates its keys

Until you refresh the file, releases signed with a new key stay private. Fetch the current list in the
same format as the file:

```bash
curl -s https://registry.npmjs.org/-/npm/v1/keys | python3 -m json.tool --indent 2 > src/ossiq/data/npm_registry_keys.json
```

Then run the npm adapter tests, which verify real signatures against this file:

```bash
uv run just test tests/adapters/test_api_npm.py
```
