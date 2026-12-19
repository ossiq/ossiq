# Bundled data

Reference data that OSS IQ reads at run time. Each section says what a file holds, where it came from
and how to refresh it. [OPERATIONS.md](../../../OPERATIONS.md) says how often.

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
