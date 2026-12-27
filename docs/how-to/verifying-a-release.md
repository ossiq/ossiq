---
title: Verify a release
description: "Check with gh attestation verify that the OSS IQ wheel, binary or npm package you downloaded was built by OSS IQ's GitHub Actions workflows from its release tag."
---

# Verify a release

Run `gh attestation verify` on an OSS IQ file you downloaded to check that OSS IQ's own GitHub Actions workflows
built it, and from which release. Every release file has signed
[SLSA](https://slsa.dev/spec/v1.2/build-track-basics) build provenance that covers its exact bytes.

You need:

- [`gh`](https://cli.github.com/) 2.68 or newer, logged in with `gh auth login`
- A version to check, 0.1.13 or later. Older releases don't have provenance for every kind of file

In each command, replace `X.Y.Z` with the version. Keep both `--signer-workflow` and `--source-ref`, because
[a check without them passes too much](#why-you-need-both-options).

## Check the PyPI package

Download the wheel without installing it, then check it:

```bash
pip download --no-deps --only-binary :all: ossiq==X.Y.Z

gh attestation verify ossiq-X.Y.Z-py3-none-any.whl \
  --repo ossiq/ossiq \
  --signer-workflow ossiq/ossiq/.github/workflows/reusable-build-dist.yml \
  --source-ref refs/tags/vX.Y.Z
```

When the file passes, your terminal shows this line:

```text
✓ Verification succeeded!
```

In a script, a file that passes prints nothing and exits with status 0. A file that fails exits with status 1.

To run the file you checked, install it from disk with `uv tool install ./ossiq-X.Y.Z-py3-none-any.whl`. Its
dependencies still come from your package index.

For the source distribution, use `curl`. `pip download` would run the package's build code before you can check
the file:

```bash
curl -LO https://files.pythonhosted.org/packages/source/o/ossiq/ossiq-X.Y.Z.tar.gz

gh attestation verify ossiq-X.Y.Z.tar.gz \
  --repo ossiq/ossiq \
  --signer-workflow ossiq/ossiq/.github/workflows/reusable-build-dist.yml \
  --source-ref refs/tags/vX.Y.Z
```

## Check a standalone binary

Download the archive for your platform (`darwin-arm64`, `darwin-x64`, `linux-arm64`, `linux-x64` or
`win32-x64`), then check it:

```bash
gh release download vX.Y.Z --repo ossiq/ossiq --pattern ossiq-linux-x64.tar.gz

gh attestation verify ossiq-linux-x64.tar.gz \
  --repo ossiq/ossiq \
  --signer-workflow ossiq/ossiq/.github/workflows/reusable-build-binaries.yml \
  --source-ref refs/tags/vX.Y.Z
```

The file name has no version in it, so only `--source-ref` tells you which release you have. You don't need
`SHA256SUMS` from the release page: it catches a damaged download, and this check does too.

## Check the npm packages

`@ossiq/cli` is a small launcher. The program itself is in a package for your platform, such as
`@ossiq/cli-linux-x64`, so check both:

```bash
npm pack @ossiq/cli@X.Y.Z @ossiq/cli-linux-x64@X.Y.Z

gh attestation verify ossiq-cli-X.Y.Z.tgz \
  --repo ossiq/ossiq \
  --signer-workflow ossiq/ossiq/.github/workflows/reusable-build-npm.yml \
  --source-ref refs/tags/vX.Y.Z

gh attestation verify ossiq-cli-linux-x64-X.Y.Z.tgz \
  --repo ossiq/ossiq \
  --signer-workflow ossiq/ossiq/.github/workflows/reusable-build-npm.yml \
  --source-ref refs/tags/vX.Y.Z
```

`npm pack` downloads the same bytes that `npm install` gets.

If a project installs `@ossiq/cli`, you can also run `npm audit signatures` there. It checks the npm registry's
signatures and provenance for every package in the project. It doesn't work for a global install.

## Read the SBOM

The wheel and the source distribution also have a signed software bill of materials (SBOM) in CycloneDX 1.5
format. It lists the runtime dependencies at the versions `uv.lock` pins for that release. Check it and save it to
a file:

```bash
gh attestation verify ossiq-X.Y.Z-py3-none-any.whl \
  --repo ossiq/ossiq \
  --signer-workflow ossiq/ossiq/.github/workflows/reusable-build-dist.yml \
  --source-ref refs/tags/vX.Y.Z \
  --predicate-type https://cyclonedx.org/bom \
  --format json --jq '.[0].verificationResult.statement.predicate' > ossiq-sbom.json
```

Your own install can have other versions, because pip and uv choose them from the ranges the wheel declares. The
binaries and the npm packages have no signed SBOM.

## What each attestation proves

| Attestation | Signed by the workflow | What it covers | SLSA level |
|---|---|---|---|
| Build provenance for PyPI | `reusable-build-dist.yml` | The wheel and the source distribution | Build L3 |
| Build provenance for binaries | `reusable-build-binaries.yml` | The `.tar.gz` of each platform | Build L3 |
| Build provenance for npm | `reusable-build-npm.yml` | The `.tgz` of each npm package | Build L3 |
| SBOM | `reusable-build-dist.yml` | The runtime dependencies in `uv.lock` | — |
| npm's own provenance | `binaries.yml` | Each published npm package | Build L2 |
| PyPI's own attestation ([PEP 740](https://peps.python.org/pep-0740/)) | `release.yml` | Which workflow uploaded each file, not how it was built | — |

The commands on this page check the first four. `npm audit signatures` checks npm's own provenance, and PyPI
shows its attestation for each file at `https://pypi.org/project/ossiq/X.Y.Z/#files`.

### Why you need both options

**`--signer-workflow` checks who built the file.** OSS IQ builds in the `reusable-build-*.yml` workflows and
publishes from others. A publishing workflow can't sign as a build workflow, and that separation is what makes the
provenance Build L3 instead of L2. Without this option, a file signed by any workflow in the repository passes.

**`--source-ref` checks what it was built from.** The same build workflow signs every release, and also test
builds from a branch. Without this option, an older release or a test build passes as the version you asked for.

You can keep these commands in a script. The workflow names are part of OSS IQ's public interface, and the release
notes say when one changes.

### What the check doesn't cover

- **The Docker image.** `ossiq/ossiq-cli` installs `ossiq` from PyPI and has no signed provenance of its own.
  Checking the wheel tells you nothing about how the image was built.
- **A copy you already installed.** The commands check the file you download. To be sure of what you run, install
  the file you checked.
- **What the code does.** Provenance says which workflow built a file, and from which commit. It doesn't say that
  the code is safe.
- **Reproducible builds.** OSS IQ doesn't promise that a rebuild gives the same bytes.

## If verification fails

A failure doesn't have to mean that someone changed the file. Look for the message in this table:

| The error contains | What it means | What to do |
|---|---|---|
| `expected SourceRepositoryRef to be` | The file is from another release, or from a branch | Download the version you want again |
| `HTTP 404: Not Found` and `attestations/sha256:` | No attestation exists for these bytes. The release can be older than 0.1.13, a mirror can have repackaged the file, or someone changed it | Download the file straight from PyPI, npm or GitHub, and check that one |
| `verifying with issuer "sigstore.dev"` | A different workflow signed the file | Use the `--signer-workflow` value for that kind of file |
| `unknown flag: --source-ref` | Your `gh` is older than 2.68 | Update `gh` |
| `gh auth login` | `gh` isn't logged in | Log in, or set `GH_TOKEN` |

If a fresh download of version 0.1.13 or later still fails, report it privately. See
[SECURITY.md](https://github.com/ossiq/ossiq/blob/main/SECURITY.md).
