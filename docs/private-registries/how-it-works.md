---
title: How OSS IQ treats a private registry
description: "Why the registry you install from is OSS IQ's source of truth, why it never falls back to npmjs or pypi.org, how a package name becomes private, and what that costs."
---

# How OSS IQ treats a private registry

**The registry your package manager installs from is the source of truth. OSS IQ asks it with the
same login, and never fills a gap from npmjs or pypi.org.**

| When the registry | OSS IQ | Because |
|---|---|---|
| Answers | Plans with the versions it lists, and no others | Every recommendation is one you can install |
| Refuses every request (`401`) | Stops the scan and names the host | The login is wrong, and a report without the registry's packages would mislead |
| Refuses one package (`403`) | Leaves that package out and names it | Your login or the registry's policy excludes it; the rest of the scan holds |
| Has a URL OSS IQ can't ask | Stops the scan and names the line | Asking the public registry instead would leak names |
| Serves a package routed to it alone | Keeps the package's name off public services | The public services have never heard of it |

Part of [Private registries](index.md).

## Why OSS IQ never falls back to the public registry

A fallback would fail in two ways:

- **It leaks names.** Asking npmjs or pypi.org about `acme-billing` tells the public registry that
  your company uses a package of that name. Anyone who reads its logs learns it too.
- **It reads someone else's package.** If a stranger publishes `acme-billing` on the public
  registry, a fallback reads that package's versions and dependencies. OSS IQ would then plan an
  update to a release your package manager never sees, or one it should never install. This is how
  dependency confusion attacks work.

So a registry that refuses every request stops the scan, and so does a registry URL OSS IQ can't
ask. Stopping costs one failed run. A fallback would cost a report you can't trust.

## The registry decides which versions exist

A registry can vet versions before it serves them. Sonatype's Policy-Compliant Component Selection
removes versions that fail policy from npm and PyPI metadata, and JFrog's Compliant Version Selection
does the same for npm. OSS IQ plans updates with the versions the registry lists, so the plan only
recommends what the registry lets you install.

The same rule hides what the registry hides. The latest version in the report is the newest your
registry lists, which can be older than the public one. OSS IQ doesn't compare the two, because that
would send every name to the public registry.

## How a package name becomes private

OSS IQ keeps a package's name off OSV, GitHub, changelog IQ and download counts when:

- your config routes it to a registry of its own: an npm scope with `@scope:registry`, a Python
  package pinned to an index, or one that an extra index serves;
- or its name matches `registries.private-packages` in `.ossiq.yaml`.

Two things clear a routed name:

- **npm's signature.** A proxy such as Artifactory or Nexus also serves public packages under a
  routed scope. When every installed copy carries the public npm registry's signature, OSS IQ treats
  the package as public. It checks the signature on your machine, with keys that ship with OSS IQ.
- **`registries.public-packages`**, for a public package you route to your own index, such as `torch`
  from the PyTorch index.

A name that matches `registries.private-packages` stays private whatever clears it.

A package on the default registry isn't routed anywhere, so OSS IQ treats it as public. When one
company registry serves everything, list your own packages under `registries.private-packages`.

## Registry answers are cached per login

OSS IQ caches registry answers for 30 minutes, under a key that includes the login. Two logins on one
machine, or one shared CI cache, never see each other's private metadata. A yanked release or a new
advisory shows up within those 30 minutes.

## What this risks

| Risk | How it surfaces | What to do |
|---|---|---|
| A private package's known vulnerabilities go unchecked | The report warns "Private packages are not checked against public advisories" | Add `osv` to `registries.share-private-names-with` if the names may leave your network |
| With one registry for everything, your own package names reach public services | Nothing warns you: OSS IQ treats every name as public | List your packages under `registries.private-packages` |
| pip installs another version than the one OSS IQ reports, from another index | The installed version differs from the plan | Use a uv `explicit` index, or one registry that serves both |
| Your registry lags the public one | The latest version in the report is older than the public latest | Compare with the public registry outside OSS IQ |
| An index with no upload times holds releases back under a release cutoff | The plan says the release has no upload time on its index | Use an index that serves the JSON Simple API (PEP 691) |
| A setting OSS IQ doesn't read routes packages elsewhere | OSS IQ asks the default registry | See [What OSS IQ doesn't support](limits.md), and set the matching `OSSIQ_*` variable |
