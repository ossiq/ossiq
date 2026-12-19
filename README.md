# OSS IQ

[![PyPI version](https://img.shields.io/pypi/v/ossiq.svg)](https://pypi.org/project/ossiq)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
![maintenance-status](https://img.shields.io/badge/maintenance-actively--developed-brightgreen.svg)

> Solve dependency upgrades in one go, through your coding agent or your terminal.

OSS IQ maps the blast radius of a dependency upgrade before you make it: everything the new
version moves across your dependency graph. It checks each package's version drift, CVEs and
maintenance health, then gives you or your coding agent a deterministic, solver-backed update
plan. `ossiq apply` writes the plan and rolls back if the install fails.

Audit tools such as `npm audit` list the CVEs already in your tree, and Dependabot opens a pull
request for every update. OSS IQ answers what neither does: can you move this dependency, and
what happens if you do?

In the OSS IQ agent benchmark, a coding agent given an OSS IQ report spent 41% less per dependency
update than the same agent unassisted. It also took 60% less time and 8 turns instead of 22, and
all ten runs of one upgrade produced the same dependency tree. The benchmark used two test
projects with six dependencies each. It measures cost and time, not correctness: the unassisted
agent also got every update right. [ossiq.dev](https://ossiq.dev/) gives the method.

Free and open source (AGPL v3), for npm, pnpm, uv and pip projects.

[![OSS IQ status](https://ossiq.dev/_static/casts/ossiq-status-14-10-26.gif)](https://asciinema.org/a/1268390)

## Install

Run it without installing, from your project directory:

```bash
uvx ossiq status          # PyPI, through uv
npx @ossiq/cli status     # npm: a native binary, no Python needed
```

Or install it permanently:

| Channel | Install | Needs |
|---|---|---|
| PyPI | `uv tool install ossiq` or `pipx install ossiq` | Python 3.12+ |
| npm | `npm install -g @ossiq/cli` | Node.js only |
| Docker | `docker pull ossiq/ossiq-cli` | Docker; see the [image page](https://hub.docker.com/r/ossiq/ossiq-cli) |

The npm package ships native binaries for macOS (arm64, x64), Linux with glibc (arm64, x64) and
Windows (x64). On Windows on Arm and on Alpine Linux, install from PyPI.

Every PyPI wheel, release binary and npm package carries signed SLSA Build Level 3 provenance.
To check an artifact before you run it, see
[Verifying a release](https://ossiq.dev/how-to/verifying-a-release.html). The Docker image
installs from PyPI and sits outside that chain.

## Log in to GitHub

OSS IQ reads repository details from GitHub, and with `--disable-ossiq-api` also commits and activity,
so a full scan can need hundreds of API requests.
Log in once to raise GitHub's limit from 60 requests an hour to 5,000:

```bash
ossiq auth login
```

Open the URL it prints, enter the code, and approve **OSS IQ**. The token goes to your operating
system's secret store (macOS Keychain, Windows Credential Manager or Secret Service on Linux),
never to a file. It has no scopes, expires after 8 hours, and refreshes by itself.

In CI and containers, set `OSSIQ_GITHUB_TOKEN` instead. See
[Log in to GitHub](https://ossiq.dev/how-to/github-login.html) for CI, agents and troubleshooting.

## Five questions, one command each

| Question | Command | What you get |
|---|---|---|
| What state is my project in? | `ossiq status` | Version drift, CVEs and maintenance health for every direct and transitive dependency |
| Is this package worth depending on? | `ossiq info requests` | One package inside your project: drift, CVEs, tree path, peer requirements |
| Is it safe to add right now? | `ossiq add requests` | A quality gate in front of `npm install`, `pnpm add` and `uv add`. It installs the recommended version after you confirm (or with `--yes`), and critical warnings block the add. `ossiq check requests` gives the verdict alone |
| What can I upgrade without breaking the tree? | `ossiq plan`, then `ossiq apply` | `plan` previews what the solver would update and writes nothing. `apply` writes it after you confirm, and rolls back if the install fails |
| Can my coding agent do all of this? | `ossiq install skills` | The same checks for Claude Code, OpenAI Codex and GitHub Copilot: see [Use with coding agents](#use-with-coding-agents) |

To share a scan or gate CI on it, write a report:

```bash
ossiq html --output report.html # a self-contained HTML report to share
ossiq export --output scan.json # versioned JSON for CI gates
```

Every command except `install skills` takes an optional project path (default: `.`). Every
option is in the [reference](https://ossiq.dev/reference.html).

## Use with coding agents

Give Claude Code, OpenAI Codex or GitHub Copilot four skills, one per intent. They tell the agent to
change dependencies only through OSS IQ, so it gets a solved plan instead of researching versions itself:

| Skill | Use it to |
|---|---|
| `ossiq-add` | Judge a new package (allow, warn or block) before it is installed |
| `ossiq-status` | Review what is outdated or risky, without changing a file |
| `ossiq-security` | Fix known vulnerabilities only, one tested step and one commit at a time |
| `ossiq-upgrade` | Update the whole project, or one package, one tested step and one commit at a time |

```bash
ossiq install skills            # all three tools
ossiq install skills claude     # or one: claude, codex, copilot
npx skills add ossiq/ossiq      # only the skills, for any agent that skills.sh supports
```

Ask for a skill by name to be sure the agent uses it: `/ossiq-add` in Claude Code, or "use the ossiq-add skill"
in another agent. OSS IQ tests each skill that way, in Claude Code and Codex. Whether an agent picks a skill up on its own depends
on its model. Skills from `npx skills add` run a bare `ossiq`, so it must be on your `PATH`.

The skills only advise. To make the agent use OSS IQ, install the hook in your project. It denies raw
package-manager commands and manifest edits in Claude Code, Codex and Copilot, for npm, pnpm and uv:

```bash
ossiq install hooks             # in the project directory
```

All three tools get the skills. Claude Code and Codex also get a local MCP server (`ossiq mcp`)
with four read-only tools:

| Tool | Answers |
|---|---|
| `ossiq_check` | May I add this package? Allow, warn or block, without scanning the project. |
| `ossiq_evaluate_dependency` | Should I add this package, and at which version? |
| `ossiq_evaluate_updates` | Which existing dependencies should I update, and in what order? |
| `ossiq_update_context` | What breaks if I move this package to a specific version, and is there a better one? |

If the agent needs a GitHub login, it shows you the code and retries after you approve.

## Supported ecosystems

| Ecosystem | Supported | Not yet |
|---|---|---|
| JavaScript | [npm](https://docs.npmjs.com/cli/v11/commands/npm) (`package.json` + `package-lock.json`), [pnpm](https://pnpm.io/) (`package.json` + `pnpm-lock.yaml`) | [Yarn](https://yarnpkg.com/): read as an npm project, without `yarn.lock` |
| Python | [uv](https://docs.astral.sh/uv/) (`pyproject.toml` + `uv.lock`), [pip lock](https://pip.pypa.io/en/stable/cli/pip_lock/) (`pylock.toml`), [pip](https://pip.pypa.io/en/stable/reference/requirements-file-format/) (`requirements.txt`) | [Poetry](https://python-poetry.org/): export to `pylock.toml` instead |

Data comes from [OSV](https://osv.dev/), the [npm registry](https://www.npmjs.com/),
[PyPI](https://pypi.org/) and [GitHub](https://github.com/). The look-alike check in `ossiq check` and
`ossiq add` compares a new name with the 5,000 most-downloaded packages of each registry, taken from
[top-pypi-packages](https://github.com/hugovk/top-pypi-packages) for PyPI and
[npm-high-impact](https://github.com/wooorm/npm-high-impact) for npm.

OSS IQ scans a project against the mirror or private registry it installs from. It reads the
registry and its login where your package manager does:

- `.npmrc` for npm and pnpm;
- the indexes, `UV_INDEX_<NAME>_*` variables, `~/.netrc`, `uv auth login` store and keyring for uv;
- pip's config, `~/.netrc` and keyring for pip.

It never falls back to the public registry, and it keeps private package names off public services.
See [Private registries](https://ossiq.dev/private-registries/index.html), and what it
[doesn't support](https://ossiq.dev/private-registries/limits.html).

## Documentation

- [Getting started](https://ossiq.dev/getting-started.html)
- [Log in to GitHub](https://ossiq.dev/how-to/github-login.html)
- [Set a supply-chain policy](https://ossiq.dev/how-to/set-a-supply-chain-policy.html)
- [Upgrade one package at a time](https://ossiq.dev/how-to/upgrade-step-by-step.html)
- [Private registries](https://ossiq.dev/private-registries/index.html): Artifactory, Nexus, GitHub Packages,
  GitLab and other mirrors, with CI logins and what isn't supported
- [Reference](https://ossiq.dev/reference.html)
- [Explanation](https://ossiq.dev/explanation/index.html), starting with
  [the update pyramid](https://ossiq.dev/recommendations/update-pyramid.html)
- [Tutorials](https://ossiq.dev/tutorials/index.html), including a
  [GitHub Actions quality gate](https://ossiq.dev/tutorials/tutorial-github-actions.html)
- [Verifying a release](https://ossiq.dev/how-to/verifying-a-release.html)

## Contributing

```bash
git clone https://github.com/ossiq/ossiq.git
cd ossiq
uv sync
uv run ossiq status

# Point the agent skill and MCP server at your checkout instead of PyPI
uv run ossiq install skills --dev "$(pwd)"
```

Issues and pull requests are welcome; start with the
[issue tracker](https://github.com/ossiq/ossiq/issues).

## License

Licensed under the [GNU Affero General Public License v3.0](https://github.com/ossiq/ossiq/blob/main/LICENSE).
