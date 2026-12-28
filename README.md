# OSS IQ

<!-- mcp-name: io.github.ossiq/ossiq -->

[![PyPI version](https://img.shields.io/pypi/v/ossiq.svg)](https://pypi.org/project/ossiq)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
![maintenance-status](https://img.shields.io/badge/maintenance-actively--developed-brightgreen.svg)

**Every dependency upgrade, solved and tested before you keep it.**

`npm audit` lists CVEs. Dependabot opens pull requests. OSS IQ works out which versions fit together,
installs them one step at a time, and runs your tests after each step. A step that fails is rolled back.

Use it in your terminal or through your coding agent, on npm, pnpm, uv and pip projects. It's free and
open source, and needs no account.

[![Terminal recording of ossiq status, which lists the packages that need action](https://ossiq.dev/_static/casts/ossiq-screencast-28-12-2026.gif)](https://asciinema.org/a/1277346)

## Try it

Scan your project from its directory. The scan changes no files:

```bash
uvx ossiq status          # through uv
npx @ossiq/cli status     # through npm, no Python needed
```

To keep it, run `uv tool install ossiq` or `npm install -g @ossiq/cli`.

## What you can do

| You want to | Run |
|---|---|
| See what is outdated, vulnerable or unmaintained | `ossiq status` |
| Check a package, then install it | `ossiq add express` |
| Preview the upgrades | `ossiq upgrade plan` |
| Install them, one tested step at a time | `ossiq upgrade all --test-command "npm test"` |
| Share the scan as one HTML file | `ossiq html --output report.html` |

## Hand it to your coding agent

Install the skills for Claude Code, OpenAI Codex and GitHub Copilot:

```bash
ossiq install skills
```

Then ask for one by name. In Claude Code:

```text
/ossiq-upgrade Update this project's dependencies. Its tests run with `npm test`.
```

In the OSS IQ benchmark, an agent given an OSS IQ report took a median of 38 seconds per update, down
from 96. Each update cost 41% less. The two test projects were small, and the agent got every update right
with or without OSS IQ. [Benchmark method and limits](https://ossiq.dev/llms.txt)

## Documentation

- [Get started](https://ossiq.dev/getting-started.html)
- [Add a package](https://ossiq.dev/basics/add-a-package.html)
- [Upgrade your dependencies](https://ossiq.dev/basics/upgrade.html)
- [Set up your coding agent](https://ossiq.dev/basics/coding-agents.html): skills, install hook and MCP server
- [Reports and CI](https://ossiq.dev/basics/reports-and-ci.html)
- [More details](https://ossiq.dev/more-details.html): every option, private registries, and the reasons
  behind each recommendation

## Contributing

Issues and pull requests are welcome. Start with the
[contributing guide](https://github.com/ossiq/ossiq/blob/main/CONTRIBUTING.md).

OSS IQ is licensed under the [GNU AGPL v3](https://github.com/ossiq/ossiq/blob/main/LICENSE).
