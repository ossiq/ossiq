---
title: Dependency skills and MCP server for Claude Code, Codex and Copilot
description: "Install four OSS IQ skills for Claude Code, OpenAI Codex or GitHub Copilot, add the hook that denies raw installs, and ask for a skill by name."
---

# Set up your coding agent

Give Claude Code, OpenAI Codex or GitHub Copilot four OSS IQ skills. Your agent then checks a package
before it adds it, and upgrades one tested step at a time.

## Install the skills and the hook

Install the skills once per machine, then the hook in each project:

```bash
ossiq install skills     # what to do: four skills for all three agents
ossiq install hooks      # what not to do: deny raw installs in this project
```

In Codex, open the project and run `/hooks` once to trust the hook.

| Part | What it does |
|---|---|
| Skills | Tell the agent to change dependencies through OSS IQ. An agent can still ignore them |
| Hook | Denies commands such as `npm install <pkg>` and hand edits of your dependencies, for npm, pnpm and uv |
| MCP server | Gives Claude Code and Codex four read-only tools. `install skills` sets it up |

To set up one agent, name it: `ossiq install skills claude` (or `codex`, `copilot`). To remove
everything, run `ossiq uninstall skills`, and `ossiq uninstall hooks` in each project.

For any other agent that [skills.sh](https://skills.sh) supports, run `npx skills add ossiq/ossiq`.
Those skills need `ossiq` [installed permanently](../getting-started.md#install-oss-iq), or `uvx`.

## Ask for a skill by name

| You want to | Skill | What changes |
|---|---|---|
| Add a package | `ossiq-add` | Manifest and lockfile |
| See what is outdated or risky | `ossiq-status` | Nothing |
| Fix known vulnerabilities only | `ossiq-security` | One commit per step |
| Update the project or one package | `ossiq-upgrade` | One commit per step |

Copy a prompt, and give your own test command. OSS IQ tests these prompts in Claude Code and Codex:

```text
/ossiq-status What is outdated in this project?
/ossiq-add Add the `request` package to this project.
/ossiq-security Fix the known vulnerabilities in this project. Its tests run with `npm test`.
/ossiq-upgrade Update this project's dependencies. Its tests run with `npm test`.
/ossiq-upgrade This project needs semver 7 or later. Use the standard update tier. Its tests run with `npm test`.
```

- **In Codex or Copilot**, start with "Use the ossiq-upgrade skill." instead of `/ossiq-upgrade`.
- **To move one package**, name the update tier too, or the agent stops to ask for it.
- **Before an upgrade**, commit or stash your work. The agent needs a clean `git status`.
- **Name the skill.** Whether an agent picks one on its own depends on its model, not on OSS IQ.

## More details

- [What the agent does in each skill](../how-to/work-with-a-coding-agent.md), when it stops to ask you,
  and how to troubleshoot it
- [What `install skills` writes](../reference/commands.md#install-skills), and
  [what the hook denies](../reference/commands.md#install-hooks)
- [The four MCP tools](../reference/export-and-agent-format.md#mcp-tools)
