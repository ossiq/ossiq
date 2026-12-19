## Dependencies change only through OSS IQ

Never edit a manifest or a lockfile by hand (`package.json`, `pyproject.toml`, `package-lock.json`,
`pnpm-lock.yaml`, `uv.lock`), and never run a package manager to change dependencies:
`npm install <pkg>`, `npm update`, `pnpm add`, `pnpm update`, `uv add`, `uv remove`, `uv lock --upgrade`,
`pip install`. A new package goes in through `{{ossiq}} add`, after `{{ossiq}} check`. A version change goes
through `{{ossiq}} upgrade`. If neither can do what is needed, tell the engineer instead of working around it. A hook may refuse such a command: follow the
reason it gives instead of trying another way.
