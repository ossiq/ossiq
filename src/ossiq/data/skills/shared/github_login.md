## When OSS IQ asks for a GitHub login

A command that scans the project can stop with exit `75` and print a GitHub URL and a code on stderr. That is
a login waiting for approval, not a failure. Never ask the engineer for a token, and never put one on a command
line.

1. Show the engineer the URL and the code exactly as printed, and wait until they say they approved it.
2. Run `{{ossiq}} auth login --resume`. Exit `0` means logged in: run the command that stopped again. Exit `75`
   means it is not approved yet.
3. If it fails with "GitHub Login Expired", run `{{ossiq}} auth login --no-wait` for a new code and go back to
   step 1.

In CI, or on a machine without a system keyring, the engineer sets `OSSIQ_GITHUB_TOKEN` in the environment
instead.
