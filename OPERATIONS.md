# Operations

Recurring maintenance jobs for OSS IQ's maintainers: how often to run each one, where its input comes
from, and how to check the result. Each job has its own section. The jobs refresh files that OSS IQ
bundles. [`src/ossiq/data/README.md`](src/ossiq/data/README.md) says what each file holds.

## Schedule

| Job | Run it | Input comes from | Command |
|---|---|---|---|
| [Check the npm registry signing keys](#check-the-npm-registry-signing-keys) | Before every release, and when npm announces a key rotation | `https://registry.npmjs.org/-/npm/v1/keys` | The `diff` in that section, then `curl` when it differs |

Commit each job separately, so one can be reverted without the other.

## Check the npm registry signing keys

**Why.** OSS IQ verifies npm's signatures with the keys in `src/ossiq/data/npm_registry_keys.json`, to
tell a public package from a private one on a mirror. When npm signs with a key the file lacks, those
releases stay private until you refresh the file.

**How often.** Before every release, because npm rotates keys rarely and without a fixed schedule. Also
when npm announces a rotation.

**Where the file comes from.** `https://registry.npmjs.org/-/npm/v1/keys`, copied as returned and
formatted with `python3 -m json.tool --indent 2`.

**Steps.**

1. Compare the live keys with the file:

   ```bash
   curl -s https://registry.npmjs.org/-/npm/v1/keys | python3 -m json.tool --indent 2 | diff - src/ossiq/data/npm_registry_keys.json && echo "keys unchanged"
   ```

   Stop here when it prints `keys unchanged`.
2. When it differs, write the new file:

   ```bash
   curl -s https://registry.npmjs.org/-/npm/v1/keys | python3 -m json.tool --indent 2 > src/ossiq/data/npm_registry_keys.json
   ```

3. Run `uv run just test tests/adapters/test_api_npm.py`. Its tests verify real signatures against the
   file.
4. Update the table in [`src/ossiq/data/README.md`](src/ossiq/data/README.md#the-two-keys) when npm added
   a key or one expired.
5. Run `uv run just qa`, then commit the file with the README change.

**If it goes wrong.** Restore the file with `git checkout -- src/ossiq/data/npm_registry_keys.json`. A
failed adapter test after a refresh means the response format changed. Read the three fields OSS IQ uses
(`keyid`, `key`, `expires`) in the README before you edit the parser.

## Add a job to this file

Give each recurring job the same parts:

- why it exists;
- how often to run it;
- where its input comes from, as a URL or a command;
- numbered steps, ending with one check;
- how to undo it.

Then add a row to the schedule table.
