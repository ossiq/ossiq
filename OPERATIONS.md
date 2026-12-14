# Operations

Recurring maintenance jobs for OSS IQ's maintainers: how often to run each one, where its input comes
from, and how to check the result. Each job has its own section. The jobs refresh files that OSS IQ
bundles. [`src/ossiq/data/README.md`](src/ossiq/data/README.md) says what each file holds.

## Schedule

| Job | Run it | Input comes from | Command |
|---|---|---|---|
| [Refresh the popular package lists](#refresh-the-popular-package-lists) | Every quarter, and before a release when the files are over 3 months old | [top-pypi-packages](https://github.com/hugovk/top-pypi-packages) and [npm-high-impact](https://github.com/wooorm/npm-high-impact) | `uv run just popular-refresh` |
| [Check the npm registry signing keys](#check-the-npm-registry-signing-keys) | Before every release, and when npm announces a key rotation | `https://registry.npmjs.org/-/npm/v1/keys` | The `diff` in that section, then `curl` when it differs |

Commit each job separately, so one can be reverted without the other.

## Refresh the popular package lists

**Why.** `ossiq check` and `ossiq add` warn about a package name that is one typo away from a popular
package. The lists in `src/ossiq/data/popular_npm.json` and `popular_pypi.json` are what it compares
against. A package that became popular after the last refresh is not protected until the next one.

**How often.** Every quarter. The PyPI source updates on the first of each month, and npm-high-impact
publishes every three to six months. The top 5,000 names change slowly, so a quarterly refresh keeps
the lists current enough. Refresh sooner when a typosquatting campaign targets a package that is not in
the lists yet.

**Where the files come from.**

| File | Source | URL the script reads |
|---|---|---|
| `popular_pypi.json` | top-pypi-packages by Hugo van Kemenade (`hugovk`): the most-downloaded PyPI projects of the last month, from the ClickHouse PyPI dataset | `https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json` |
| `popular_npm.json` | npm-high-impact by `wooorm` (MIT): npm's high-impact packages, sorted by downloads | `https://unpkg.com/npm-high-impact@latest/lib/top-download.js` |

**Steps.**

1. Install the dependencies with `uv sync --all-extras`.
2. Run `uv run just popular-refresh`. It prints the count and the first and last name of each file. It
   exits with an error when a source returns fewer than 5,000 names.
3. Read the diff with `git diff --stat src/ossiq/data/` and `git diff src/ossiq/data/ | head -80`. Most
   changes should be near the end of each list. The head of each list should still be well-known
   packages. A short or unfamiliar list means the source changed. Open the source's README and fix the
   parser in `qa/refresh_popular.py` (`pypi_names` or `npm_names`) before you commit anything.
4. Run `uv run just test tests/risk/test_lookalike.py tests/service/test_package_detail.py tests/test_packaging.py`.
5. Spot-check the gate on a real typo. `uv run ossiq check reakt testdata/npm/small-cjs --format agent`
   should list `LOOKALIKE` in `warnings`.
6. Run `uv run just qa`.
7. Commit both files together. Name the source versions in the message: the `last_update` field of the
   PyPI file and the `npm-high-impact` version (`npm view npm-high-impact version`).

**If it goes wrong.** Restore the files with `git checkout -- src/ossiq/data/popular_npm.json src/ossiq/data/popular_pypi.json`.
A network error needs only a rerun. If a source disappears, the bundled lists keep working and only
the refresh stops.

**Terms of the sources.** npm-high-impact is MIT licensed. The top-pypi-packages repository had no
LICENSE file at the root of its main branch when this was written. OSS IQ ships names only, with no
counts. Check the terms again before you add a source.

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
