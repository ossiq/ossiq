# CHANGELOG



## v0.1.16 (2026-12-29)


### Feature

* feat(upgrade): show test output only on failure or `--verbose` (GH-196) ([`1c7a608`](https://github.com/ossiq/ossiq/commit/1c7a608e76b57a34339d11bc5583ff3630205e50))
The test command gets no keyboard input unless `--verbose` is set,
and its held output also prints on Ctrl-C. `upgrade all` shows the
package manager's reason for a refused install, `apply` says when it
starts installing, and the step list explains "no longer recommended".

* feat(adapters): keep package manager output for failed runs (GH-196) ([`1503fda`](https://github.com/ossiq/ossiq/commit/1503fdafa047bddd3ccbc95800bf3d229009ea56))
Upgrade installs and syncs now run quietly unless `--verbose` is set,
and a refused run carries what the package manager said, up to the
last 40 lines of stdout. This also keeps the errors that pnpm prints
on stderr, which were lost when stdout held progress lines.

* feat(release): describe OSS IQ for package and MCP registries (GH-196) ([`a3a3907`](https://github.com/ossiq/ossiq/commit/a3a39076110194aef538be0e816c1ad3df6cfa20))
PyPI and npm get a new summary, keywords and links, and `server.json`
with the `mcp-name` marker prepares an MCP Registry entry. The release
script keeps the version in `server.json` current.

* feat(mcp): report policy refusals and CVEs in update context (GH-196) ([`45b2550`](https://github.com/ossiq/ossiq/commit/45b25509c206749a11f7425c9d5a51b3cf0a0ff5))
The verdict can be `policy_violation`, and `policy_refusals` lists
the releases the policy refuses on the way. `cves` lists the
target's CVEs, also for a package that isn't installed, or is null
when they could not be checked.

* feat(solver): accept releases that are exempt from the cooldown (GH-196) ([`58f1f75`](https://github.com/ossiq/ossiq/commit/58f1f7532199f68f2532652fa8816f3f9c33d5ad))
The solver takes the releases a policy exempts for each package and
no longer counts their age against them.

* feat(frontend): mark held packages in the report (GH-196) ([`d0afc51`](https://github.com/ossiq/ossiq/commit/d0afc51f413ec0ce15836f22443b9f747b558f0f))
The table and the detail panel show that a package is held and why.
The constraint legend no longer mentions pip constraint files.

* feat(upgrade): show and limit the ranges a step rewrites (GH-196) ([`870973e`](https://github.com/ossiq/ossiq/commit/870973e73498aed30b9d4f14a92045a301936a65))
The plan and the upgrade session list each declared range before and
after, and the tags that pnpm projects pin. `--raise-caps-to` and
`upgrade.raise-caps-to` set how far a widened range reaches.

* feat(status): show which packages .ossiq.yaml holds (GH-196) ([`8aa800b`](https://github.com/ossiq/ossiq/commit/8aa800b6324c375cf769fde637ea344c2a12a35e))
Status, info, the export and the agent answers now mark a held
package and give its reason. A held package that is behind reads
`Held` instead of asking for an update.

* feat(adapters): write widened ranges with every package manager (GH-196) ([`6947580`](https://github.com/ossiq/ossiq/commit/6947580128da67ab4b5f89ca1dc807122073de08))
Each manager rewrites a declared range instead of pinning it and can
report what it will write before writing it. pnpm also replaces
dist-tags with the locked version, so an install cannot move them.

* feat(solver): widen declared ranges in the style they were written (GH-196) ([`3f321e4`](https://github.com/ossiq/ossiq/commit/3f321e47783f164e88a28e890457be275be9d0a7))
A range can now be raised to admit a version outside it, up to the
picked version, its line or the next major. Ranges declared in
several sections are combined, and npm aliases are split from the
range inside them.

* feat(upgrade): list the CVEs a plan leaves open (GH-196) ([`88f0653`](https://github.com/ossiq/ossiq/commit/88f0653f8d200d4051327d9767611345e091866f))
A security plan read as if it had fixed everything, although it
moves only for exploitable CVEs and may queue only some packages.
The plan now names each advisory that stays and why, and
`upgrade plan` accepts `--package`.

* feat(adapters): fetch every advisory of a package from OSV (GH-196) ([`17c321f`](https://github.com/ossiq/ossiq/commit/17c321fe6eb96194ee1ac8ad5745886e7a40dd17))
Only the installed version was asked about, so nothing was known
about the releases an upgrade could move to. Advisories with a
`MAL-` id are marked as malware and rated critical, since they carry
no CVSS vector.

* feat(cli): add `ossiq uninstall skills` and `uninstall hooks` (GH-196) ([`0031ac4`](https://github.com/ossiq/ossiq/commit/0031ac44cacc4cb132b77746fa43c88f69f3d4a3))
The new commands remove what `install skills` and `install hooks`
wrote, including files from earlier releases, and keep everything
the user added. The docs and the manual QA cases cover them.

* feat(cli): add upgrade all and turn plan and apply into aliases (GH-196) ([`b06eb48`](https://github.com/ossiq/ossiq/commit/b06eb48f06fbbd441c1a78a1a13acf3177d3cf2f))
`upgrade all` asks before it starts and again whether to keep the
result, and `--yes` skips both questions. `ossiq plan` and `ossiq
apply` print a deprecation notice and run `upgrade plan` and
`upgrade all`, so the old plan renderer and its messages are gone.

* feat(upgrade): add a loop that runs every step with rollback (GH-196) ([`5ca4f84`](https://github.com/ossiq/ossiq/commit/5ca4f84f58a8e4bc5a62828a7a38a354c9ff6145))
`run_all` installs and tests each step, rolls back one that fails,
and skips one whose new plan adds an unconfirmed widening or known
break. The engine is split into `env`, `describe`, `opening` and
`queue`, and `abort` now resyncs after an interrupted install.

* feat(pip): support upgrade sessions for requirements.txt projects (GH-196) ([`f36a7ac`](https://github.com/ossiq/ossiq/commit/f36a7acd0feac2205eb63f8797c6483f7a6ecacc))
pip has no lockfile, so a snapshot now keeps the `pip list` output.
A rollback uninstalls what a step added and reinstalls the previous
versions from the indexes `requirements.txt` names, and a lock-only
run resolves with `--dry-run` instead of being refused.

* feat(ui): merge related rows in the scan progress (GH-194) ([`a9858ec`](https://github.com/ossiq/ossiq/commit/a9858ecfbca4353b3b623b070a048079eb902e6a))
The two changelog IQ calls now share one row, and version analysis
and solving show as "Planning updates", which takes the progress
list from eight rows to six. The `--verbose` warning still names
each changelog IQ call on its own.

* feat: read repository facts from changelog IQ, drop GitHub (GH-194) ([`40a4382`](https://github.com/ossiq/ossiq/commit/40a4382540eb9027532253b3f7e5ef64840c2665))
Repository facts and source levels now come from changelog IQ's bulk
endpoint, so `ossiq auth`, `--github-token`, the keyring dependency
and every GitHub call are gone. `--disable-ossiq-api` and the two
stability tuning flags are removed with them.

* feat(cli): install the four skills and the agent hooks (GH-194) ([`e5cc38d`](https://github.com/ossiq/ossiq/commit/e5cc38de7e5f1db63073808d7c909acad0dff4ac))
install skills writes each skill to its own folder, removes what
earlier releases wrote (the single skill and the Copilot instructions
block), and gives Copilot a skills directory. install hooks writes the
pre-tool hook into a project for Claude Code, Codex and Copilot. The
packaging checks list the new data files.

* feat(data): split the skill into four (GH-194) ([`67694cd`](https://github.com/ossiq/ossiq/commit/67694cd297e143d012bcc5f6771be292ce184699))
ossiq-add, ossiq-status, ossiq-security and ossiq-upgrade replace the
single ossiq-dependency-check skill. Paragraphs they share live in
data/skills/shared/ and are pasted in when a skill is rendered.

* feat(cli): add upgrade --to and skip --hold, and the hook command (GH-194) ([`c4a3bd2`](https://github.com/ossiq/ossiq/commit/c4a3bd292c02683fc9556ec01f92484a885a335e))
`upgrade plan` and `upgrade start` take `--to NAME@RANGE`, which
cannot be combined with `--package`, and `upgrade skip --hold
--reason` keeps the package out of later runs. A plan override of a
held package is refused with the hold's reason. `ossiq hook` is the
command an installed hook runs.

* feat(hook): deny raw package-manager changes before an agent runs them (GH-194) ([`fb30921`](https://github.com/ossiq/ossiq/commit/fb309214179c7291c19aac1a2ea250b89dc9a55a))
`ossiq hook` reads an agent's tool call on stdin and denies npm,
pnpm and uv commands and manifest or lockfile edits that go around
OSS IQ, pointing to `ossiq add` and `ossiq upgrade`. The console
script enters through __main__.main, which runs the hook before Typer
loads, and the package exports load on first use. epss and stability
import models only for type checking.

* feat(mcp): add ossiq_check and scan only for installed packages (GH-194) ([`5850bbc`](https://github.com/ossiq/ossiq/commit/5850bbc313886b109be453ecbf8d43cf9b3ba3bb))
ossiq_check gives the install gate's verdict without scanning the
project or starting a GitHub login. ossiq_evaluate_dependency scans
only when the lockfile installs the package. The other tools say that
changes go through `ossiq upgrade`, never the package manager.

* feat(ui): show config holds and drop the override warning for --to (GH-194) ([`6dcbc23`](https://github.com/ossiq/ossiq/commit/6dcbc23fb5686481ebd66626594f5284f7ebedcf))
The plan console lists the packages `.ossiq.yaml` holds back with
their reasons, and the agent upgrade answer carries them as `holds`.
A forced entry that `--to` chose no longer gets the override warning.

* feat(service): hold packages and aim an upgrade at a target (GH-194) ([`dd99040`](https://github.com/ossiq/ossiq/commit/dd99040bbc49d60974ce96df1e2e0ea539335c5a))
plan_target works out what has to move with a package so that a
version range is reachable, resolves each step lockfile-only, and
answers BLOCKED when nothing gets there. `upgrade.holds` keeps a
package out of every plan and `skip --hold` writes one. An override
of a transitive name is no longer dropped when one nested copy
already has the version.

* feat(service): judge a package against the gate and changelog IQ (GH-194) ([`5e14c68`](https://github.com/ossiq/ossiq/commit/5e14c689128b06846460cb9e2a809befd5aee8af))
A look-alike name now comes from changelog IQ, and the `gate` block
moves rules between warning and blocking or denies a name outright.
check_detail judges one package without scanning the project, and
update-context skips the scan for a package the lockfile does not
install. A dist-tag no longer passes for a range.

* feat(clients): ask changelog IQ for similar names (GH-194) ([`a1feabd`](https://github.com/ossiq/ossiq/commit/a1feabd0c7d6741db83e9ed3c56e6d47eee3143d))
fetch_maintenance_batch becomes fetch_package_batch, which takes the
resource to read, so one request per name serves both `maintenance`
and `similar`. The maintenance prefetch calls it with `maintenance`.

* feat(adapters): resolve a plan without installing it (GH-194) ([`4e2dcce`](https://github.com/ossiq/ossiq/commit/4e2dcceeb436b992c484fb216179873a0a006a15))
execute_update takes lock_only, which writes the manifest and the
lockfile and leaves the installed packages alone; pip has no lockfile
and refuses. In that mode npm and pnpm keep their output off the
terminal and put it in the error.

* feat(solver): tell a version range from a dist-tag (GH-194) ([`98e2b82`](https://github.com/ossiq/ossiq/commit/98e2b82a9342752a9622a731ddf7bb64dd7dda62))
is_version_range parses a constraint in the registry's own syntax,
so a tag such as `next` is no longer read as a range that admits
every stable release.

* feat(sources): read the gate block and upgrade holds from .ossiq.yaml (GH-194) ([`ecfa7a4`](https://github.com/ossiq/ossiq/commit/ecfa7a4a5d888125618d94a1a5e89df32b60cb23))
The schema gains `gate` and `upgrade.holds`, and load_gate_config
refuses a signal listed under both block and warn. append_hold writes
a hold into the file and keeps its comments. On npm an ignored or
held name is also matched as published.

* feat(domain): add the gate config, config holds and aimed entries (GH-194) ([`400d2d9`](https://github.com/ossiq/ossiq/commit/400d2d990f874ae7f8751fc0b903d978cadecc3c))
GateConfig holds what the install gate blocks, warns about, allows
and denies. UpdatePlan gains held_by_config for the packages
`.ossiq.yaml` holds back, and UpdateEntry.is_aimed marks a forced
entry that `--to` chose.

* feat(cli): add ossiq check and add --yes with --format agent (GH-194) ([`8c928b5`](https://github.com/ossiq/ossiq/commit/8c928b5bfc721a4d9a6032c1f5893c753ff7c1a4))
check judges one package without scanning the project or waiting
for a GitHub login, and add takes the same name@range and runs the
same gate. add --yes skips the confirmation, --format agent prints
one JSON object, and a blocked package exits 3 instead of 1.

* feat(ui): render check and the agent add answer (GH-194) ([`eb0e191`](https://github.com/ossiq/ossiq/commit/eb0e1912bbe98700eb40679a30ee32b60b1f9f96))
AgentUpdateContextRenderer becomes AgentPayloadRenderer, which also
prints the check and add answers as JSON, and ConsoleInfoRenderer
serves check. A name the registry does not have no longer gets an
all-clear advisories block.

* feat(service): judge a package before it is installed (GH-194) ([`b01c253`](https://github.com/ossiq/ossiq/commit/b01c253a3396e33a436f2cb153aefc195552f1e4))
fetch_prospective_detail takes a range, reports a missing name as a
NOT_FOUND warning, and asks changelog IQ for the maintenance verdict.
The maintenance and look-alike rules reach info, add and MCP, and an
installed package gets the scan's own verdict. build_check_decide
maps a detail to allow, warn or block with a status and one reason.

* feat(service): tell a missing package from an unreachable registry (GH-194) ([`80acf9e`](https://github.com/ossiq/ossiq/commit/80acf9ed6412384613c063805e8c7adc893dc183))
prefetch_packages_info raises PackageNotOnRegistry when every
registry answered "not found" and served nothing. Any other failure
still raises UnableLoadPackage.

* feat(data): bundle the 5,000 most-downloaded names per registry (GH-194) ([`2458499`](https://github.com/ossiq/ossiq/commit/24584991c193858a56a7434e535903f60de2c3ca))
popular_pypi.json comes from top-pypi-packages and popular_npm.json
from npm-high-impact, and just popular-refresh rewrites both through
qa/refresh_popular.py. The packaging test and the build check in CI
now require both files to ship.

* feat(risk): flag a package name one typo from a popular one (GH-194) ([`a2930db`](https://github.com/ossiq/ossiq/commit/a2930db1ca0e33d03e7dc06b9eb7b7a2b00dbe62))
lookalike takes a name and the popular names of its registry and
returns the one it resembles, or None. It allows one edit, two for
names of 10 or more characters, also compares the unscoped part of
an npm name, and never flags a name that is itself popular or under
five characters.

* feat(domain): add the check command and PackageNotOnRegistry (GH-194) ([`60a5d66`](https://github.com/ossiq/ossiq/commit/60a5d6603b34b05a55445ab38c08bd38a7296cad))
Command gains CHECK, which selects the renderers for the install
gate. PackageNotOnRegistry subclasses UnableLoadPackage so a name
every registry answered "not found" for is told apart from a
registry that could not be reached.

* feat(agent): version the agent format and slim upgrade steps (GH-194) ([`fc0c3c2`](https://github.com/ossiq/ossiq/commit/fc0c3c2729272a844196657d94cd8041ef7693ac))
Agent documents now lead with schema_version 1, so a skill can
check the shape before it trusts it. An upgrade step lists each
package's move, cves, crosses_major and requires_constraint_widening
in place of the full status entry, and only plan and status list
the whole queue. A step's changelog keeps its flags, and upgrade
changelog carries the breaking items.

* feat(uv): read dependency groups (GH-124) ([`b2710ae`](https://github.com/ossiq/ossiq/commit/b2710ae1798f4e24f228b91d11aeb032eaac5cb8))
[dependency-groups] and tool.uv dev-dependencies are scanned as dev
dependencies, with their ranges read from requires-dev in uv.lock.
A rewrite changes a name in every section that declares it and
keeps its extras and marker, and a lockfile range written in
another clause order is no longer out of date.

* feat(solver): admit a pre-release that a range names (GH-124) ([`5095919`](https://github.com/ossiq/ossiq/commit/5095919f089f10731c024b7f9124e92606b8d056))
A Prereleases value says which packages may take a pre-release, in
place of the allow_prerelease flag. On npm a pre-release also stays
a candidate when every requirement on its package names a
pre-release of the same version, as npm reads it; PyPI still needs
the flag.

* feat(upgrade): remove unneeded overrides as the first step (GH-124) ([`2bcb479`](https://github.com/ossiq/ossiq/commit/2bcb4796c70c9b2f9f4ccc0c005f923baf8ede3c))
The upgrade queue starts with the cleanup unless it is for a single
package, apply removes the overrides with the rest of its plan, and
status counts them. A step that moves only transitive packages now
shows their changelogs.

* feat(npm): drop OSS IQ overrides that no installed copy needs (GH-124) ([`beaf2d7`](https://github.com/ossiq/ossiq/commit/beaf2d7f2e42ddf268de447aa48c2f5f71d17f13))
An override is unneeded when no copy it governs sits outside a range
one of its requirers declares, and a pnpm project is judged only
when the registry gave every range. Writing a plan removes it with
its record and leaves no empty block, while a rule the user wrote or
edited stays.

* feat(domain): carry unneeded OSS IQ overrides to the update plan (GH-124) ([`992a2e1`](https://github.com/ossiq/ossiq/commit/992a2e1842081ea641782fbd2b0205410dbdc6d2))
Project, ScanResult and UpdatePlan list the overrides OSS IQ wrote
that no installed copy needs, and messages.py has the lines that
report them. A plan narrowed to some packages leaves them out, and
overrides_cleanup() makes a plan that only drops them.

* feat(ui): say when a release is held for want of an upload time (GH-124) ([`65c3a8f`](https://github.com/ossiq/ossiq/commit/65c3a8f60630c8d3e7e3e20a6cc90de40cafd535))
The status table and the upgrade plan say a release has no upload
time on its index when uv or pip refuse it, in place of showing a
cutoff or an age that does not apply.

* feat(service): keep names a private index served off public services (GH-124) ([`b48d97d`](https://github.com/ossiq/ossiq/commit/b48d97dcafc581aa18b1118ff9f553afbf8a7fcb))
A package that a non-default index served is private from the scan
on, and an upgrade step carries that verdict so changelog IQ and
the registry link are not asked about it. The scan names the
releases whose dependencies the index gave no data for, and holds
an undated release without offering a CVE fix for it where uv or
pip refuse one. A refusal from a Python index says where its login
goes.

* feat(sources): let a project mark routed packages public (GH-124) ([`381ac2d`](https://github.com/ossiq/ossiq/commit/381ac2d6d9c7e8f0596dec1a62da42ccb10775dd))
load_private_names takes the run settings, so a PyPI package pinned
to an index is routed like an npm scope. registries.public-packages
in .ossiq.yaml clears a routed name, such as torch from an index
that mirrors it, and the config schema lists the key;
private-packages still wins over it.

* feat(solver): ask the release cutoff about each candidate (GH-124) ([`e4bcffd`](https://github.com/ossiq/ossiq/commit/e4bcffd15c7e45a2e26b0a7dea6e4d93424a8dcf))
filter_eligible_versions hands a package's ReleaseCutoff to
admits() instead of one date, so an exempt release and a release
with no publish time are decided in one place. uv and pip refuse a
file its index did not date, so the solver no longer offers one
under their cutoff.

* feat(adapters): follow the indexes a Python project names (GH-124) ([`8720343`](https://github.com/ossiq/ossiq/commit/8720343a15502ebd5709949bb5760a2897b39dd1))
uv's default, named and explicit indexes, pip's index-url and
extra-index-url from its config, the environment or
requirements.txt, and the index each uv.lock or pylock.toml package
records now decide where a scan asks. A login in an index URL
becomes the index's credential. An index that is not http(s), or
whose address reads an unset variable, stops the scan with Unusable
Registry URL, as an npm one does.

* feat(adapters): read the logins uv and pip keep outside the config (GH-124) ([`59adf76`](https://github.com/ossiq/ossiq/commit/59adf76010969755af1d272cc701b33374c918e4))
An index's login can now come from uv's credentials store or, where
uv or pip would ask one, from a keyring. pip's indexes are listed
from its config with the setting each comes from, and from
PIP_INDEX_URL, PIP_EXTRA_INDEX_URL and PIP_UPLOADED_PRIOR_TO when
pip is not installed.

* feat(adapters): read PyPI releases and dependencies from the index (GH-124) ([`af441a4`](https://github.com/ossiq/ossiq/commit/af441a458f9a7804ae4ca3a8e37b7c1321b837c0))
The PyPI adapter lists a package's releases from its index's Simple
page, and reads each release's dependencies from the JSON API when
the index URL ends in /simple, else from the .metadata file, else
from the wheel. Releases that none of these could read are reported
through unread_requirements, and an index outside /simple is
followed without a JSON API instead of being paired with pypi.org's.
The package-manager helpers turn an index's login into the
credential the adapter sends.

* feat(clients): list PyPI releases from the Simple API (GH-124) ([`1de0954`](https://github.com/ossiq/ossiq/commit/1de09544515771dcf0b99b340468d7d8f2c6c024))
The PyPI client reads versions, upload times, yanked state and
requires-python from a PEP 691 page, and falls back to PEP 503
HTML, which carries no upload times. A release's dependencies come
from its PEP 658 .metadata file or from the METADATA at the end of
its wheel, read by Range request, and the HTTP cache never stores a
wheel. A page that lists no release file is reported as not
returned instead of as an empty project.

* feat(domain): model Python indexes, public globs and undated releases (GH-124) ([`e5ba3ea`](https://github.com/ossiq/ossiq/commit/e5ba3eac25c6a328183494915af58f7fa637e7b4))
PypiIndex names a Python index and the setting that names it, and
the settings hold the indexes a project pins packages to or adds.
registries.public-packages clears a routed name, a ReleaseCutoff
says whether it admits a release with no publish time, and an
UpdateEntry remembers that the scan kept its package private. The
registry errors and hints no longer speak of npm alone.

* feat(registry): ask a scope's own registry and keep its names private (GH-124) ([`0c9e3d1`](https://github.com/ossiq/ossiq/commit/0c9e3d19ae99db09e08961d8e475e0b27fcb7a5e))
A scope that .npmrc routes to its own registry is asked there with
that registry's token, and its packages, like those listed under
registries.private-packages, stay off OSV, GitHub, changelog IQ and
download counts. A 401 stops the scan, a 403 leaves one package out,
and registry answers are cached per login. A package whose installed
tarballs all carry npm's own release signature, checked against keys
bundled with OSS IQ, is public even in a routed scope.

* feat(upgrade): link the registry when changelog IQ is off (GH-184) ([`d03edbb`](https://github.com/ossiq/ossiq/commit/d03edbb22298b9979f6071e9b35d83dc0c5820ba))
With --disable-ossiq-api, upgrade shows the registry's release
history in place of a changelog and sends no request to changelog IQ.
The changelog fetch takes its pool size and API URL from settings,
and the tests cover the spinner default and --show-progress.

* feat(scan): read maintenance verdicts from changelog IQ (GH-184) ([`9e413c4`](https://github.com/ossiq/ossiq/commit/9e413c4e655c661eaa213861df3410a868fd074a))
Maintenance is read from changelog IQ's weekly verdicts as a scan
step of its own, and a package it cannot answer for gets the
registry-data verdict. --disable-ossiq-api and --cutoff-date still
measure it on this machine from GitHub. The scan warning is one line
unless --verbose, and --silent draws one spinner line in place of the
step list.

* feat(settings): add --http-pool-size, --disable-ossiq-api, --silent (GH-184) ([`1dded8a`](https://github.com/ossiq/ossiq/commit/1dded8a8c78898048a6ebfb09e2ae6fbbe466651))
Every client now builds its session with make_session, which keeps
http_pool_size connections per host (16 by default, or http.pool-size
in .ossiq.yaml), so parallel batches reuse connections. The same
change adds the --disable-ossiq-api and --silent global flags and the
upgrade --show-progress option, which the commits that follow put to
use.

* feat(frontend): show the CVE fix a release cutoff holds back (GH-183) ([`98ac3dd`](https://github.com/ossiq/ossiq/commit/98ac3dd2f26471a2b081d000707765617647bd0f))
The report types follow schema 1.8. The package table marks a held
fix with a badge, and the detail panel says why it is held and
shows the command that exempts it; the SPA template is rebuilt.

* feat(export): add schema 1.8 with cutoff_held_fix (GH-183) ([`0a9b2ad`](https://github.com/ossiq/ossiq/commit/0a9b2ad277a56ccd0153c48f444e992903d42c9c))
Schema 1.8 is the new default and adds cutoff_held_fix to package
entries; a document written to an older schema keeps the fix out of
next_action as well. The packaging test lists the schema files from
the registry, and the CI wheel check names 1.8.

* feat(service): name the CVE fix a release cutoff holds back (GH-183) ([`9917569`](https://github.com/ossiq/ossiq/commit/99175698f8134e19ddcf0f1c47989636895a6068))
When the cutoff refuses every release that clears a package's CVEs,
the scan records the lowest one as cutoff_held_fix and the package
reads Check for the Fix. status, upgrade plan and the agent format
show it with the command that exempts only that release, and
upgrade start asks at a terminal and turns a yes into an override.
A forced entry past the cutoff carries its publish time, so plan
warns where the exception will be written.

* feat(adapters): scan against the registry the project's config names (GH-183) ([`2e2d85b`](https://github.com/ossiq/ossiq/commit/2e2d85b399dbb377d2db3e901db3bcb9923b7a42))
create_package_managers hands each adapter settings pointed at the
registry its .npmrc, uv index or pip index-url names, and the
project's registry client is built from them. An explicit OSSIQ_*
URL still wins, and a registry with credentials in its URL, or a
PyPI index whose JSON API root cannot be derived, is left alone.

* feat(adapters): read npm and pip cutoffs and exempt single releases (GH-183) ([`1a5b249`](https://github.com/ossiq/ossiq/commit/1a5b249974bbcc2c53088f025dfe1d58d9b60e32))
npm's min-release-age and before and pip's uploaded-prior-to now
become a ReleaseCutoff, which can also admit named releases (pnpm's
name@version entries) and says where an exception for one goes. A
forced version the cutoff refuses installs through [tool.uv]
exclude-newer-package, written with tomlkit so the layout survives,
minimumReleaseAgeExclude, or a per-run --min-release-age-exclude
when npm knows it. Each adapter also reports the registry its
project config names.

* feat(upgrade): add upgrade plan and give every move a step (GH-183) ([`ba601cc`](https://github.com/ossiq/ossiq/commit/ba601cc6644c1b3525556b9bc5e2469b38fa46ef))
ossiq upgrade plan shows the steps a session would queue and what
the plan holds back, and saves nothing; plan prints the same hold
notes. A transitive move no direct package drags along is now a
step right after its parent's, a peer repair one right after the
first step that moves a requirer, and a session whose last step
is done stays open until finish or abort.


### Fix

* fix(uv): respect and move override-dependencies on upgrade (GH-196) ([`38719a4`](https://github.com/ossiq/ossiq/commit/38719a4c177f84c9907ccad15275f95a5e464b27))
An entry you wrote now holds the releases it doesn't admit and is
named in the plan instead of uv refusing the install. An entry OSS IQ
wrote moves with its package on later updates.

* fix(plan): leave transitive packages alone for held updates (GH-196) ([`48f3ea7`](https://github.com/ossiq/ossiq/commit/48f3ea70c08beba2cead65703308c52454f161f5))
A direct update held for widening or cooldown no longer pulls in the
transitive versions it would need, since those don't fit the release
that stays installed.

* fix(versions): stop the bare semver patterns backtracking (GH-196) ([`61021bc`](https://github.com/ossiq/ossiq/commit/61021bc4cbe3cdfc1e369c5db17ef178df40a5e4))
A range ending in a long run of dots or dashes could hang a scan,
because the repeated suffix group split the run in exponentially many
ways. The suffix is now one optional group, which matches the same
versions.

* fix(install): name the Codex hook and allow 60 seconds (GH-196) ([`650de44`](https://github.com/ossiq/ossiq/commit/650de441b6312d32d74f9ae1d671930f29d95d01))
The hook now has a status message, so Codex's `/hooks` list no longer
calls it "Unnamed hook". The longer timeout covers a first `uvx` or
`npx` run that has to download ossiq.

* fix(docs): publish page metadata and a clean sitemap (GH-196) ([`f901f89`](https://github.com/ossiq/ossiq/commit/f901f8905b48a183c576c71538b575c2704ce89b))
Titles and descriptions now come from front matter, redirects are
canonical instead of `noindex`, and Analytics runs on ossiq.dev only
and counts copied commands. The landing page gets a new title and
links both journal articles.

* fix(release): require the release tag when verifying artifacts (GH-196) ([`7e33318`](https://github.com/ossiq/ossiq/commit/7e33318824b298cf1b0c11fdffece2aac36919fe))
The staged npm approval and the maintainer commands pass
`--source-ref`, so an older release or a branch build no longer
passes as the version being released. A test fails when a published
verify command drops the option.

* fix(skills): cover interrupted commands and every block reason (GH-196) ([`619847f`](https://github.com/ossiq/ossiq/commit/619847fe4877d5797796cc5a01218ce1a9b5c21c))
The upgrade and security skills tell the agent how to recover when a
command is cut off. The add skill sends the agent to `reason`, since
a project rule can block a package whatever its `status` says.

* fix(upgrade): keep track of interrupted steps (GH-196) ([`a3e8445`](https://github.com/ossiq/ossiq/commit/a3e8445ea23acb27a3c9536152810f6215219719))
A step saves INTERRUPTED before its packages change and
AWAITING_TEST before its tests run, and `continue` and `finish`
refuse both. The hint for an unreadable session file says how to
restore the project by hand.

* fix(service): judge a requested version by policy and advisories (GH-196) ([`085c1b9`](https://github.com/ossiq/ossiq/commit/085c1b9bf14f71eba842a4215256cd2d64165eeb))
A version you name for an installed package is checked against the
supply-chain policy, and a warning says when its CVEs could not be
checked. `add` and `upgrade --to` honor cooldown exceptions.

* fix(policy): match PyPI exceptions in any spelling of the name (GH-196) ([`5fe164c`](https://github.com/ossiq/ossiq/commit/5fe164c8c71fc479d3c28fb5abdb8aad4cec0e27))
An exception for a PyPI package now applies however the command or
the requirements file spells the package's name.

* fix(service): read tags and aliases without a lockfile (GH-196) ([`d8f82d4`](https://github.com/ossiq/ossiq/commit/d8f82d4e34d000c63e243c2e8352ed6e2b4476a6))
Without a lockfile, a tag or an alias now resolves to the release it
names. A dependency that no published release answers is listed as
ignored instead of being judged.

* fix(service): block malware in check and add (GH-196) ([`c8f7e73`](https://github.com/ossiq/ossiq/commit/c8f7e734d5ea6b0d45331d7f0922555dc858af32))
The gate looked at the latest release only, and the agent check
could answer "install" for a malicious version of a package already
in the project. It now judges the release it would install, reports
`malware`, and ignores CVEs unlikely to be exploited when it picks.

* fix(strategy): judge every upgrade target by all its advisories (GH-196) ([`bdf3a22`](https://github.com/ossiq/ossiq/commit/bdf3a22ca8cc8cb8d88089193b5b11239913ee0a))
A recommendation could land on a release with a newer CVE, or on a
malicious one, because targets were checked only against the
advisories of the installed version. Malware is now never a target,
and a release with an exploitable CVE is avoided.

* fix(cli): run dev hooks without rebuilding the checkout (GH-196) ([`264cfd4`](https://github.com/ossiq/ossiq/commit/264cfd4815a81e9e2a9e80ce37fd82270898516d))
`install hooks --dev` wrote the same `uvx --no-cache` command as the
skills, which rebuilds before every agent command and can pass the
hook timeout. The hook now uses `uv run --project`, with the path
quoted so a space in it does not split the command.

* fix(npm): keep an override that still holds a copy in place (GH-196) ([`257a1b8`](https://github.com/ossiq/ossiq/commit/257a1b8b110f5718224c4dfeecc48c69fdb8db1d))
The cleanup dropped an override as soon as the declared ranges
admitted the installed version, so an install without a lockfile
could move the package. An override now goes only when nothing else
could be installed, or its key no longer reaches the ranges.

* fix: land direct picks exactly and settle every peer clash (GH-196) ([`9731ff3`](https://github.com/ossiq/ossiq/commit/9731ff38201f19fe5a74eabbb29bb0d03b287b9e))
npm and pnpm now install with every direct pick pinned exactly,
then lock the relaxed ranges, so a range can no longer pull in a
release OSS IQ refused for a peer clash. Peer reconciliation runs
until no demotion is left instead of stopping after ten rounds,
and a sibling's peer range rules out every release past it at once.

* fix(clients): replay cached npm metadata when an npm login is set (GH-196) ([`c3b6a46`](https://github.com/ossiq/ossiq/commit/c3b6a46e657f4eb8e65b989fe3cbca4eec110fbc))
The cache key hashed the raw Authorization header, which a stored
request keeps only as REDACTED, so every response with a Vary
header failed its check and was downloaded again. The key now uses
a digest of the login, recorded on the stored request, and the
cache format moves to 3 so the old keys are dropped.

* fix(frontend): point the report GitHub link at ossiq/ossiq (GH-196) ([`97d9fd7`](https://github.com/ossiq/ossiq/commit/97d9fd7ca713093baeb5215f5f20f6b18d52b516))
The header link in the HTML report led to the wrong repository. The
report template and the sample reports are rebuilt with the fix.

* fix(install): register the MCP server through the agent's CLI (GH-196) ([`c08289f`](https://github.com/ossiq/ossiq/commit/c08289f81765ada89fcbcdcfe834855a32b0db1e))
Neither Claude Code nor Codex reads the mcp.json files `install
skills` wrote, so it now runs `claude mcp add --scope user` and
`codex mcp add`, or prints that command when the agent is not on
PATH. The ossiq entry earlier releases left in those files is
removed with any token it held. A `--dev` server starts with
`uv run --project`, so it scans the agent's folder by default.

* fix(pypi): find a name's index before asking a JSON API (GH-124) ([`9744264`](https://github.com/ossiq/ossiq/commit/974426454009bb15081986f6ca53a2efc2fa1d53))
With extra indexes, only a package's page says which index serves
it, so a name only an extra index has could reach the default
index's JSON API. The keyring tests are skipped on Windows, where
their fake keyring, a POSIX shell script, cannot run.

* fix(npm): skip releases whose version no semver parser reads (GH-124) ([`e64b3b9`](https://github.com/ossiq/ossiq/commit/e64b3b9e91e090d774b66c05992eeb1e2b26d979))
One such entry could stop the scan of a project that installs the
package. python-semver moves to 3.2.0, which accepts versions past
the 50 characters that 3.1.3 stopped at, such as tailwind-merge's
dev builds.

* fix(solver): let a package that stays put cap the others (GH-124) ([`e47d8e6`](https://github.com/ossiq/ossiq/commit/e47d8e6072e75104ac254d549bcce53a4b719fc9))
A package left at its installed version now rules out the releases
it does not admit, in the solver and in the strategy pass, and that
version's requirements are read for it. A range the installed
release already misses is no obstacle, unless a direct dependency
requires it during the transitive solve. The scan also passes the
project's unneeded overrides on.

* fix(cli): drop is_flag from boolean options (GH-184) ([`000180f`](https://github.com/ossiq/ossiq/commit/000180f853de37abc71b8ba7a8e2167f7201c821))
Typer warns that is_flag will be removed and already makes every
bool option a flag, so the 14 uses in cli.py did nothing. Every
option keeps the same names, defaults and env vars.

* fix(clients): poll changelog IQ's 429 per item, not as a rate limit (GH-184) ([`d6d3b07`](https://github.com/ossiq/ossiq/commit/d6d3b07224569164d9b877da5c15607bd27d0a4a))
changelog IQ now answers an item still in progress with 429 and
Retry-After in place of 202. BatchClient asks the strategy for
retry_after before it treats a 429 as a rate limit, so the item is
polled on its own and only GitHub's 429 pauses every worker. The
changelog and maintenance clients accept both statuses, and one that
arrives after the wait budget is reported as pending.

* fix(build): drop the hatch_build build dependency (GH-183) ([`804b507`](https://github.com/ossiq/ossiq/commit/804b50746229d588ee557c8022269fd7e3c6b7f6))
extra-build-dependencies named hatch_build, which uv read as the
PyPI package hatch-build and not the local hook file. Its
dependencies, pyarrow among them, were installed into every build
and pyarrow failed to compile on Python 3.15. The hook needs only
hatchling, so the entry is removed.

* fix(adapters): drop registry documents once they are parsed (GH-183) ([`72b13b3`](https://github.com/ossiq/ossiq/commit/72b13b3c906fad67e9790c39df9b9b4249ee8210))
Both registry adapters now turn each registry document into its
Package and releases as it arrives and let the document go, where
they kept every one until the scan ended. The per-version lookups
read the stored releases, and PyPI fetches its Simple API page
before the JSON so provenance is known when a document is built.
PackageVersion keeps optionalDependencies in place of the unread
devDependencies.


### Refactor

* refactor(ui): split the status console renderer (GH-196) ([`2ea3a66`](https://github.com/ossiq/ossiq/commit/2ea3a66569ba1adb2ddb1012213cea152b54c672))
Row notes and the `--full` table move into their own modules, and
the renderer tests are split the same way.

* refactor(export): split the export models (GH-196) ([`5087556`](https://github.com/ossiq/ossiq/commit/5087556bb128438f021182b08615d79f2b288ac9))
The Pydantic models become a subpackage and the JSON export tests
are split by schema area. The JSON schemas are unchanged.

* refactor(adapters): split the uv adapter (GH-196) ([`b668990`](https://github.com/ossiq/ossiq/commit/b6689906dc06e8826c68f4318cd49e3993550017))
Manifest reading, TOML writing, settings and lockfile parsing move
into a `uv/` subpackage, and the adapter tests are split to match.

* refactor(cli): move upgrade commands and shared options (GH-196) ([`3ebbd3c`](https://github.com/ossiq/ossiq/commit/3ebbd3c5c2df88301ecc05e48722e170606a80ec))
The `upgrade` subcommands and the options that commands share move
from `cli.py` into `commands/`. The help output is unchanged.

* refactor(service): turn agent into a subpackage (GH-196) ([`e87389b`](https://github.com/ossiq/ossiq/commit/e87389b6e527b4df06784f6815146fcb999398dc))
Agent decisions are split into schema, summaries, install, updates
and update context modules, with tests to match.

* refactor(service): turn package into a subpackage (GH-196) ([`f683d02`](https://github.com/ossiq/ossiq/commit/f683d02cb487cb28e86c0947c35ca89428807f92))
The package deep-dive is split into models, rules, prospective and
installed modules, and its tests are split the same way.

* refactor(domain): split common into focused modules (GH-196) ([`799af24`](https://github.com/ossiq/ossiq/commit/799af2405a701da4d831e83d0f90042c9c1059b7))
Diagnostics, holds, naming, runtime and strategy types move out of
`domain/common.py` into modules of their own. Importers are updated
and nothing changes in behaviour.

* refactor(adapters): install an npm or pnpm plan in one run (GH-196) ([`4e349c0`](https://github.com/ossiq/ossiq/commit/4e349c09868f28fe3fb49af84591b55e2952c3e5))
`execute_update` no longer splits a plan into cumulative install
passes, so `on_pass`, `pass_count` and `through_pass` are gone.
`install_pass` stays on each entry to order the upgrade steps, and
`sync_environment` takes the installed set that pip needs.

* refactor(risk): drop the local maintenance and stability model (GH-194) ([`51cc217`](https://github.com/ossiq/ossiq/commit/51cc217e594459852729ce33e6caac68bede3e3d))
The naive-Bayes model, the commit-gap and flow formulas and their
calibration script belong to the changelog IQ server now. What stays
is the types its verdict is read back into and the deprecation
markers this machine can see.

* refactor(cli): build check, add and info sources the same way (GH-194) ([`06e0316`](https://github.com/ossiq/ossiq/commit/06e0316f3ce527b338988d9abc0dedcef65d05f4))
check and add build their sources through build_project_sources, as
the service layer does, and check delegates to check_detail. info
scans only when the lockfile installs the package; any other name
takes the prospective path.

* refactor(service): split scan, strategy and update_impact into packages (GH-124) ([`c081aa6`](https://github.com/ossiq/ossiq/commit/c081aa617b7a20f987c8df7eed87f1c1d5eacc71))
Each becomes a package with a module per concern, and callers import
the new modules. The pre-release choice is passed on as a
Prereleases value, so a transitive requirement that names a release
candidate is simulated as npm installs it. DirectUpdateImpact loses
its unused fallback_version.

* refactor(sources): hold the pre-release choice as one value (GH-124) ([`b044a19`](https://github.com/ossiq/ossiq/commit/b044a1920ea049a708cd8ee1b34b61df55268a0f))
ProjectSources exposes prereleases, built from --allow-prerelease,
--allow-prerelease-package and the strategy's cutting-edge
packages, in place of allow_prerelease and allow_prerelease_packages.

* refactor(clients): take every service URL from settings (GH-183) ([`cb98ec6`](https://github.com/ossiq/ossiq/commit/cb98ec6acb0ee7e775ecb24349c4b2b3bce9ddb6))
The npm, PyPI, OSV, EPSS, GitHub, changelog IQ and download-count
endpoints are now Settings fields with OSSIQ_* variables, and each
client takes its base URL as an argument instead of a class-level
BASE_URL. A scan can then run against a mirror or a mock without
patching the clients.

* refactor(service): build deprecation and maintenance from values (GH-183) ([`245a20f`](https://github.com/ossiq/ossiq/commit/245a20fa2ba9d68b029562e7a7009506a90790e1))
package_deprecation collects a package's deprecation markers in
one place, and maintenance_observations takes the stability,
deprecation and age values in place of a ScanRecord, so code
outside the scan can reach the same verdict.

* refactor(clients): parse npm and PyPI documents with pydantic_core (GH-183) ([`b35f403`](https://github.com/ossiq/ossiq/commit/b35f40352a64eefdc6f392e15c8a65192f2ddd95))
The npm and PyPI batch strategies decode a registry document with
pydantic_core.from_json in place of the response's json(), which
parses it faster and shares short strings. Other strategies keep
the default decode.


### Documentation

* docs: fixed readme GIF animation (GH-196) ([`a4cb5dd`](https://github.com/ossiq/ossiq/commit/a4cb5dd3870dbca7f7534c05683557bd3aa90af1))

* docs(landing): add an HTML report tab with sample reports (GH-196) ([`4bd5f59`](https://github.com/ossiq/ossiq/commit/4bd5f590facf5b35a555ea7e3b3e0ce8e62da27f))
The closing install block shows `uvx ossiq html` and links to new
npm and PyPI sample reports, and the benchmark note loses its METHOD
link. `llms.txt` lists the new samples and the updated summary of
the Get started page.

* docs(getting-started): end with links to the next task (GH-196) ([`2fac533`](https://github.com/ossiq/ossiq/commit/2fac5332aa8097faa13015e635ac5be2c0209d64))
"What to do next" links to adding a package, upgrading, setting up
an LLM and the HTML report. It replaces the table of *What's Next*
labels, which the reports reference already explains in full.

* docs(readme): shorten to what OSS IQ does and how to try it (GH-196) ([`8462460`](https://github.com/ossiq/ossiq/commit/8462460b194c7ddb599fd87df8080573db312055))
The README keeps the pitch, the first commands, the agent skills and
links to ossiq.dev, which holds the detail that was repeated here. A
new terminal recording replaces the old one.

* docs: title pages for search and answer the question first (GH-196) ([`b797b69`](https://github.com/ossiq/ossiq/commit/b797b69639755ec989110f73f748a30b05c09125))
The constraints and cooldown sections open with a definition, and
several pages link the journal articles. The held updates page no
longer quotes a plan note that was removed, and lists the policy
exception as a way past the cooldown.

* docs: verify releases against their release tag (GH-196) ([`69c6e9b`](https://github.com/ossiq/ossiq/commit/69c6e9bc237febf8b5b2a7819a10ddc407295603))
The guide adds `--source-ref` to every command, checks the npm
platform package too and explains each failure message. The security
policy says which artifacts have provenance and an SBOM.

* docs: rewrite the GitHub Actions quality gate tutorial (GH-196) ([`27f258b`](https://github.com/ossiq/ossiq/commit/27f258b92943166d24edf8a4a864a7f979816613))
The tutorial commits its sample lockfile, requires the check in a
branch ruleset and splits the gate into two steps on current
actions. It also lists what the gate can't see.

* docs: list when a coding agent stops to ask (GH-196) ([`2d1d2fe`](https://github.com/ossiq/ossiq/commit/2d1d2fee83b45054dddb93781d9b9a51cba8105e))
The coding agent guide opens with the cases that need your answer
and matches what the skills tell the agent to do. The README and the
basics page say that `uvx` is enough for skills from skills.sh.

* docs: rework the step-by-step upgrade guide and its reference (GH-196) ([`1048e26`](https://github.com/ossiq/ossiq/commit/1048e2605952aba3440da3783d3739bb5da04fa8))
The guide follows the order of a session and covers interrupted runs
and `--to`. The reference pages add the new step states, the agent
output of upgrade sessions and the update-context fields.

* docs: correct the supply-chain policy guide (GH-196) ([`f09f7b0`](https://github.com/ossiq/ossiq/commit/f09f7b036b71b87f07f83d2d8aafde7b26b477e2))
The guide says which rules always hold, what gets past them and what
each command shows. It adds a CI check for policy violations, and
its examples run as written.

* docs: split the pages into basics and more details (GH-196) ([`dfa24ea`](https://github.com/ossiq/ossiq/commit/dfa24eac741ce66a125ac3c27e7dc19c7b75ac02))
Short basics pages cover the everyday jobs and link to the detailed
pages, and merged pages redirect from their old addresses. The text
also covers widened ranges, held packages and pinned tags.

* docs: describe the malware block and open CVEs (GH-196) ([`810df2d`](https://github.com/ossiq/ossiq/commit/810df2d788c9a0f0561af51dbedc4e03d6172864))
The pages now say how targets are judged against every advisory,
what `open_cves` and the `malware` status mean, and what the dev
hook runs.

* docs: use the new logo in the documentation header (GH-196) ([`a49fecf`](https://github.com/ossiq/ossiq/commit/a49fecf86edf33e04414f497bcb5aa0bf3a57360))

* docs(journal): match the blog header to the landing page (GH-196) ([`694b136`](https://github.com/ossiq/ossiq/commit/694b13657af39c57a1107014fb282d7b12199ff1))
The blog pages now use the new logo and the same Docs, GitHub and
Blog links, with the navigation shared through one partial.

* docs(landing): add a mobile menu and a closing install block (GH-196) ([`2b5d1aa`](https://github.com/ossiq/ossiq/commit/2b5d1aa94164a3594eca367a866e4aee50c19aba))
The hero copy is rewritten, spacing is tightened for small screens
and light-theme colours are darkened. The release version script moves
to a partial so the blog pages can share it.

* docs(landing): rebuild the landing page from the minimal mock (GH-196) ([`d7b1065`](https://github.com/ossiq/ossiq/commit/d7b10650cf75af6d4610ff9e11068b45ffbc1891))
The three.js helix page gives way to the shorter layout: a hero
with run tabs, the Gate and Upgrade cards, and the benchmark
stats. It is styled with Tailwind v4 from a pinned, integrity
checked build, uses the new dark and light logos, and keeps the
head's SEO, JSON-LD and analytics tags as they were.

* docs(frontend): name `ossiq upgrade` in the report (GH-196) ([`13805cd`](https://github.com/ossiq/ossiq/commit/13805cd7af05b08b69fe9d707bce7140274394f5))
The legend, the peer repairs panel, a comment and the generated
export types say `ossiq upgrade` instead of `ossiq apply`. The
report template is rebuilt from them.

* docs: add the coding agent how-to and use the upgrade commands (GH-196) ([`60a4a3f`](https://github.com/ossiq/ossiq/commit/60a4a3f460c788cd5212992ee417a84c45053736))
The new "Work with a coding agent" page says which skill fits a
task and what the agent runs and asks. The cycle, recommendation,
reference and how-to pages, the README and llms.txt name `upgrade
plan` and `upgrade all` instead of `plan` and `apply`, and the
private registries section moves under Reference.

* docs(qa): cover upgrade all in the manual cases and checklist (GH-196) ([`10bbf26`](https://github.com/ossiq/ossiq/commit/10bbf2662d3fb6291e4a82df11f9c0f9ebcf5b40))
The QA README, the manual plan and apply cases and the release
checklist use `upgrade plan` and `upgrade all`, and describe what
the new run should do.

* docs: describe upgrade all and pip upgrade sessions (GH-196) ([`fc3110e`](https://github.com/ossiq/ossiq/commit/fc3110e39e27062d6ec8f9aa275c4c534f58b044))
The README, getting started, the how-to, the references and
llms.txt now lead with `upgrade plan` and `upgrade all`. They say
what the run asks, when it skips a step and which status it exits
with.

* docs(export): name the upgrade commands in field descriptions (GH-196) ([`76db18a`](https://github.com/ossiq/ossiq/commit/76db18ab4e063c67c31dcde47cd3cde1cffc2b24))
The export models, both 1.8 schemas, the strategy README and one
comment in the agent payload now name `ossiq upgrade` instead of
`plan` and `apply`.

* docs(qa): check the MCP server with claude mcp get (GH-196) ([`97b164f`](https://github.com/ossiq/ossiq/commit/97b164f30356603309d8abf3acde853769dfb6e4))
The LLM integration cases and the release checklist work in a
scratch home and read the server back with `claude mcp get` and
`codex mcp list` instead of mcp.json. They also expect four MCP
tools and the plural "the skills run" line.

* docs: say install skills registers the server with the agent CLI (GH-196) ([`c0300f6`](https://github.com/ossiq/ossiq/commit/c0300f6f10ce9abeb378b9130b803dd32e949c6f))
The getting-started table and the command reference name `claude
mcp add` and `codex mcp add` and the files they write, the fallback
when an agent is not on PATH, and the cleanup of the old mcp.json.
The `--dev` server runs with `uv run --project`.

* docs: describe changelog IQ as the source of repository signals (GH-194) ([`0bdfa3d`](https://github.com/ossiq/ossiq/commit/0bdfa3d7a397fdad67f59174593feead7705ea33))
The GitHub login how-to and its manual test cases are gone, and a
scan no longer asks for a token anywhere in the docs. The README,
SECURITY, reference and private-registry pages say what a scan sends
and where.

* docs(qa): describe the skill policy and intent cases (GH-194) ([`0296f65`](https://github.com/ossiq/ossiq/commit/0296f658fb796dac881af58457426c2d814fe298))
The QA readme explains the skill-* cases, what a violation looks
like and why a skill change means a policy change. The manual
checklist expects four skills, the ossiq_check tool and
`just skill-intent`.

* docs: document the four skills, the hooks and ossiq_check (GH-194) ([`08d0a28`](https://github.com/ossiq/ossiq/commit/08d0a2800179567be65155d79ea442e898556e2d))
README, getting started, llms.txt and the landing page describe the
four skills, what to expect from them and `install hooks`. The
reference gains `install hooks`, `hook`, `--to`, `--hold`, the `gate`
and `upgrade.holds` keys, and the four MCP tools.

* docs(gate): document the gate block and the look-alike check (GH-194) ([`4307cb0`](https://github.com/ossiq/ossiq/commit/4307cb0a3b878f6b8e54c8fe008c48ccaeee026e))
The supply-chain policy guide gains a section on tuning the install
gate, and the catalogue lists GATE_DENIED and says where LOOKALIKE
comes from. The stability page says check and add send the name they
judge to changelog IQ.

* docs(upgrade): document --to and --hold (GH-194) ([`f88e19d`](https://github.com/ossiq/ossiq/commit/f88e19ddd260b871911efd6fbe39e5b145ff5482))
The step-by-step guide gains a section on moving one package to a
version, with what moves alongside it and when `--to` answers
BLOCKED, and a section on holding a package out of later runs. It
also says how the skills commit each step and handle a failing one.

* docs: document ossiq check, add --yes and the check decision (GH-194) ([`64bbd1d`](https://github.com/ossiq/ossiq/commit/64bbd1d9f809e262e66da1d67850b72da90bc677))
The README, llms.txt and the commands reference describe check,
name@range, add --yes and exit status 3 for a blocked add. The agent
format page documents the check and add decision, and the catalogue
lists the NOT_FOUND, MAINTENANCE_* and LOOKALIKE warnings.

* docs(data): document the popular names and their refresh (GH-194) ([`22e7ff2`](https://github.com/ossiq/ossiq/commit/22e7ff280fad90a4f5e4342cf1f7279702575224))
data/README.md gains a section on popular_npm.json and
popular_pypi.json, with their sources and what the look-alike check
does with them, and the npm signing keys section moves under a
shared heading. OPERATIONS.md lists the refresh jobs and how often
to run each.

* docs(strategy): explain pre-releases that a range names (GH-124) ([`5032212`](https://github.com/ossiq/ossiq/commit/50322124f2753416cf19025a01e9b877b9543d86))
Target selection now says that on npm and pnpm a release whose
dependency range names a pre-release stays a candidate, while on
PyPI it needs the flag, and it names --allow-prerelease-package.

* docs: added explanation about NPM registry signing keys (GH-124) ([`5d0ace6`](https://github.com/ossiq/ossiq/commit/5d0ace668053b90db7bf56715168d7d9a6bee7b0))
Added explanation why there are NPM signing keys
are in the repository. The main goal is to reduce
number of HTTP round-trips. There should be
added also github action to validate that keys
are matching the NPM ones.

* docs(qa): add a manual runbook for hosted private registries (GH-124) ([`33b5e05`](https://github.com/ossiq/ossiq/commit/33b5e0524a0bee61a849bac5828c693c9cf9b895))
TC-R01 to R06 cover Artifactory for npm and PyPI, GitHub Packages
for npm, GitLab.com for npm and PyPI, and the CI snippets in the
docs. Each case runs the same four checks: a scan, a refused login,
no token in the --debug log and no private name in a request to a
public host.

* docs: add a Private registries section (GH-124) ([`505559d`](https://github.com/ossiq/ossiq/commit/505559d2acaeb0fb106fd9670c5c3890d8bcb498))
The section has use cases, the npm and Python rules, a page that
lists what OSS IQ does not support, and an explanation of why a
scan never falls back to the public registry. The rules moved there
from the configuration and npm pages, which keep a pointer, and the
README, llms.txt, the reference map and the agent skill link to it.

* docs: describe private registries, private packages and mirrors (GH-124) ([`c8ce046`](https://github.com/ossiq/ossiq/commit/c8ce0467052e512c06fd160c4e3e431a2f5fdba2))
The npm and pnpm page explains which registry a scope is asked, how
OSS IQ logs in and what a 401, a 403 and a public mirror do. The
configuration page lists the registries keys and what each public
service receives, and the export, partial-data and catalogue pages
name is_private, the unauthorized reason and the private-package
warning. The cache_ttl row of the Python API page now says registry
answers are kept for 30 minutes.

* docs: describe changelog IQ maintenance, --silent and --show-progress (GH-184) ([`6e61ace`](https://github.com/ossiq/ossiq/commit/6e61ace2ca9560fff820536990872763002c96f0))
The reference covers --silent, --show-progress, --http-pool-size and
--disable-ossiq-api, the one-line scan warning that --verbose
expands, and where maintenance verdicts are measured. The
explanation and how-to pages, the README, llms.txt and the agent
skill say the same, with the GitHub request counts a default scan
makes.

* docs: document held CVE fixes, npm and pip cutoffs, and endpoints (GH-183) ([`06f6035`](https://github.com/ossiq/ossiq/commit/06f6035502a94d6accbdfe219d258b4578c6ef64))
The target-selection page explains CVE fixes past the release
cutoff and what each package manager writes to exempt one. The
configuration reference lists the endpoint variables and how OSS IQ
follows a project's mirror or private registry, and the export
reference covers schema 1.8.


### Test

* test(qa): add smoke cases for widening, tags and holds (GH-196) ([`b0af810`](https://github.com/ossiq/ossiq/commit/b0af810b0f5fbd2d38cf8687f494aeed5102b5cb))
New projects and a local-version scenario drive real npm, pnpm, uv
and pip. The update-strategy fixtures swap docutils for defusedxml
and accept the newly published advisories.

* test: cover range widening, held packages and lockfile-free scans (GH-196) ([`4e9b30f`](https://github.com/ossiq/ossiq/commit/4e9b30fd2b8528aa68619449a40f9e411db4dc52))

* test(service): split the strategy, update and prefetch tests (GH-196) ([`210e0e3`](https://github.com/ossiq/ossiq/commit/210e0e37501e133841767daf138c920a7c36262d))
Each of the three large test files becomes a folder of smaller
files with shared helpers and fixtures.

* test(qa): cover advisories and override cleanup in smoke cases (GH-196) ([`b261b66`](https://github.com/ossiq/ossiq/commit/b261b6668ccbe5e1dc4e1fb9b86af6b1b2aea6b7))
The fake OSV now answers per-package queries and advisories that
start at a later release. New cases check the malware block, the
skipped release with a new CVE and the override cleanup on npm and
pnpm.

* test(qa): cap pyparsing in the uv-upgrade smoke project (GH-196) ([`c563a45`](https://github.com/ossiq/ossiq/commit/c563a45a371acca6f9509b8f200de6d7eb307665))
pyparsing 3.3.4 passed its cooldown and added an upgrade step, so
five cases that count steps failed. The project now caps it at
3.3.3, and the QA README says to cap transitive packages in such
projects.

* test(qa): run the smoke and regression suites on upgrade commands (GH-196) ([`18d766f`](https://github.com/ossiq/ossiq/commit/18d766f1ccbe347e85694b4d9ea892bc1019c6a3))
The smoke matrix and the strategy regression now drive `upgrade
plan` and `upgrade all`. New cases cover the run-all loop, pip
sessions, a rollback from a private index and a step that cannot be
put back.

* test(qa): expect the not-on-PATH hint in the skills smoke case (GH-196) ([`a77da40`](https://github.com/ossiq/ossiq/commit/a77da40116f14d21b835b028f1c909428dec4fc4))
The smoke run has no `claude`, so it checks the printed `claude mcp
add` command, the `uv run --project` one for `--dev` included,
instead of mcp.json.

* test(install): fake the agent CLIs in the install tests (GH-196) ([`b35b55c`](https://github.com/ossiq/ossiq/commit/b35b55c8dcac6d9e6bc7db95ed09f3506ae80774))
An autouse fixture finds `claude` and `codex` under a fake path and
records the commands they get, so no test touches the real configs.
New cases cover a missing agent, a refused entry and the cleanup of
the old mcp.json.

* test(adapters): let Windows find the fake keyring command (GH-194) ([`2419015`](https://github.com/ossiq/ossiq/commit/2419015b1385ff687cef614e7d26cf86ae990320))
The fake `keyring` is written as `keyring.bat` on Windows, where
`shutil.which` only finds names with a PATHEXT extension. The uv
and pip keyring lookup tests pass there again.

* test(skills): expect no GitHub login steps (GH-194) ([`a8254ae`](https://github.com/ossiq/ossiq/commit/a8254ae62da69d799a229212c20253eaf7829e30))
The install tests no longer look for the login paragraph, the
`auth login` hint or the `--github-token` warning.

* test(risk): drop the local maintenance model cases (GH-194) ([`67a10fd`](https://github.com/ossiq/ossiq/commit/67a10fd0a6317a74de8f23ed0ea69b476fa901f7))
The posterior, gating, gap and flow cases go with the code they
covered. What is left checks the deprecation markers and how
changelog IQ's verdict is read into the scan.

* test: cover the changelog IQ reads and drop the GitHub tests (GH-194) ([`239721a`](https://github.com/ossiq/ossiq/commit/239721a2a174df6fac5c185be8d28905fdbd105c))
The login, keyring and GitHub client tests are deleted, and the rest
now expect changelog IQ answers, including the bulk repository facts.
The smoke matrix and its mock services no longer pass a token or
serve a GitHub route.

* test(qa): follow each skill with a scripted and a real agent (GH-194) ([`6b1f82a`](https://github.com/ossiq/ossiq/commit/6b1f82a1a7fc81d3744814230bbffba432caa080))
qa/skill_policy.py is an agent with the model taken out: it runs the
real ossiq the way a skill says and records a violation when an
answer stops matching. qa/skill_intent asks Claude Code or Codex for
each skill by name. The justfile gains skills-render and skill-intent
and loses popular-refresh, and the matrix gains `skill-*` and `hook`
cases.

* test(smoke): add uv dependency-group and npm pre-release cases (GH-124) ([`9cf1ab7`](https://github.com/ossiq/ossiq/commit/9cf1ab7f3c94c26988b9b8befa5bf5c94452fb52))
uv-groups scans, rewrites and applies a project with dependency
groups, and npm-prerelease checks that real npm installs a release
candidate a range names and that each pre-release flag opens only
what it names. A scenario's releases can now carry npm dependencies,
and the mock registry keeps npm's latest tag on a stable release.

* test(smoke): add a uv case for a sibling's version cap (GH-124) ([`7889af9`](https://github.com/ossiq/ossiq/commit/7889af9f9836c9c16ca9934e1223f55c03e20471))
uv-sibling-cap checks that no pycodestyle release past flake8's cap
is recommended and that apply and upgrade are not refused. The
lock-failure case now makes uv fail with UV_OFFLINE, and the mock
index looks a requested file up in its folder instead of joining the
name onto the path.

* test(smoke): add private Python index and Nexus cases (GH-124) ([`62f20f4`](https://github.com/ossiq/ossiq/commit/62f20f4dee87e9be7267bd540fd069f53dd4bd65))
private-uv and private-pip scan a package that only a login-gated,
Simple-only index has, and nexus-npm and nexus-uv scan a Nexus
3.99.0 group whose EULA the setup accepts in each run's container.
The mock services record the names each client sends, and a step
reads them back through /_received to show that no private name
reached a public service. just qa-build pulls the Nexus image.

* test(smoke): add scoped npm and pnpm registry cases to the matrix (GH-124) ([`5d30608`](https://github.com/ossiq/ossiq/commit/5d306085228d14b88b5783dc002da0348847bc6d))
Two cases route the @acme scope to a second Verdaccio host that
needs a login, and check that a refused package is left out, a
refused registry stops the scan and a lockfile from another host is
named. The matrix runner now merges the scenarios of the selected
cases into one run, and the calibration script follows the registry
API's new return value and cache signature.

* test(settings): compare the pool-size error without ANSI codes (GH-184) ([`f960467`](https://github.com/ossiq/ossiq/commit/f960467a6253b0f0e52c3b4115710e7374b0eda2))
Rich colours the error on GitHub Actions and puts a style code
inside --http-pool-size, so the plain-text match failed on every
CI job while passing locally. The test strips the codes before it
looks for the option name.

* test(commands): cover the release-cutoff flow from scan to install (GH-183) ([`ef323b7`](https://github.com/ossiq/ossiq/commit/ef323b72a0eaacae753cfb76c5b853a3af875ec5))
Each case runs the CLI on a fixture project under
testdata/regression/release-cutoff, with registries, OSV and EPSS
served from localhost and the package managers replaced by a
recording fake. It checks that status, export and upgrade plan name
the held fix, and that upgrade start writes the exemption only on a
yes.

* test(qa): run scenario cases against local registries and mocks (GH-183) ([`625d2f2`](https://github.com/ossiq/ossiq/commit/625d2f225dea3affd6b027bcb9631e143532b716))
A scenario file seeds Verdaccio and a pypiserver-based index with
fixture releases of given ages, and the same container mocks OSV,
EPSS and the download APIs on a network with no internet route. The
cvefix cases drive real uv, pip, npm 11 and pnpm through a CVE fix
that a 7-day cutoff holds back.

* test(qa): finish the upgrade session in the smoke cases (GH-183) ([`9d26cfa`](https://github.com/ossiq/ossiq/commit/9d26cfabecc98c10806a7245cc23ac805d0772c7))
The happy, rollback-skip and interactive upgrade cases now run
finish, or press f in the menu, before checking that the session
is gone. A session whose last step is done now stays open until
finish or abort ends it.


### Build

* build: drop pylint and override docutils and setuptools (GH-196) ([`c8d7ca0`](https://github.com/ossiq/ossiq/commit/c8d7ca0bc06d08290e1c92708cbee13311971a4b))
Nothing runs pylint. The docutils and setuptools overrides move both
past the versions that would otherwise resolve.

* build(skills): drop the GitHub login steps (GH-194) ([`6644fcb`](https://github.com/ossiq/ossiq/commit/6644fcb96a37d546ca440e011895d28499f3ce2e))
The skills and their skills.sh copies lose the shared login
paragraph, since no scan asks for a login any more. `install skills`
no longer takes the deprecated `--github-token`.

* build(skills): commit skills.sh copies of the four skills (GH-194) ([`3673f3a`](https://github.com/ossiq/ossiq/commit/3673f3ad693713d03bbe49dc005669b904f83c9b))
skills/ holds each skill rendered with a bare `ossiq` and a note on
installing it, for `npx skills add ossiq/ossiq`. qa/render_skills.py
rewrites them from src/ossiq/data/skills/.


### CI

* ci: stop expecting the GitHub login file in the wheel (GH-194) ([`4f220c8`](https://github.com/ossiq/ossiq/commit/4f220c84ef5ddf347797ff791f538db28e279ca3))
The wheel checks no longer look for the shared login paragraph,
which the skills dropped.

* ci(codeql): skip generated HTML in code quality scans (GH-124) ([`9dff8f5`](https://github.com/ossiq/ossiq/commit/9dff8f5234aea3922b456b01ff3b26e351b7acaf))
Default setup has no workflow to hold paths-ignore, so the config is
read through the github-codeql-config-file repository property. It
drops spa_app.html and the docs sample reports, whose inlined d3 and
vue-router code made up most of the Code Quality findings.

* ci(slsa): pin slsa-framework/actions v0.2.3 for sourcetool v0.7.4 (GH-183) ([`d6a8c0e`](https://github.com/ossiq/ossiq/commit/d6a8c0e30a76f9077b821f765581904254705390))
sourcetool v0.7.1 only reports the VSA control for a commit that
already has a VSA, so main could not reach its Level 3 target and
the run exited 2. Pin slsa-framework/actions v0.2.3, which defaults
to sourcetool v0.7.4 and verifies its signature, and keep rejecting
merge commits with allow-merge-commits: false. RELEASE.md now says
the source policy is merged and that v0.1.14 and v0.1.15 still
verify at Level 1.

* ci: test on Python 3.15 (GH-183) ([`506c29d`](https://github.com/ossiq/ossiq/commit/506c29dcb345f7cedafa586879db2d80b208f6d4))
The test matrix and just testall now run Python 3.15 alongside
3.12 to 3.14, the package declares the 3.15 classifier, and
CONTRIBUTING lists the version. The suite passes on 3.15.2 with the
locked dependencies.

* ci(quality-gate): gate on EPSS and ready updates, not release lag (GH-183) ([`a6f9b20`](https://github.com/ossiq/ossiq/commit/a6f9b201b7734c434e55fabc81ff9d412234b727))
The 365-day time_lag_days check measured the gap between upstream
releases rather than how far behind the project was, so it failed
on a package one release behind. Replace it with a security gate
(grouped EPSS, incomplete vulnerability data, unscored
HIGH/CRITICAL CVEs, yanked installs, CVE fixes older than 30 days)
and a drift gate on the share of direct dependencies with an update
ready, which only warns on pull requests.


### Chore

* chore(deps): bump setuptools to 84.2.0 (GH-196) ([`63d7f47`](https://github.com/ossiq/ossiq/commit/63d7f477f39bbe5ba22f33c9ac4045d99631de50))

* chore: updated frontend packages once again (GH-196) ([`562bbd3`](https://github.com/ossiq/ossiq/commit/562bbd32170a810515085e88b212b60b533d9bb1))

* chore(frontend): update dependencies and rebuild the report (GH-196) ([`773abc6`](https://github.com/ossiq/ossiq/commit/773abc627d72675310aec5d1a294a507369e63d4))
ESLint now skips the generated `report.ts`, so `--fix` no longer
removes the line its generator writes.

* chore: ignore the specs folder of design mocks (GH-196) ([`ae1e39f`](https://github.com/ossiq/ossiq/commit/ae1e39fdc8cdaaf836105367a0d4a6044323c83d))

* chore(frontend): bump five dev dependencies and refresh overrides (GH-196) ([`8dab306`](https://github.com/ossiq/ossiq/commit/8dab3064825ffc4fd8394f872b7eef5ce9dc8d1d))
`@tsconfig/node24`, `@types/node`, `@vitejs/plugin-vue`,
`eslint-config-prettier` and `vitest` move to their latest patch
releases. The overrides OSS IQ wrote shrink to the three that still
apply, and the lockfile follows.

* chore: removed unused code related to github (GH-194) ([`e4e721f`](https://github.com/ossiq/ossiq/commit/e4e721ffcce3eeb90cab33d087f5bbc383924d6c))
Removed unused code and streamlined types.

* chore(data): drop the bundled popular-name lists (GH-194) ([`5cd5d2c`](https://github.com/ossiq/ossiq/commit/5cd5d2c494cb898d9192811530190c71ca80dc99))
changelog IQ now says which popular package a name resembles, so the
5,000 names per registry, the edit-distance check and the script that
refreshed them go. The data README and OPERATIONS no longer describe
them.

* chore: clear CodeQL Error and Warning findings in Python (GH-124) ([`93d3b3e`](https://github.com/ossiq/ossiq/commit/93d3b3e74189d9916682d4698753784c8accc450))
CodeQL read the ScanProgress function defaults as methods and
flagged every callback call, and flagged asserts on a writer call as
having side effects. ScanProgress now binds its defaults with
field(default=...), the affected tests assert on a local, the MCP
login instruction is a named string, and the scan-failure test
raises through a mock.

* chore(ci): run the cross-OS test job on Windows only (GH-124) ([`98eca3f`](https://github.com/ossiq/ossiq/commit/98eca3f088c622690fa1503e93956bc97127e674))
GitHub Actions' macOS runners are not reliable enough to gate the
suite on, so the job runs on windows-latest alone for now.

* chore: fix exclude-path missing key in dependabot.yml (GH-124) ([`36f7476`](https://github.com/ossiq/ossiq/commit/36f7476b8eea9c86ff7ba338ed4c69649c0a1dde))

* chore: added folders to ignore to reduce Dependabot noise (GH-124) ([`9d8ae82`](https://github.com/ossiq/ossiq/commit/9d8ae82b48b03bcf9050678a1d0aeb9051a88808))

* chore(deps): pin certifi to 2026.10.18 (GH-183) ([`755c28c`](https://github.com/ossiq/ossiq/commit/755c28c505d84b5e3e4af68d59263bdd21341ec7))
certifi is held at 2026.10.18 by an override and an
exclude-newer-package entry, and the same pin is mirrored in
[tool.ossiq.metadata] so OSS IQ reads it too. The lockfile moves
certifi to that release and sphinx to 9.1.0.

* chore(deps): update python-sat to 1.9.dev24 (GH-183) ([`a814aa0`](https://github.com/ossiq/ossiq/commit/a814aa07795c1acd7a27865e4424c002b3b8eb74))
python-sat moves to 1.9.dev24, with a per-package exclude-newer
date so uv can lock a release newer than the global cutoff.

* chore: drop Python 3.11 support (GH-183) ([`18b8f8a`](https://github.com/ossiq/ossiq/commit/18b8f8a08e56ca78bb6394f5b75f5b46cc962ff1))
requires-python is now >=3.12, so CI, testall and the docs no
longer name 3.11, and the relocked uv.lock drops the cp311 wheels
and the backports needed only below 3.12. With 3.12 as ruff's
target, generic functions and SourceFetch use PEP 695 type
parameters in place of module-level TypeVars.

## v0.1.15 (2026-11-15)


### Feature

* feat: honour uv and pip constraint caps (GH-179) ([`a23b3df`](https://github.com/ossiq/ossiq/commit/a23b3df7c4f36815f43390c3c0304b40b9ed0df1))
uv's [tool.uv] constraint-dependencies and pip's -c files now carry
their ranges into the scan, not just the package names: each one
reaches the solver as a parent constraint, a binding strategy gate,
the ladder rungs, what a library scan counts as installed, and the
version add recommends. A capped direct requirement keeps its own
classification, since its line is still the user's to rewrite. A
failed uv lock now carries uv's own stderr in the error.

* feat(cli): add ossiq upgrade and its subcommands (GH-179) ([`f387b92`](https://github.com/ossiq/ossiq/commit/f387b927796eb2fa82579516c15f9e42936b0f0f))
start, status, changelog, apply, test, rollback, skip, continue,
finish and abort drive the upgrade engine, each with --format agent
and exit status 3 when the step needs attention. --interactive turns
start and status into a menu over the same calls. plan and apply now
build their plan through plan_project and PlanOptions.

* feat(ui): render upgrade sessions for the console and agents (GH-179) ([`2c35c28`](https://github.com/ossiq/ossiq/commit/2c35c28c5a4eadaa04788acad11a4bcdce003840))
The console renderer shows the queue, the pending step's status
row, info blocks, breaks and changelog summary, the tail of a
failing test run and the commands to run next. The agent renderer
prints the same view as one JSON document.

* feat(service): step through an update plan one upgrade at a time (GH-179) ([`d1b2eb9`](https://github.com/ossiq/ossiq/commit/d1b2eb9813ab7b0e387f1558cf72c58394ade10d))
The upgrade engine queues a plan's moves as steps and keeps the
session and snapshots of the package files in .ossiq/. Each step is
previewed, installed and tested, then kept, rolled back or skipped,
and abort restores the files as they were at start. A test command,
when set, must pass before the first step.

* feat(sequence): group plan moves into upgrade steps (GH-179) ([`ed1bde2`](https://github.com/ossiq/ossiq/commit/ed1bde22cac3cbbbb2046fd6caebf3b3ff036f42))
group_steps splits a plan's moves into the groups that must land
together: lockstep peers, and a direct package with the transitive
copies it drags along. Groups keep the order of their earliest move.

* feat(clients): fetch range changelogs from changelog IQ (GH-179) ([`997c329`](https://github.com/ossiq/ossiq/commit/997c3290f89b1e1b96ae2c335121075f7d84a5f2))
The client asks api.changelogiq.dev for the changelog between two
versions, waits while it is generated, and parses the UCS v1
markdown into a RangeChangelog. A failure comes back as a status on
the result instead of an exception, and changelogiq.dev responses
bypass the requests cache.

* feat(sources): read upgrade defaults from .ossiq.yaml (GH-179) ([`de5f21d`](https://github.com/ossiq/ossiq/commit/de5f21df0e19951234853bfbffe9b6037e66f52b))
The schema gains an upgrade block with limit and test-command, and
load_upgrade_config reads it, returning empty defaults when there is
no file or no block. read_project_config now reads and validates the
file for both this and load_project_policy.

* feat(service): share plan building through PlanOptions (GH-179) ([`01de781`](https://github.com/ossiq/ossiq/commit/01de781cdd3773965e7cf572cdf9ad3bcb514799))
plan_project scans a project and builds its update plan from
PlanOptions, and update_context_from_scan diffs a package against a
scan that already ran. UpdatePlan.only keeps a subset of the moves
in one install pass, and each PassOrdering names the peer's move
key. Command gains an UPGRADE member for the upgrade renderers.

* feat(adapters): snapshot and resync what execute_update writes (GH-179) ([`12b1d00`](https://github.com/ossiq/ossiq/commit/12b1d004a0c113abb3545af551ae21ff9a9ccc7a))
npm, pnpm and uv now name the files execute_update may rewrite and
can sync node_modules or the virtualenv back to them after a
rollback, and supports_upgrade_session marks those three. uv's
execute_update also puts uv.lock back when uv sync fails after uv
lock succeeded.

* feat(qa): run the smoke matrix in Docker against tiny projects ([`1cb39f4`](https://github.com/ossiq/ossiq/commit/1cb39f403416cbd1ce304837f2d86183534e9b9e))
smoke_matrix.py now runs the real CLI in a throwaway container per
step, against npm and PyPI projects with one or two old
dependencies, and checks the output, manifest, lockfile and export.
Results assert progress such as "locked at least 5.7.2" instead of
exact versions, except for releases that can never change. The 33
cases in qa/smoke/cases.toml automate the manual checks that need
no browser or GitHub login, and replace the old fetch of real
repositories.

* feat(qa): let run_logged pass text to the command's stdin ([`db2175e`](https://github.com/ossiq/ossiq/commit/db2175ea9a40f179de880b3d13afc6d8cc8ed6aa))
The strategy regression logs every command through run_logged, which
could only inherit the parent's stdin. A caller can now hand it the
text to feed in, so a prompt or a JSON-RPC stream is scriptable, and
callers that pass nothing behave as before.

* feat(service): take the supply-chain policy from .ossiq.yaml (GH-120) ([`bb6dac6`](https://github.com/ossiq/ossiq/commit/bb6dac66d100b31ad21722a1dc90cea5a74cb962))
ProjectSources reads the project's .ossiq.yaml once, and scan, plan,
add, info and the MCP tools judge releases against that policy
instead of the OSSIQ_POLICY_* settings, which never shipped and are
removed. A policy exception can lift the cooldown, build or source
rule for a release, so a waived release is no longer held for being
young. The file's cooldown applies only when no flag, environment
variable or config file sets one, so the commands read
sources.settings.

* feat(sources): read the supply-chain policy from .ossiq.yaml (GH-120) ([`af6007b`](https://github.com/ossiq/ossiq/commit/af6007badc5e4a4a9b98df0cf6d313cdd0d13ad6))
A project's .ossiq.yaml can hold its supply-chain rules: a cooldown,
a build minimum, a source minimum and waivers that name the package,
the rules, the releases and an optional expiry. The reader finds the
file by walking up to the repository root, checks it against a
bundled JSON Schema and raises Invalid policy file naming each bad
entry. A waiver past its expiry is left out with a warning.

* feat(report): add Build and Source to the HTML report (GH-120) ([`caa05cb`](https://github.com/ossiq/ossiq/commit/caa05cb82c6eac31691b3323918d45250f157c36))
The report table gains Build and Source columns and a policy badge
beside a package that breaks the policy, and the detail panel gets a
Provenance block that lists the reasons. The legend explains the
values, the table scrolls sideways below about 1200 pixels instead
of cutting columns off, and the bundled spa_app.html is rebuilt.

* feat(console): show Build and Source and the policy holds (GH-120) ([`e49fb0b`](https://github.com/ossiq/ossiq/commit/e49fb0b73445161a4c4104dbbefb75a37105f896))
status --full gains Build and Source columns, red when a policy rule
rules the package out, and a policy line under any package that
breaks one. plan lists what the policy kept out under Held by your
supply-chain policy and no longer reports a plan with only such
holds as having nothing to do.

* feat(export): report provenance in schema 1.7 and the agent skill (GH-120) ([`4769fc7`](https://github.com/ossiq/ossiq/commit/4769fc71e14989ed1ee420d62620740d4b05b4c7))
Package entries gain build_provenance, source_level and
policy_violations, and next_action can be Review provenance; schema
1.7 is amended in place, so documents pinned to 1.5 or 1.6 are
unchanged. A transitive that breaks the policy is kept in the
attention-only list. The agent skill tells an agent not to install
past a POLICY_VIOLATION or bump past Review provenance.

* feat(service): hold scan, plan and add to the supply-chain policy (GH-120) ([`d5f52d7`](https://github.com/ossiq/ossiq/commit/d5f52d7f3596e9f46caacca7942932d2a4d0b507))
The scan judges every release once against the policy, hands the
verdicts to the solver and the update strategy, and records on each
package its build tier, source level and violations. A refused
release is never a candidate and the plan lists it as held by
policy; a package whose installed version breaks the policy, or
whose newer versions are all ruled out, gets the next action Review
provenance. add stops on a POLICY_VIOLATION warning, and the agent
entry lists policy_violations.

* feat(adapters): read build attestations and branch protection (GH-120) ([`5506f1a`](https://github.com/ossiq/ossiq/commit/5506f1a1a8d841f058635d2508cf8827c2e0fa38))
npm and PyPI releases now carry a trust tier: npm reads the
provenance attestation and the trusted-publisher flag, and PyPI
reads each file's provenance from the JSON Simple API, which also
carries the project status the ranged HTML request used to fetch.
GitHub reports whether a default branch blocks force-pushes and
deletion and requires approved pull requests, from classic
protection and rulesets, cached with the other stability data. A
page or repository that cannot be read leaves the tier or level
unknown, never none.

* feat(settings): read a supply-chain policy from the config file (GH-120) ([`d68e711`](https://github.com/ossiq/ossiq/commit/d68e71196a92056879828aaf0c283738344d6783))
OSSIQ_POLICY_TRUST, _MIN_BUILD, _MIN_SOURCE and _EXCLUDE come from
the config file or the environment and are exposed as one
ProvenancePolicy; they have no flags, since a rule that holds
updates back is a standing decision. A value a setting cannot take
now stops the command with an Invalid Configuration message that
names the variable and never echoes the value.

* feat(solver): never recommend a release a policy rules out (GH-120) ([`5fbefcf`](https://github.com/ossiq/ossiq/commit/5fbefcfdc040c00863566a2e630b12703e816368))
solve_direct and solve_transitive take version_blocks, the versions
per package that a supply-chain policy refuses, and those versions
never become candidates. The installed version stays eligible, as it
does under a release cutoff, since a policy cannot un-install it.

* feat(provenance): model build and source evidence and its policy (GH-120) ([`0840f31`](https://github.com/ossiq/ossiq/commit/0840f313cdbcbf5536d305f2a79c8da509ea134b))
A release now carries a trust tier (none, provenance, trusted
publisher), a repository a source level (version-controlled,
protected history, reviewed), and a ProvenancePolicy states the
rules held against them. risk/provenance.py judges which releases
break the build rules and whether a source level passes, with a
package or version excludable by name. Repository gains its default
branch, RejectedCandidate says when a policy held a release back,
and InvalidConfiguration names a setting that cannot be used.

* feat(export): schema 1.7 names the package manager and version (GH-34) ([`2f9ff2c`](https://github.com/ossiq/ossiq/commit/2f9ff2c3f7c2d28ef0f86008caf2e432360b506c))
runtime_context gains package_manager (uv, pip, npm or pnpm) and
package_manager_version; npm_cli_version stays, deprecated and set
on npm only. The probe now runs uv --version and pip --version on
PyPI projects and pnpm reports its own version, and status --agent
and the update-context tool switch to the new fields. Documents
pinned to 1.5 or 1.6 are unchanged.

* feat(pnpm): hold new dependencies to the cooldown period (GH-34) ([`525063b`](https://github.com/ossiq/ossiq/commit/525063b64d912d4bd788a8e8955d50ad6f93821b))
apply and add now run pnpm with the cooldown period as its
minimumReleaseAge, non-strict unless the project is, and exempt the
releases the plan picks through minimumReleaseAgeExclude, in the
environment and in pnpm-workspace.yaml. The plan says pnpm holds new
dependencies to the cooldown instead of warning, and an --override
version past the project's own cutoff is exempted rather than
refused. A failed run points at --cooldown-period 0.

* feat(pnpm): check engines.pnpm against the project's own CLI (GH-34) ([`0c84d6e`](https://github.com/ossiq/ossiq/commit/0c84d6e637e3a8f455bc6b6a461ad2987e8f4100))
A pnpm project's engine context now holds node and pnpm where it
held npm: the probe runs pnpm --version, declared floors read
engines.pnpm, and a release's engines.pnpm requirement is enforced.
Only the project's own manager is carried, so stating npm on a pnpm
project is an Invalid Runtime error.

* feat(plan): hold direct packages that a user override pins (GH-34) ([`a0d14c5`](https://github.com/ossiq/ossiq/commit/a0d14c5f8beca450327c873fca467800de389d8a))
An override the user wrote for a direct package beats the spec
apply writes: pnpm resolves against the override and npm refuses
the mismatch. The plan now lists such a package under the overrides
the user wrote, at every tier, unless the override is a $name
reference or the version is forced with --override.

* feat(pnpm): apply plans and add packages through pnpm (GH-34) ([`c9cd719`](https://github.com/ossiq/ossiq/commit/c9cd719f6aad440fa795d38b4d7907d87d6ac2ce))
apply writes direct ranges to package.json, or to their catalog in
pnpm-workspace.yaml, and transitive picks to overrides there with
comments kept (ruamel.yaml, a new dependency), then runs pnpm
install in npm's passes; add runs pnpm add. A failed run or a
missing pnpm restores package.json, pnpm-lock.yaml and
pnpm-workspace.yaml, and a target pnpm did not install ends the run
with Update Incomplete. Plan messages no longer name npm.

* feat(pnpm): honor minimumReleaseAge as a release cutoff (GH-34) ([`ea9b28c`](https://github.com/ossiq/ossiq/commit/ea9b28c8eeb0c24dfe68ac593f14de50cb608fad))
The pnpm adapter reads minimumReleaseAge, its strict flag and
minimumReleaseAgeExclude from the environment, pnpm-workspace.yaml
and the global config.yaml, and holds back releases younger than
that age. pnpm 10's .npmrc is not read yet. ReleaseCutoff accepts
glob keys such as "@org/*", and an exact name wins over a glob.

* feat(pnpm): read pnpm-lock.yaml into the dependency graph (GH-34) ([`b648ff9`](https://github.com/ossiq/ossiq/commit/b648ff93b2b82801aa7b62f8b7f4c8b5cfd6790b))
A pnpm project is now scanned from its lockfile (v9, pnpm 9 to 12)
instead of package.json alone, including aliases, peer variants,
catalogs and overrides. Ranges the lockfile omits are fetched from
the npm registry, optional dependencies included, and a failed
fetch leaves the scan without transitive constraints. PyYAML
becomes a runtime dependency.

* feat(pnpm): detect pnpm projects and refuse apply and add (GH-34) ([`1165969`](https://github.com/ossiq/ossiq/commit/1165969be50dc47eb97d3773bbab6a875aca50d7))
A new pnpm adapter claims a project when package.json declares pnpm,
or, with no declaration, when a pnpm lockfile or workspace file is
present, and scans package.json only. apply and add now raise
PackageManagerOperationUnsupported instead of running npm install in
a pnpm tree. The base class raises it for any adapter without its
own implementation, so pep621 and pip-classic get the same panel.

* feat(apply): install npm updates in passes (GH-172) ([`9d551d8`](https://github.com/ossiq/ossiq/commit/9d551d8618e8f4d60c0c0c644fbfd962d4e23590))
npm refuses a tree where an installed package's peer range excludes
another update's new version, even when the finished tree is valid.
plan now splits such updates into passes and says which package goes
first and why. apply runs them in order, writing only the lockfile
until the last pass, and restores package.json and the lockfile if
any pass fails.

* feat(sequence): order package moves into install passes (GH-172) ([`16954bf`](https://github.com/ossiq/ossiq/commit/16954bfdc34e0eb9fab542d1a124c5f8d778c9bf))
A pure function gives each move a pass number from the peer ranges
between moves, in as few passes as they allow. A strict order that
sits on a cycle is reported and both ends share a pass. Renderers may
not import it.


### Fix

* fix(pip): write requirements.txt on apply and add (GH-179) ([`f4bd768`](https://github.com/ossiq/ossiq/commit/f4bd7682d213dc4caa3ea7757b2aa9e364e0e686))
apply rewrites each direct requirement that has to move, so a
moved == pin no longer contradicts the constraints file pip gets,
and add pins the package it installs in its own line or a new one.
Both check for pip on PATH first and turn a pip refusal into a
clean error that carries pip's reason, with requirements.txt left
as it was.

* fix(upgrade): keep peer-tied packages in one step (GH-179) ([`612da2e`](https://github.com/ossiq/ossiq/commit/612da2e704ec2dbbb7d92cec2617fadee48f01dd))
A package whose new release needs its peer's update now shares a
step with that peer, and a re-synced step pulls in any move the
fresh plan ties to it, so npm is never handed half of the pair.
`ossiq upgrade continue` shows a pending step instead of refusing,
takes --interactive and is what quitting the menu points to, where
the n key now reads "next step".

* fix(solver): say why a vulnerable transitive package stays put (GH-179) ([`8595adc`](https://github.com/ossiq/ossiq/commit/8595adc236cbb14607271314155484e2f0074a3a))
When every release a transitive package's constraints admit has a
CVE, solve_transitive now returns it as rejected, naming the newest
admitted release and, where one exists, the CVE-free release and
the constraint that keeps it out. The status console lists such a
held package among the transitive rows instead of dropping it. A
transitive solve test also covers a cap under more releases than
the candidate cap.

* fix(solver): keep releases under a cap among the candidates (GH-179) ([`923ed19`](https://github.com/ossiq/ossiq/commit/923ed1998d1675124bf0e4ac1a613e13b870f3a0))
The candidate pool took a package's 30 newest releases before
looking at its range, so 30 or more releases past a cap such as
urllib3<2 left the solver nothing it may pick. The pool now also
keeps the 30 newest releases inside the package's hard specs,
named once as PackageConstraint.hard_specs for it and the encoder.
clamp_recommendations does the same inside a record's own range.

* fix(pnpm): count a newer release as landed (GH-179) ([`aa7cdf0`](https://github.com/ossiq/ossiq/commit/aa7cdf0196458a16653452e0d78e4f2260682cef))
The post-install check now accepts a lockfile copy at or above the
planned version, since pnpm installs the newest release the
rewritten range admits, as npm does. Only a copy below the target
is reported as a miss.

* fix(clients): stop a GitHub batch on the first 401 (GH-179) ([`d15b576`](https://github.com/ossiq/ossiq/commit/d15b576ddea2caab9dae1db535097d79b04e52dd))
A rejected token fails every GitHub request alike, yet each one
still went out and failed on its own, once per repository on every
step of a scan. The GitHub strategies now set abort_on_unauthorized,
which ends the run once the chunks already in flight return; other
registries keep retrying per package. run_batch also drops an empty-
input check that never fired for generators.

* fix(upgrade): show changelog colours in less (GH-179) ([`5f62343`](https://github.com/ossiq/ossiq/commit/5f62343f75a74c5694061545dcfd06e8fd177148))
less printed the pager's colour codes as raw ESC text unless run
with -R. The changelog view now sets LESS=-R before paging, but
only when the user has no LESS of their own, as git does.

* fix(uv): read an extra's ranges from requires-dist (GH-179) ([`af9fd98`](https://github.com/ossiq/ossiq/commit/af9fd98d9fc21e8d0e13920a93886e55f94098d0))
uv lists an extra's ranges in requires-dist, tagged extra ==
'<name>', while requires-dev holds dependency groups. Extras now
take their specifiers from requires-dist, so an extra's dependency
keeps the range it declares.

* fix(strategy): reconcile picks against what the plan lands (GH-179) ([`b098845`](https://github.com/ossiq/ossiq/commit/b098845557a3c5f9b075a0da86685e68de65577a))
A pick is no longer held back by a lockstep partner that only it
owns, since that copy moves with the pick, and a requirement an
installed direct dependency already meets is not read as a new
nested copy. Where one copy is installed per name, ordinary
requirements on other direct packages now send a pick back as peers
do. A pick the plan withholds for widening no longer counts as
landing.

* fix(qa): keep the smoke matrix's container paths POSIX on Windows ([`7b3d26e`](https://github.com/ossiq/ossiq/commit/7b3d26ea2b9fe260e0a6cadd6e3e4006e0a80583))
The cache mount derived its container path from a host Path, which
Windows writes as \cache, so the volume landed on an invalid path.
Container paths are now plain strings, and the test builds the host
side of each mount natively instead of assuming forward slashes.

* fix(npm): restore package.json when npm is not on PATH (GH-34) ([`55367c0`](https://github.com/ossiq/ossiq/commit/55367c032b92a005f9383dd9e62d31450eb570b0))
A missing npm binary used to escape as FileNotFoundError and leave
the rewritten package.json behind. run_npm_install now restores the
manifest and raises PackageManagerExecutionError with an install
hint, so apply puts package-lock.json back as well.

* fix(scan): judge impacts against the tree the validator saw (GH-172) ([`47fc19e`](https://github.com/ossiq/ossiq/commit/47fc19e820cba4a887d33574e734a2486cc97d3d))
The final impact pass included the direct records, so the peer checks
read a direct requirer at its installed version and marked a pick the
validator had accepted as not actionable. It now takes the transitive
records only, like the validator.

* fix(adapters): walk packages npm installs only as peers (GH-172) ([`52772a7`](https://github.com/ossiq/ossiq/commit/52772a797dc53285e1b044965e701ad86a32676b))
The tree walk followed production edges only, so a package npm
installs just because something peer-requires it (typescript for
@nuxt/ui) was never scanned, and a plan called it a new dependency.
It now yields each required peer once, with what that peer depends
on. Optional peers stay out.

* fix(docs): drop landing animation and side overflow on phones (GH-172) ([`264dc5d`](https://github.com/ossiq/ossiq/commit/264dc5d66d4d4ce23f4bf83a9c5b0eb84417307f))
Below 900px the helix canvas, its scrim and the per-panel copy
backing are hidden, copy stays fully opaque, and strand.js is no
longer loaded. The backing's 7rem side inset made the page wider
than the screen on phones.

* fix(domain): require affected_ranges on every CVE (GH-172) ([`e96d22b`](https://github.com/ossiq/ossiq/commit/e96d22b98d5946696e2c275633e7faa9fc3d0c45))
A CVE built without its ranges defaulted to none, so a producer that
forgot them read every npm release as clean without any error.
Leaving the field out now fails ty and raises TypeError, and the
test helpers pass an empty tuple.

* fix(osv): restore advisory ranges and PEP 503 name matching (GH-172) ([`f45ac52`](https://github.com/ossiq/ossiq/commit/f45ac52f1eed141b52d1d9fc3344cfc95ea04677))
Reverts ad6fb9d, which replaced this adapter and its tests with a
copy older than their range parsing. That copy read npm releases
inside an advisory's ranges as clean and lost PyPI fixes whenever
the registry's casing differed from OSV's. Its HTML cleanup moves
into advisory_summary and now strips only known HTML tags, so
placeholders like `<T>` and `/proc/<pid>` survive.


### Refactor

* refactor: move UpdatePlan and the registry port down the spine (GH-179) ([`2f9c72a`](https://github.com/ossiq/ossiq/commit/2f9c72a31858ff53f03061268f9aa5985d6d1553))
The registry interface the solver reads now lives in
solver/ports.py, and UpdatePlan moves into domain/update_plan.py
with the value types it is built from, so solver/ and the adapters
no longer import upward. UpdateStrategy moves to domain/common.py
and is still re-exported from strategy.pyramid. Tests now check that
domain/ imports only itself and the pure packages never import
upward.

* refactor(console): show status --full as a dense table (GH-120) ([`ea79467`](https://github.com/ossiq/ossiq/commit/ea794671000687036241963ba7429d0939a9d2ad))
status --full prints one table row per package again, with the ↳
notes under the row, Src and Bld as L0-L3 levels and What's Next as
a short code. Below 120 columns it merges Mode+Lag, CVEs+EPSS and
Src+Bld so a row fits 80 columns. The arrow in Installed ➔ Rec shows
only when a newer version is recommended, and the default table now
prints the same short codes below 110 columns.

* refactor(console): show status --full as a block per package (GH-120) ([`cab5845`](https://github.com/ossiq/ossiq/commit/cab5845bd51af19c2cec454f41edd34ef57f1d39))
status --full prints one block per package instead of a 12-column
table: the name and What's Next, three lines of labeled fields, then
the ↳ notes, which wrap under their own arrow. At 80 columns the
table lost the Package and What's Next columns, while a block reads
whole and always carries the full What's Next label. The default
table keeps its columns and its 110-column threshold, and the --full
help text now describes blocks.

* refactor(update): split service/update.py into a package (GH-34) ([`580a01b`](https://github.com/ossiq/ossiq/commit/580a01bf61beccd0cb31d60da72ef4b9fa6b3aaf))
build_update_plan is now a short pipeline over named phase helpers,
and the module is split into models, entries, holds, overrides and
plan under service/update/, with every importer updated. Comments
and docstrings are trimmed to what the code does now.

* refactor(npm): share the npm-registry tree builder hooks (GH-34) ([`a0e6354`](https://github.com/ossiq/ossiq/commit/a0e63547ba3d87ff1eca6ec4328149ef7754b1e0))
NpmRegistryTreeBuilder takes the hooks that do not depend on the
lockfile format: node creation, specifier classification, optional
peers and the override marking. NPMTreeBuilderV3 keeps its
placement-based edge resolution and subclasses it, with the same
constructor and build_graph signatures.

* refactor(tree): move lockfile graph building out of adapters (GH-172) ([`45a246d`](https://github.com/ossiq/ossiq/commit/45a246dc9c2ce3e4c0118c2b46e90db3c332f9d7))
The lockfile graph builder and the walker over it leave adapters
for a new pure tree package, so service stops importing a graph
walk from adapters. build_graph is split into per-edge helpers,
the registry is keyed by (name, version), and the unused export
and descendant_counts are dropped. GraphExporter becomes
DependencyWalker and the resolvers become tree builders.


### Documentation

* docs(upgrade): document stepping through upgrades (GH-179) ([`d30a0c6`](https://github.com/ossiq/ossiq/commit/d30a0c692c17c1ec810dcadb316f9982e52dc0cb))
A new how-to walks through an upgrade session by hand and with a
coding agent, and the command and configuration references cover
the subcommands and the upgrade block. The bundled SKILL.md gives
agents the loop to follow, and the README and llms.txt link the
guide.

* docs(provenance): document the .ossiq.yaml policy file (GH-120) ([`7803259`](https://github.com/ossiq/ossiq/commit/78032591c0b9e2beafd17130a7789c27847941f3))
The policy how-to now walks through writing a committed .ossiq.yaml
with a cooldown, build and source rules and expiring exceptions. The
configuration reference gains a Project policy file section and
drops the OSSIQ_POLICY_* variables, and llms.txt and the
recommendations catalogue point at the file.

* docs(status): document the --full table (GH-120) ([`157cd37`](https://github.com/ossiq/ossiq/commit/157cd3700a45d0d8428322a345f3c5db7587c675))
The status reference describes the dense --full table, its narrow
layout and the L0-L3 levels, and lists the short code beside each
What's Next label. The supply-chain how-to names the Bld and Src
levels, and says the HTML report keeps the words.

* docs(status): document the --full listing (GH-120) ([`fb084b2`](https://github.com/ossiq/ossiq/commit/fb084b2a05cbff8dc321c40dfe3fab47837fb137))
The status reference gains a Full listing section with a real block,
and its 176-column note is gone because --full always prints the
whole What's Next label. The commands reference, getting-started and
the supply-chain how-to say fields where they said columns and
cells.

* docs(provenance): document the supply-chain policy (GH-120) ([`2085ddd`](https://github.com/ossiq/ossiq/commit/2085ddd67403b78c6adab29df040cacdeda6005e))
A new how-to explains how to set the OSSIQ_POLICY_* keys in the
config file and what each rule refuses. The configuration, reports,
update-rules and export references, the README and llms.txt cover
the new settings, the Build and Source columns, Review provenance
and the schema 1.7 fields.

* docs(pnpm): document pnpm next to npm and drop Yarn (GH-34) ([`fdadc5c`](https://github.com/ossiq/ossiq/commit/fdadc5ce3e2faed9344c39373c5c893d9c60dae8))
A new reference page says how OSS IQ tells npm from pnpm, what it
reads, and what apply and add write and run; the README, getting
started, llms.txt and the pages on overrides, peers and the update
cycle now cover pnpm. Yarn is gone from the docs and the code,
including the unused YARN package manager type.

* docs: describe npm install passes, call re-resolution a round (GH-172) ([`98c4d35`](https://github.com/ossiq/ossiq/commit/98c4d357ba9a47df527d9a0638528ed9c3747c40))
The plan and apply reference gains an Install passes section. The
getting-started and cycle pages say round for one resolution against
the lockfile, so pass only means an npm install pass.

* docs(release): document source policy, back-port PR, docker ref (GH-166) ([`410e260`](https://github.com/ossiq/ossiq/commit/410e260e387ec14813898aed395bc77b7de9de58))
RELEASE.md records 0.1.14 in the channel status and says releases
still ship at SLSA Source Level 1 until the source policy is
merged, with a check to run before each release. It rewrites the
back-port step as a pull request that branches from the release
branch when main hasn't moved. Docker runs now start from the
tag, because the release environment rejects main.


### Test

* test(qa): add peer-pair and missing-pip smoke cases (GH-179) ([`e9ae12f`](https://github.com/ossiq/ossiq/commit/e9ae12f820a66fd1317f8f1d02a7b4ef797e9e9a))
A new npm-peer-pair project drives an upgrade session that gives
eslint-plugin-oxlint and oxlint one step, and one whose saved
steps split them. pip-apply drops its known_issue and checks the
rewritten pins, pip-add checks requirements.txt, and pip-missing
runs apply and add with no pip on PATH.

* test(qa): add smoke cases for constraint caps (GH-179) ([`4f49aee`](https://github.com/ossiq/ossiq/commit/4f49aee3ec146161f593429d53a8cea49bca1085))
New uv-constrained and pip-constrained projects drive every tier,
status, add and an upgrade session under [tool.uv] and -c caps,
and the README lists them. Both QA runners now take the GitHub
token from the ossiq config when the environment has none.

* test(upgrade): run the shell command tests under cmd.exe (GH-179) ([`772b846`](https://github.com/ossiq/ossiq/commit/772b8462aaeef70526d67598297fe4df10077e23))
cmd.exe has no ; separator, so the runner tests now chain
statements through the Python interpreter and the engine test
uses &&, which both shells accept.

* test(qa): extend the matrix to pnpm, pip, pylock and upgrade (GH-179) ([`a12536c`](https://github.com/ossiq/ossiq/commit/a12536c257b5ac4ca918a0fb0c5d9da41d05173a))
The matrix now covers pnpm, pip, pylock and the ossiq upgrade
subcommands, with pnpm pinned in the image and cases selectable by
pattern. New fixtures back the cases, among them npm-lockstep, which
checks that vue and the old @vue/server-renderer that peer-pins it
move together. qa/README.md documents them.

* test(osv): judge recorded axios and Jinja2 advisories end to end (GH-172) ([`919ce4d`](https://github.com/ossiq/ossiq/commit/919ce4deab64b0da021e306f91ba125ac071a767))
Real OSV records for axios and Jinja2 are parsed by CveApiOsv and
judged by cve_affects_version. They live outside test_api_osv.py, so
rewriting the adapter together with its own tests still fails CI.


### Chore

* chore(frontend): update dependencies and rebuild the SPA (GH-179) ([`521c057`](https://github.com/ossiq/ossiq/commit/521c0572caeb55a8e8c110a13373b06bae35a885))
An ossiq upgrade session moved the frontend's direct dependencies
to their newest releases past the cooldown, among them jsdom 31,
eslint 10.14, vite 8.3.6, vitest 5.1, and oxlint with
eslint-plugin-oxlint 1.92, along with the transitive overrides it
records in package.json. spa_app.html is rebuilt from the result.

* chore(ty): move to ty 0.0.97 and fix what it reports (GH-179) ([`862afe7`](https://github.com/ossiq/ossiq/commit/862afe780bbae57d46ce6bdb72c1a4331adc6c2e))
ty is locked at 0.0.97, the newest release outside a seven-day
cooldown, through a per-package exclude-newer. The checks it adds
are fixed: a read-only Mapping for PyPI provenance, sorting the
sources instead of the dicts in the solver fingerprint, and an
unused ignore in settings.

* chore: ignore FIXME.md (GH-179) ([`76bfd47`](https://github.com/ossiq/ossiq/commit/76bfd47069ee5953f7014ed8602b2de87b910f2a))
FIXME.md joins TODO.md and PLAN.md as a local note file that stays
out of the repo.

* chore: updated frontend dependencies with ossiq (GH-172) ([`ad04ea7`](https://github.com/ossiq/ossiq/commit/ad04ea7c4495ff3f08756fa8d597ea7b397d3633))
Updated frontend dependencies with
the OSS IQ `ossiq apply --update-strategy latest`
to update all the dependencies to the latest
stable versions.

* chore(just): sync all extras first in qa (GH-172) ([`af91070`](https://github.com/ossiq/ossiq/commit/af91070be20b983a4facc3a07e672f09f17c0d10))
Other uv commands uninstall the docs extra, so ty check failed on
docs/conf.py for want of sphinx. qa now runs uv sync --all-extras
before anything else.

## v0.1.14 (2026-10-24)


### Feature

* feat(release): gate releases on release branches and provenance (GH-166) ([`d3a26a3`](https://github.com/ossiq/ossiq/commit/d3a26a315bd594d672a2ec34b4732bf1a2e7178d))
release.py now refuses, dry runs included, unless the branch is
release/<version> and the version is newer than the newest on PyPI.
It signs the release commit, pushes the branch and waits for that
commit's compute_slsa_source.yml run before pushing the tag, and
prints the commands that finish the release if the wait fails.
Tests cover both checks, the wait and the order of the steps.

* feat(frontend): draw an override OSS IQ wrote as declared (GH-161) ([`233dbea`](https://github.com/ossiq/ossiq/commit/233dbeafbdf6afb15293b2b6495e7d08aaee878d))
The report reads constraint_ossiq_authored and shows such an OVERRIDE
as DECLARED in the table, the detail panels, the explorer and the
legend. Types are regenerated from export schema 1.6, the SPA
template is rebuilt, and transform.ts takes the last path segment
with pop() instead of at(-1).

* feat(ui): stop flagging overrides OSS IQ wrote (GH-161) ([`27d42e2`](https://github.com/ossiq/ossiq/commit/27d42e2b290d895c62cf57197f81c012b367d10a))
Status, info and the peer table show no override marker for a rule
OSS IQ recorded and left unchanged, and info names it as written by
OSS IQ. Export schema 1.6 gains constraint_ossiq_authored on package
entries, while constraint_type stays OVERRIDE.

* feat(frontend): show the registry's verdict in the report (GH-161) ([`fdba4a6`](https://github.com/ossiq/ossiq/commit/fdba4a69d30e9e6965c1eef6b2ae372c1f8e8abe))
The table and the package detail panel badge archived and
quarantined packages and quote the registry's note. Types are
regenerated from export schema 1.6 and the SPA template is rebuilt.

* feat(ui): report the registry's verdict in the console and export (GH-161) ([`8ef4aeb`](https://github.com/ossiq/ossiq/commit/8ef4aebb4763eb11f8abddf66cf9b175109db2e1))
The info header shows [DEPRECATED], [ARCHIVED] or [QUARANTINED] with
the registry's note, and warnings render registry text as typed.
Export schema 1.6 gains registry_status and deprecation_message on
every package entry.

* feat(solver): allow dropping deprecated releases from the pool (GH-161) ([`46b75fb`](https://github.com/ossiq/ossiq/commit/46b75fb79719527587145754ca2e8f78b226dd30))
solve_direct takes allow_deprecated, which removes deprecated
releases before the semver-rank and penalty weights apply. It
defaults to True, so scans keep penalising them instead of leaving a
tree with no candidate.

* feat(adapters): read the registry's verdict on a package (GH-161) ([`38aa1a8`](https://github.com/ossiq/ossiq/commit/38aa1a8e0032079c156407ed36fb37e1d29cd064))
npm packages report deprecated when their latest release is, and
PyPI projects report the PEP 792 status (active, deprecated,
archived or quarantined) from the Simple API, fetched with a ranged
request and cached. Package.is_deprecated is now derived from that
status, and each npm release keeps its deprecation message.

* feat(frontend): show unresolved peers and peer repairs in the report (GH-114) ([`1bde4f4`](https://github.com/ossiq/ossiq/commit/1bde4f409d7bfa0f76c28ea23e64c69626173ed4))
The package detail panel lists a package's unresolved peers, and a
new Peer repairs card in the scan report shows what apply would add
to the manifest. A package with an unresolved peer stays on the
default table even when it is otherwise up to date. Types are
regenerated from export schema 1.6 and the SPA template is rebuilt.

* feat(ui): show nested copies and the overrides holding updates back (GH-157) ([`ddbb37d`](https://github.com/ossiq/ossiq/commit/ddbb37d27f3085701a0fdf96cd6ab54333f2f0da))
The Installed column lists a package's other copies, adds a sub-row
per copy naming its requirers and flags copies forced by an
override. Impact rows mark new copies and override bumps, and plan
prints a table of the overrides you wrote that kept an update out,
which also stops it from reporting nothing to do.

* feat(service): plan around nested copies and overrides (GH-157) ([`8cc944a`](https://github.com/ossiq/ossiq/commit/8cc944a2ef3517aa50d33b64d0b63b0d654b0608))
A scan now records every installed copy of a package with the edges
that resolve to it. On npm, update impact is simulated per copy: a
requirement no copy satisfies installs a further copy, and an
override OSS IQ wrote moves with the candidate. A release that a
user-written override rules out is rejected by name, and the plan
and the agent summary report the holds, bumps and impact kinds.

* feat(solver): bind a nested npm copy only through keyed overrides (GH-157) ([`c3f2eea`](https://github.com/ossiq/ossiq/commit/c3f2eeabe8867d5bad78cc8f22c4d2a26c1d6003))
Where a package manager nests copies, a dependent's range binds the
target only when the installed copy satisfies it, because a
version-keyed override would rewrite exactly those edges. Transitive
solves on npm set keyed_overrides for that, and relevant_constraints
documents how a solve is scoped to one copy.

* feat(npm): resolve each edge to the copy npm installed for it (GH-157) ([`19fdd8b`](https://github.com/ossiq/ossiq/commit/19fdd8b0bd1ef7fd69a9a1e925bafefaec7faa97))
The lockfile graph now links an edge to the copy the parent's own
node_modules lookup finds and records every requirer as an incoming
edge, and registries declare whether they keep one copy per name or
refuse an engine mismatch. The npm adapter is split into an npm
package of engines, overrides, lockfile, manifest and writer
modules. A chained override bump for two copies no longer drops the
first rule, and add now installs with --ignore-scripts.

* feat(domain): model each installed copy and who requires it (GH-157) ([`6a07f7b`](https://github.com/ossiq/ossiq/commit/6a07f7b2ce5bca6f02c0da302ea54f3344419e97))
ConstraintSource now carries the key and value of the override rule
that governs a package, and Dependency keeps every requirer as an
IncomingEdge beside the flat constraint list. InstalledCopy groups
the edges that resolve to one physical copy, and OverrideHold names
a user-written override that kept a release out, which a
RejectedCandidate can now carry.

* feat(install): run the skill and MCP server through uvx or npx (GH-122) ([`db739dc`](https://github.com/ossiq/ossiq/commit/db739dca4580b1d1e1305daafe61d5dd675d1ec2))
install skills now writes the command ossiq was run with into the
skill and the MCP entry: npx --yes @ossiq/cli for the npm binary,
uvx ossiq for a PyPI install, and a bare ossiq without uv. Every
command in SKILL.md, the auth login steps included, now goes
through that runner, and --via uvx|npx|ossiq overrides detection.
The reference, getting started, npm README and QA manual cover it.

* feat(solver): parse npm ranges with node-semver's rules (GH-122) ([`445e298`](https://github.com/ossiq/ossiq/commit/445e29811d422ac625dab63f5b1230cd820fbe90))
npm_range reads a range with a Lark grammar and rewrites each form
into comparator sets by node-semver 7's own rules, falling back from
LALR to Earley only to drop a junk word the way loose mode does.
node_semver_conformance.json, generated from node-semver itself,
pins its parse, minimum version and verdicts on 877 ranges.

* feat(packaging): smoke-test the keyring in the standalone binaries (GH-122) ([`91e9df8`](https://github.com/ossiq/ossiq/commit/91e9df8491f7618950fd8fa20f64a6ae33ef57ca))
A new smoke step runs `ossiq auth status` against each binary with
CI and the token variables cleared, because either one makes the
keyring probe skip and the check prove nothing. macOS and Windows
must name their own backend; Linux has no desktop keyring on a
runner, so its bundle is listed for the Secret Service modules.
The Docker entrypoint now says why `ossiq auth login` is not
available in a container, and its usage text shows `status` rather
than the non-existent `scan`.

* feat(mcp): log in to GitHub before an MCP tool runs (GH-122) ([`5fbc870`](https://github.com/ossiq/ossiq/commit/5fbc8703ff79b6731de5fa776bff5679a1b05411))
With no token, ossiq mcp now returns the device-flow code and URL
as an ordinary result and asks the agent to call the tool again once
the user approves. A daemon thread waits for the approval and saves
the login, and after a denied or expired login the server scans
unauthenticated instead of asking again. A retry made just after
the approval waits briefly for that thread.

* feat(auth): add ossiq auth and log in ahead of GitHub scans (GH-122) ([`e0efd35`](https://github.com/ossiq/ossiq/commit/e0efd359c8c051ca2808840234fd9cdc0e468c70))
Adds `ossiq auth login|status|logout` and a login that runs before
the scan commands; with no terminal to wait in, it prints the code
and exits with status 75. `install skills` no longer asks for or
stores a token and scrubs one an earlier install left in mcp.json.
Rate-limit hints now point at `ossiq auth login`, and --verbose
names where a token came from instead of claiming the environment.

* feat(auth): orchestrate the GitHub token and device-flow login (GH-122) ([`c07ac2a`](https://github.com/ossiq/ossiq/commit/c07ac2a470b55c7fdba706b993d4218d21baeb59))
Adds service.github_auth, which resolves the token a scan runs with
(explicit token, then the keyring login, then a config-file token)
and runs the device-flow login when none exists. It refreshes
stored logins, re-reads the store before discarding one after a
refused refresh, and checks a stored token against GitHub so a
revoked one is replaced. The GitHub adapter now reads only
settings.github_token, since Settings already folds in GITHUB_TOKEN.

* feat(auth): store the GitHub login in the system keyring (GH-122) ([`a5111e3`](https://github.com/ossiq/ossiq/commit/a5111e3cba2e5e9767c9e89aab86b287eeb80a73))
Adds keyring as a core dependency and a KeyringCredentialStore that
keeps the OAuth tokens and a pending login in the OS keychain. Each
call runs under a 180-second timeout, and after the first timeout
the store reports itself unavailable for the rest of the process
instead of waiting again. Keyring errors surface as
CredentialStoreUnavailable, and a corrupt entry reads as absent.

* feat(auth): add the GitHub device-flow types and OAuth client (GH-122) ([`2366b1c`](https://github.com/ossiq/ossiq/commit/2366b1c0e03d109aa01f72d0a3bb160d5504f3f6))
Adds the login value types (credentials, challenge, status), four
login exceptions, and a GithubOAuthClient that returns typed
results instead of raising on HTTP or network failures. The HTTP
cache now skips the login endpoints and GET /user, so a poll is
never replayed, tokens never reach the cache file and one account
never sees another's login. The rate-limit hint now points at
`ossiq auth login`.

* feat(settings): move config to ~/.config/ossiq, add GitHub auth fields (GH-122) ([`39db361`](https://github.com/ossiq/ossiq/commit/39db361936defb9b53c0542839d988874cac9b18))
Config and the HTTP cache now live in ~/.config/ossiq (or
$XDG_CONFIG_HOME/ossiq); the old ~/.ossiq/config is still read and
the new file wins key by key. Settings gains github_auth and
github_client_id, and a bare GITHUB_TOKEN now feeds github_token so
the scan and its adapter read one field. Tests run with login off
and the config paths redirected to a temp dir.

* feat(npm): add a tool to verify and approve a staged release (GH-122) ([`8674c62`](https://github.com/ossiq/ossiq/commit/8674c62c0f80b056971b7b60ac7496dc4829a5fd))
Approving six staged packages in the wrong order ships a launcher
whose platform dependency npm silently skips, leaving an install
with no binary. approve_staged_release.py checks each package is
staged once at the right version with CI's attestation intact, then
approves them in manifest order behind `just npm-approve`.


### Fix

* fix(B6): fall back to OSV "details" when a record has no "summary" ([`ad6fb9d`](https://github.com/ossiq/ossiq/commit/ad6fb9d09d34ed3245cc5940cd967695c4ed916d))
OSV's "summary" field is optional. GHSA records almost always carry one;
many PYSEC records carry only "details". parse_cve_response read
"summary" alone, so those advisories were exported with an empty
description.
Observed on requests==2.28.1 (8 advisories, cutoff 2026-09-08): 6 carried
a summary, 2 were blank, and both blanks were PYSEC records
(PYSEC-2023-74, PYSEC-2026-2275).
A blank description leaves consumers with an identifier and a severity and
no way to judge whether the vulnerability is reachable in their context. A
ReDoS in an unused parser and an RCE on the main code path look identical.
For agent consumers this is worse than unhelpful: with nothing to weigh,
they treat every advisory as equally blocking.
Adds extract_summary(): use "summary" when present, otherwise the first
non-empty line of "details", truncated at 300 chars. Returns "" only when
neither field exists, so a caller can still distinguish "no description
available" from a description that happens to be blank.
Severity mapping is untouched; that was fixed separately in #137.

* fix(update-impact): judge npm aliases by the package they name (GH-165) ([`5c89369`](https://github.com/ossiq/ossiq/commit/5c89369acdc6d33a74e0a61149a7ea239d1f47ab))
Nested requirements declared as npm aliases, such as
"@jest/react-is-18": "npm:react-is@^18.3.1", were looked up in
the registry under the alias key and aborted the simulation with
UnableLoadPackage. They are now resolved to the package they
name. Adds a unit test and a pretty-format regression fixture.

* fix(docs): show the header logo in the light scheme (GH-161) ([`a11981a`](https://github.com/ossiq/ossiq/commit/a11981a298f96773ea99776649e7a1f52ac03a45))
The light scheme used the white logo on its white header, and only
a prefers-color-scheme rule for dark operating systems hid that.
The logo file now follows the site scheme: dark ink on the default
one and white on slate.

* fix(docs): render each mermaid diagram once (GH-161) ([`f7f6bd5`](https://github.com/ossiq/ossiq/commit/f7f6bd5548786bb3e51fca5250c815a75acc5166))
sphinx_immaterial already draws every mermaid block, and then
sphinxcontrib-mermaid re-read the replaced diagram and left a
syntax-error SVG behind in the page. The extension is dropped from
conf.py, pyproject.toml and uv.lock, and the theme's own directive
now handles plain mermaid fences.

* fix(solver): decide PEP 440 membership with packaging (GH-161) ([`2caaff2`](https://github.com/ossiq/ossiq/commit/2caaff233a9491c8332a478413689abfd0d35756))
The univers matcher admitted 0.22rc5 under `<0.22`, so a pick past
the range was classed in range and apply skipped the widening
confirmation. pypi_version_satisfies_specifier now uses packaging's
SpecifierSet, which follows PEP 440, and the ~= expansion helpers
are removed.

* fix(service): stop calling a withheld pin an update (GH-161) ([`df84e07`](https://github.com/ossiq/ossiq/commit/df84e07efe739987710ec5189f4d22e283e10259))
next_action_label checked for a missing constraint before the tier's
withheld reason, so an npm pin the tier refused to move read Update
Immediately. The withheld check now runs first, and such a pin reads
as withheld by the strategy.

* fix(strategy): keep a CVE fix inside the declared range (GH-161) ([`d43cd2b`](https://github.com/ossiq/ossiq/commit/d43cd2bc6a7c8f1b963b6bfc25351131eeedc4f5))
Standard took the newest CVE-clear release anywhere in reach, so a
CVE could widen a range that already held a fix. It now stays within
its base reach when a clear release is there, and end-of-life still
takes the newest. The update pyramid page describes the rule.

* fix(service): scope a strategy override to the package it names (GH-161) ([`9a32126`](https://github.com/ossiq/ossiq/commit/9a32126525044e102f790d4d15ba0c0e0de127dc))
The transitive solve took the highest tier anywhere in the run, so
one --strategy-override pkg=latest under security sent every drifted
transitive package to the solver. Each transitive package now
follows its own tier, the run default unless an override names it,
and StrategyPlan.max_tier is gone.

* fix(service): stop treating plan-writable picks as constrained (GH-161) ([`9ff3035`](https://github.com/ossiq/ossiq/commit/9ff30353c4f77d7e6a15636dbc87d164dba172e6))
A pick past the declared range reads Update Immediately when the
update tier reaches its rung or a CVE or end-of-life motive carried
it there, since `plan` writes it. An override OSS IQ wrote itself no
longer counts as the user's, through ConstraintSource.is_user_override.

* fix(service): block adding packages the registry retired (GH-161) ([`ed65117`](https://github.com/ossiq/ossiq/commit/ed651171e9336fe05d8016f0d4974860d9e8d240))
ossiq add, info and the MCP evaluate_dependency tool stop on a
package its registry deprecated, archived or quarantined, quoting
the registry's note, and on a deprecated release requested with
--version. A retired package reads Find alternative in status
whatever its drift, and add never recommends a deprecated release of
a live package. Successor detection no longer mistakes a call
expression in the note for a package name.

* fix(solver): honour npm peer dependencies and repair split peers (GH-114) ([`c305dc8`](https://github.com/ossiq/ossiq/commit/c305dc8c1a0ce275339c14a5e1f96db2344ba60e))
The solver reads each release's peer dependencies from registry
metadata and refuses a bump that leaves a peer out of range or
unmet, naming the peer in the plan. A scan records peers installed
only out of their requirers' reach, and apply adds them to the
manifest along with their lockstep family. Status, info, plan, the
agent output and export schema 1.6 report unresolved_peers and
peer_repairs, and a pick carried past its tier by a CVE or
end-of-life motive is marked widening_authorized.

* fix(cache): keep tokens off disk and stop unbounded growth (GH-122) ([`589ee76`](https://github.com/ossiq/ossiq/commit/589ee76460c3900d980b29ef1baeb4c443a376c8))
A followed redirect was cached with its first request in the
history, Authorization header included, so the credential headers
requests-cache redacts from the final request are now stripped from
every hop too. Responses are stored zlib-compressed, and each run
drops entries expired for over a week, vacuums the file once enough
space is free, and empties a file in the previous format, whose rows
no key can reach since the serializer is part of every key. The
abandoned ~/.ossiq/cache.sqlite3 is removed once, with a notice on
stderr.

* fix(settings): keep the GitHub token out of Settings repr (GH-122) ([`8824f43`](https://github.com/ossiq/ossiq/commit/8824f4328e8ee0e101a60b3db914837f39957e78))
repr() and str() of Settings printed github_token, so a settings
value in a log line, a traceback or a containing object's repr
exposed the token; the field is now left out of both and stays
readable. Three CLI assertions that looked for a bare number in
--verbose output now name the setting, since the temp path printed
there can contain the same digits.

* fix(pypi): apply a requirement only when its extras and markers hold ([`1980675`](https://github.com/ossiq/ossiq/commit/198067511410e13510c09159902ba85c2275da1c))
Requirements gated on an extra or an environment marker were
dropped, so django-allauth[socialaccount]'s oauthlib<4 went unseen
and oauthlib 4.0.0 was recommended beside it. pep508 now decides
which of them apply from the extras each lockfile edge enables and
the project's Python floor, and every parent's constraint on a
shared dependency is recorded. A package listed both as a
dependency and in an extra is scanned once, one that an extra
installs is no longer reported as new, and the ossiq-pro lockfile
joins testdata as a fixture.

* fix(solver): hold transitive picks to what direct deps require ([`98056eb`](https://github.com/ossiq/ossiq/commit/98056eb7d5463de4abf35e873cc1342077ccefdc))
build_requires_reason checked a candidate only against its own
requirements, so a direct dependency upgraded to a release that
caps a transitive package went unnoticed until the package manager
refused the plan. A candidate is now also checked against what each
direct dependency requires of it at the version it is held at, and
a pick that fails is demoted or dropped with the parent named.

* fix(solver): treat a blank constraint as satisfied ([`9778b1b`](https://github.com/ossiq/ossiq/commit/9778b1bc93a47573521b44972e9efb03826f87b2))
version_satisfies_constraint rejected an empty specifier, which is
how PyPI publishes a requirement with no version bound, while
satisfies_all_constraints accepted it. Such a requirement showed up
in a plan as a cascade (requests 2.34.2 to 2.34.2) and is now
simply met.

* fix(uv): hold releases past exclude-newer in the selector (GH-122) ([`32ed8ff`](https://github.com/ossiq/ossiq/commit/32ed8ff6124f76b25b165b8ee4de30d2462838d5))
The PyPI registry no longer drops releases past uv's exclude-newer;
select_target now applies that cutoff ahead of the cooldown, where
no CVE or end-of-life bypasses it, and the solver, impact projection
and clamp honour it while keeping the installed version. uv settings
are read from every layer uv merges, with uv.lock as the fallback,
and friendly spans are parsed directly. Plan and status name uv when
it holds a package, and --override warns when uv will refuse the
version.

* fix(npm): read the engines floor through npm_range (GH-122) ([`929ca8b`](https://github.com/ossiq/ossiq/commit/929ca8b40065049562925d4d484ef84a576866b6))
extract_min_node_version takes node-semver's minVersion and keeps
it only when an inclusive bound names it, so ">18" is 19.0.0 and
"<16 || >=18" has no floor. desugar_npm_comparator_xranges, the
univers workaround it shared with the solver, is gone.

* fix(solver): match npm ranges the way npm does (GH-122) ([`d007501`](https://github.com/ossiq/ossiq/commit/d0075012d85b83e9b7edd356e1a300b018e974ec))
npm_version_satisfies_range now goes through npm_range instead of
univers and hand-written fallbacks, so a partial version is an
X-range, each || branch holds on its own and a prerelease needs a
same-release bound. allow_beta becomes include_prerelease, and
"!=1.0.0", which npm does not accept, passes through as invalid.

* fix(auth): refresh an expired login before starting a new one (GH-122) ([`f5897f7`](https://github.com/ossiq/ossiq/commit/f5897f73257b03ca4507f78ec9b399da888db741))
`ossiq auth login` read the stored token without refreshing it,
so an expired access token started a new device flow despite a
valid refresh token. It now asks the service's stored_login; a
refused code request and an empty --resume raise
GithubLoginUnavailable and NoLoginInProgress instead of the
command printing them, and the keyring notice comes from
default_deps. A refused refresh also logs GitHub's error code
before the login is discarded.

* fix(auth): report a slow keyring from the store itself (GH-122) ([`25a4b5d`](https://github.com/ossiq/ossiq/commit/25a4b5d7f1cc40ede80105c9e41e5e3d29c4b7dd))
A timer around whole commands told users to answer a keyring
dialog even when a slow network call was the cause. The keyring
store now takes an on_slow callback, called on the calling
thread once for each call that stays silent for slow_after
seconds.

* fix(auth): refuse a login page outside github.com (GH-122) ([`54ce817`](https://github.com/ossiq/ossiq/commit/54ce817180bd6da1b84f3ee7cc2a5d3fbd2f8a28))
The device-code answer's verification_uri was shown to the user,
and relayed by MCP agents, exactly as received. The client now
accepts only an https github.com page with no credentials or
custom port, and otherwise reports an invalid response without
echoing the address.

* fix(auth): separate the device code from its expiry line (GH-122) ([`57f5cdb`](https://github.com/ossiq/ossiq/commit/57f5cdb900e999b80429dfc6cdb87de76ae29219))
The login challenge now leaves a blank line between the code to
enter and the line saying when it expires, so the code stands out.

* fix(npm): desugar comparator X-ranges before univers parses them (GH-122) ([`d221c08`](https://github.com/ossiq/ossiq/commit/d221c08451995fca2c953ce4900b01d9413b9e22))
univers raised UnboundLocalError on ranges like ">=14.x", so an
engines.node in that form crashed the scan, and it misread ">= 14.x"
and ">=14.*". A new domain helper rewrites comparator X-ranges into
plain comparators by node-semver's rules before both the range
matcher and extract_min_node_version hand them to univers.

* fix(uv): stop recommending releases past exclude-newer (GH-122) ([`e9eb4d9`](https://github.com/ossiq/ossiq/commit/e9eb4d9478c1e2d75248be1ed6c981a36450b32a))
Plans recommended releases newer than uv's exclude-newer cutoff, so
apply failed at uv lock. The uv adapter now reports that cutoff from
UV_EXCLUDE_NEWER, uv.toml or [tool.uv], including per-package
overrides and relative spans, and the PyPI registry drops releases
whose earliest file postdates it. --cutoff-date still applies on
top, so the earlier of the two wins.

* fix(auth): stop telling containers to run ossiq auth login (GH-122) ([`cda6f83`](https://github.com/ossiq/ossiq/commit/cda6f835e268968e0803b06e817cbeb50e1749c2))
The quota warning, the rate-limit error hint and the batch client's
log line now share one sentence that leads with OSSIQ_GITHUB_TOKEN
and offers `ossiq auth login` only where a system keyring is
available. `ossiq auth status` with no token and no keyring points
at the token instead of the login. Tests pin the order and the
wording on every surface.

* fix(auth): treat a keyring backend that cannot start as unavailable (GH-122) ([`46c1ed6`](https://github.com/ossiq/ossiq/commit/46c1ed6090f8029fad8c3c28e3e367b506099fa8))
keyring chooses its backend on first use, and one named through
PYTHON_KEYRING_BACKEND or keyringrc.cfg that cannot start raises
errors that are not KeyringErrors, which crashed `auth status` and
every scan. The store now runs that choice inside its timeout and
reads a failure as an unavailable keyring, while an error raised by
a keyring operation still propagates. Tests cover a backend that
cannot start, a missing module, a missing class and a name with no
module.

* fix(auth): wait one poll interval before polling a resumed login (GH-122) ([`78cfcfc`](https://github.com/ossiq/ossiq/commit/78cfcfc5b9cd339c8d623fc0eeb7f7197c8c9d86))
GitHub answers back-to-back device-flow polls with slow_down, and a
resumed login polled once and then again at once. await_login now
takes polled_just_now and sleeps one interval first; the interactive
scan path passes it after resuming a pending login. Tests cover
the sleep and its absence by default.

* fix(npm): stage packages instead of publishing them directly (GH-122) ([`5c123c6`](https://github.com/ossiq/ossiq/commit/5c123c603cf9d82f7e7909d566fc1050d46525e2))
npm's trusted publisher grants `npm stage publish` only, so the
direct publish in binaries.yml was refused with 403 and 0.1.13
reached npm only once direct publish was enabled by hand. The job
now stages and prints the approval commands to the run summary, and
a test stops it reverting to a publish that would bypass the 2FA
gate.


### Refactor

* refactor: refactored and simplified animation files (GH-162) ([`f9efe9d`](https://github.com/ossiq/ossiq/commit/f9efe9df31f6cb3f3d7cceb23bb7200c2abd8520))
The originally proposed version wasn't readable nor
maintainable, refactored and made it accurate.


### Documentation

* docs(contributing): document the signed-commit PR workflow (GH-166) ([`7204841`](https://github.com/ossiq/ossiq/commit/7204841c8fde3c382f79ae08d39be8272c4e69ef))
CONTRIBUTING.md now sets up commit signing and shows how to rebase
and re-sign a branch locally. It adds how maintainers land a pull
request by fast-forwarding main to its signed commits, since
GitHub's "Rebase and merge" drops the signatures.

* docs(release): document release branches and SLSA Source L3 (GH-166) ([`f2fd846`](https://github.com/ossiq/ossiq/commit/f2fd846ca0d7c70920f3db943944ce25b92dedd6))
RELEASE.md replaces the production branch with one release branch
per release, cut from main and back-ported once tagged. It also
covers the SLSA Source L3 rulesets, attestations and policy, and
how to recover when a release stops part-way.

* docs: updated screenshots and html reports (GH-162) ([`d412efa`](https://github.com/ossiq/ossiq/commit/d412efa5070b33a7411fdaeda03a2a34bccf74e1))

* docs: updated explanation section of docs (GH-162) ([`9e9dcce`](https://github.com/ossiq/ossiq/commit/9e9dcceafb6bc96f0200c0272dfeba18fd56935e))
Refactored Explanation section to follow simpler
structure.

* docs: refactored Explanation section (GH-162) ([`66c54f3`](https://github.com/ossiq/ossiq/commit/66c54f313390483d4b489f822da26eaa9059d1a7))
The original version haven't had any specific
logic and was just dump of different stages
of development. Added logical navigation
followign the OSS IQ pipeline:
What Measures, How picks an Update, What writes

* docs: udpated readme, landing and llms.txt (GH-162) ([`7338fba`](https://github.com/ossiq/ossiq/commit/7338fba069d15a5e412f1e1536f930158b615bc7))
Updated with more precise framing for what OSS IQ
does and aligned among different landings.

* docs: added use case to command mapping in features section (GH-162) ([`4a94eb3`](https://github.com/ossiq/ossiq/commit/4a94eb35a4802c56d4e69a006a4026e5959f2d4b))

* docs: updated menu and theme selection (GH-162) ([`a4f7f9b`](https://github.com/ossiq/ossiq/commit/a4f7f9bc0014bbb33d6c1ea8b63d417077cd4c9d))

* docs: added constrast a little to the landing (GH-162) ([`917b126`](https://github.com/ossiq/ossiq/commit/917b12673ee7526299c9f7d710c70dc40fdea28b))

* docs: updated landing with the new template (GH-162) ([`3cf8640`](https://github.com/ossiq/ossiq/commit/3cf8640740a1f995e3a3fa9d0d6e37ab46e79650))
Initial version of the new landing with nice
animation and updated stats/figures.

* docs: describe how each tier picks a target version (GH-161) ([`d2b95ab`](https://github.com/ossiq/ossiq/commit/d2b95abc4bb7d5730cbc291b763fb42526913dbc))
A new recommendations page gives a state table and a flowchart for
security, deprecation, standard, and latest with cutting-edge, and
the index, the pyramid page and the reference link to it. The
pyramid page and the strategy README now match the selector on the
deprecation pick, a duplicated risk cell and the standard pick for
a pinned package.

* docs: say how strategy overrides narrow the transitive solve (GH-161) ([`c594fc0`](https://github.com/ossiq/ossiq/commit/c594fc0e3db76f11c11a6bb1f671c7c10537aa13))
The update pyramid's security row says a --strategy-override on a
direct package leaves the CVE-only transitive solve alone, and one
on a transitive package exempts only that package.

* docs: describe plan-writable updates and OSS IQ's own overrides (GH-161) ([`e760f42`](https://github.com/ossiq/ossiq/commit/e760f42dd3286017fc5166830aa2c7a2feb3ea71))
The catalogue, the reference and the bundled skill say Update
Immediately covers a pick past the declared range that `plan` writes.
The reference also explains that an override OSS IQ wrote is not
flagged and documents constraint_ossiq_authored.

* docs: describe deprecated, archived and quarantined packages (GH-161) ([`127a808`](https://github.com/ossiq/ossiq/commit/127a8080c26a785ddeacc1b24a5cb85076534995))
Getting started, the recommendations catalogue, the reference, the
stability explanation, the domain and solver READMEs and the bundled
skill say how a retired package is treated when adding, scanning and
exporting.

* docs: describe unresolved peers, peer repairs and export schema 1.6 (GH-114) ([`5c26896`](https://github.com/ossiq/ossiq/commit/5c26896251343bcdce4d802fa6bd196b2f531e36))
The reference covers the solver's peer checks, lockstep families,
unresolved peers with their plan and apply repair, and export schema
1.6. The recommendations page is split into topic pages under
docs/recommendations/, and the skill and the strategy and export
READMEs describe widening_authorized, unresolved_peers and the
schema versioning. The landing page and llms.txt drop the
health-score wording.

* docs: describe nested copies, overrides and the scripts-off npm add (GH-157) ([`8c3da83`](https://github.com/ossiq/ossiq/commit/8c3da833eb4dfae63a9386ed0fc1722ecccab84c))
The recommendations and reference cover version-keyed override
rules, how overrides decide whether an update is possible, and the
plan's list of overrides you wrote. Getting started and the QA
checklist note that ossiq add on npm runs with --ignore-scripts, so
a package that needs a postinstall step needs npm rebuild after.

* docs(site): link the landing copyright and drop it from the README (GH-122) ([`add5bdc`](https://github.com/ossiq/ossiq/commit/add5bdc99314e3bde93ab37e4d8fac930f8af14d))
The landing page footer's copyright now links to ossiq.pro/about,
with tighter letter spacing. The README no longer ends with its own
copyright line.

* docs(qa): add manual cases for the GitHub login (GH-122) ([`35879e5`](https://github.com/ossiq/ossiq/commit/35879e5d215863bb01d65eb4f8a0addbc1899794))
A new login suite covers auth login, status and logout, the scan's
login prompt, the opt-outs and a machine with no secret store, and
the MCP suite gains the in-band challenge. Config and calibration
cache paths move to ~/.config/ossiq, and the install-skills cases
expect no token.

* docs(site): show the login on the landing page and the new copyright (GH-122) ([`1a717c5`](https://github.com/ossiq/ossiq/commit/1a717c51ed23578344b8820696bb9991cdce7b4a))
The landing page names both uvx and the npx native binary and swaps
the export-a-token tip for ossiq auth login. The landing, journal
and docs footers read OSS IQ DEV SL, and llms.txt gains install and
login lines and drops support claims for yarn, pnpm, poetry and
CycloneDX output.

* docs(readme): cut the README down and add a credential policy (GH-122) ([`d895fda`](https://github.com/ossiq/ossiq/commit/d895fda472f0ad3baa960baac2a44a10638f0b77))
The README shrinks to install, GitHub login, core commands, agent
setup and links into the docs, with the OSS IQ DEV SL copyright.
SECURITY.md states where the GitHub login is stored and what is
never written, the Docker README drops flags that no longer exist,
and the npm README gains the login step.

* docs: teach the GitHub login in getting started and tutorials (GH-122) ([`59c4137`](https://github.com/ossiq/ossiq/commit/59c4137c6d88b330465aa88277dcc86097186556))
Getting started now runs install, GitHub login, first scan, and
names the platforms the native npm binary covers. The first-analysis
tutorial logs in with ossiq auth login, the Actions tutorial passes
the workflow's built-in GITHUB_TOKEN instead of a secret to create,
and the stability and recommendations pages describe the token as
either a login or OSSIQ_GITHUB_TOKEN.

* docs(auth): add a GitHub login how-to and reference (GH-122) ([`4a769d2`](https://github.com/ossiq/ossiq/commit/4a769d2799bfdbaa41bd9818e02d8d8a5f180b7a))
A new how-to covers logging in from a terminal, a script, an agent
or an MCP client, tokens for CI and containers, logging out and
troubleshooting. The reference gains Auth and Configuration
sections (commands, exit codes, token precedence, storage, the
config directory and every environment variable), and takes the
plan and apply options and pinning table from the README.

* docs(skill): log in with a device code, not a token argument (GH-122) ([`49d65e2`](https://github.com/ossiq/ossiq/commit/49d65e20989eb60b3518ed390d8abd18fdf5e48a))
SKILL.md still told agents to pass --github-token to `install
skills`, which no longer stores anything. It now walks them
through `ossiq auth login --no-wait` and `--resume`, names the
MCP pending status, and points at OSSIQ_GITHUB_TOKEN for CI or
a machine with no keyring.

* docs(release): document the npm stage-and-approve flow (GH-122) ([`4122a3a`](https://github.com/ossiq/ossiq/commit/4122a3a22a437aa19766d0f6d21fb1a73149a4d7))
The npm channel now needs a manual approval step, and 0.1.12's
bootstrap and 0.1.13's three publish attempts left the runbook
describing a flow that no longer exists. RELEASE.md gains an
approval section and corrected history, and release.py points at it
once the tag is pushed.


### Test

* test: uninstall the requests cache after each test (GH-166) ([`53b8b29`](https://github.com/ossiq/ossiq/commit/53b8b29ad30ea883898623c5b20443bed3e1dfe9))
Any CLI invocation installs a global requests_cache and leaves it
installed, so a later test could get a response cached by an
earlier one for the same test-server URL. An autouse fixture in
conftest.py now uninstalls it after every test.

* test(qa): expect an authorized widening to be written (GH-161) ([`f4d5403`](https://github.com/ossiq/ossiq/commit/f4d5403deb1b33c02a7d70cc4e0d0d93e3d3999b))
The regression harness expects apply to write a widening pick that a
CVE or end-of-life motive authorized, and rejects the flag on a pick
with no widening or no escalating motive. The npm and pypi-uv
expectations drop the known issues the preceding fixes resolve. The
known-issue test now marks its own cells instead of relying on the
fixtures.

* test(qa): check every update-strategy tier against pinned projects (GH-157) ([`1f625df`](https://github.com/ossiq/ossiq/commit/1f625df027939d4bc828b93fa95c944a349c6c81))
just qa-strategies runs export, status, plan and apply for each
--update-strategy tier against frozen npm and PyPI projects in
testdata/regression, and compares them with an expectations.toml
per project and with invariants that hold for any project. Its
offline core has tests, qa-integration also plans the nested-copies
fixture, and the QA README explains how to run and extend it.

* test(uv): set the Windows config variables in the uv settings tests (GH-122) ([`43d25bb`](https://github.com/ossiq/ossiq/commit/43d25bb0b100f3f38922198aecdf57fac838b835))
uv reads the user and system uv.toml from APPDATA and PROGRAMDATA
on Windows, so the settings-layer and user-level cutoff tests now
set those next to the XDG variables, which only macOS and Linux
read.

* test: bind the shared test HTTP server by IP (GH-122) ([`3d85597`](https://github.com/ossiq/ossiq/commit/3d8559783f3ce0412c105673092dbd5dcbf0cd3a))
On Windows "localhost" is tried as ::1 first, and the refused
attempt costs about 2s per connection. That outlasted the 0.4s
keyring notice delay in TestKeychainWaitNotice, so the notice
fired before the login challenge. The shared httpserver now
listens on 127.0.0.1.


### CI

* ci(slsa): move to slsa-framework/actions, skip branch creations (GH-166) ([`13eabd1`](https://github.com/ossiq/ossiq/commit/13eabd1a5483bb07108e5cfe112a51c2faa0a699))
compute_slsa_source.yml now calls slsa-framework/actions instead of
the deprecated source-actions repo, pinned to a main commit that
also pins the action it runs. It skips the push that creates a
branch, which sourcetool can't attest.

* ci: record SLSA source provenance for protected refs (GH-166) ([`248e321`](https://github.com/ossiq/ossiq/commit/248e3215d6f24f2366c28f753e840bce7b9e56e9))
Adds compute_slsa_source.yml, which runs on every push to main, a
release/* branch or any tag and stores source provenance in git
notes. It calls the SLSA framework's reusable workflow, pinned to a
main commit because upstream has no tags.


### Chore

* chore: updated actions versions (GH-162) ([`4e2d1b8`](https://github.com/ossiq/ossiq/commit/4e2d1b8844271706cef313edcdc6be527a4ba437))

* chore: updated transitive dependencies with ossiq apply (GH-162) ([`84728e9`](https://github.com/ossiq/ossiq/commit/84728e9aa4e8c8853eab696a209f4a585abbfd1c))

* chore(frontend): bump eslint and refresh transitive overrides (GH-161) ([`472de39`](https://github.com/ossiq/ossiq/commit/472de398527db13532d2841c1d93cb4fd5b3373e))
Raises eslint to ~10.12.0 and moves the ignore, electron-to-chromium
and shell-quote override keys to the versions now installed. Adds an
override taking vue-component-type-helpers to 3.3.12.

* chore(frontend): add typescript-eslint and move vue family overrides (GH-114) ([`434adc6`](https://github.com/ossiq/ossiq/commit/434adc644a0ba5f2a93a3775d84c8446b6d17f2b))
Adds @typescript-eslint/eslint-plugin, its parser and
@vue/server-renderer as dev dependencies, drops the typescript
override, and pins the vue 3.5.42 - 3.5.43 compiler family and
baseline-browser-mapping to newer releases. The generate:types
script now reads export schema 1.6.

* chore: updated frontend/html report dependencies (GH-157) ([`c4d1cdc`](https://github.com/ossiq/ossiq/commit/c4d1cdc03df1f9f4ed6864b96883612e04eabaca))
Updated all frontend/html report dependencies to
the latest (cooled down) versions with exception of
TypeScript which doesn't work correctly with
bunch of transitive dependencies.

* chore: updated python-sat to .dev15 release (GH-157) ([`618d9a9`](https://github.com/ossiq/ossiq/commit/618d9a946bbb0aef6d33110937cbeae87cc62fc6))

* chore(frontend): drop the vue and postcss pins from overrides (GH-157) ([`41eb4d6`](https://github.com/ossiq/ossiq/commit/41eb4d62988fdb58dfeb82a5fe57de59c7e2f3ae))
The overrides block no longer pins @vue/compiler-core, -dom, -sfc,
-ssr, reactivity, runtime-core, runtime-dom, server-renderer and
shared, or postcss.

* chore(deps): refresh uv.lock (GH-122) ([`d97a0f0`](https://github.com/ossiq/ossiq/commit/d97a0f0e4c6b0fb08013ae409d03428228fdb13a))
Bumps idna to 3.20, platformdirs to 4.11.9 and wcwidth to 0.8.4.

## v0.1.13 (2026-09-29)


### Fix

* fix(npm): copy symlinks into the platform packages (GH-122) ([`4127aa7`](https://github.com/ossiq/ossiq/commit/4127aa797bdae22c3714aa9c922b1eeebd4f1b33))
npm pack silently drops symlinks, so the macOS packages in 0.1.12
shipped without _internal/Python and the binary could not load
libpython. build_npm_packages.py now replaces every link with a real
copy, refusing links that dangle or point outside the tree.


### Documentation

* docs: updated RELEASE.md ([`2e6ddf7`](https://github.com/ossiq/ossiq/commit/2e6ddf74cb51b8ccad4fb1766bb18cd9f83466e0))

## v0.1.12 (2026-09-28)


### Fix

* fix: fixed binary name for the OSS IQ quality gate (GH-122) ([`85b9f88`](https://github.com/ossiq/ossiq/commit/85b9f8827a2e2235aa75a352ff67f4afd27f6514))

* fix(release): draft the release so binaries attach before it locks (GH-122) ([`6f2e598`](https://github.com/ossiq/ossiq/commit/6f2e598ac6dad9810a647361b048a32e9c30ee68))
Release immutability refused the v0.1.11 binaries because the
release was created already published, so release.py now drafts it,
publishing hangs off the version tag push, and binaries.yml
publishes the draft once the assets are attached. npm publish also
gets ./-prefixed paths, since npm read npm/<file>.tgz as a GitHub
shorthand and refused it with EALLOWGIT.


### Chore

* chore: fixed line endings ([`80b2eef`](https://github.com/ossiq/ossiq/commit/80b2eef29e626c53182f8b3a62c46c59bcf6a219))

## v0.1.11 (2026-09-28)


### Feature

* feat(release): sign SLSA Build L3 provenance for every published artifact (GH-122) ([`de658f9`](https://github.com/ossiq/ossiq/commit/de658f977e9915081ad10be3699a180a9cf9093b))
Builds move into new reusable workflows (reusable-build-dist/binaries/npm)
so provenance is signed under an identity the calling workflow cannot forge;
release.yml and binaries.yml now only download those attested artifacts,
verify them with gh attestation verify, and publish, never build. npm
publish order (platform packages before the launcher) now comes from a
manifest.json build_npm_packages.py writes, rather than a directory glob.

* feat(packaging): stop shelling out to npm at package time (GH-122) ([`04836d1`](https://github.com/ossiq/ossiq/commit/04836d1f65d5c63c4676ff72d014e6e7c3b4278a))
The hatchling build hook ran npm install/build whenever npm happened to be on
PATH, making uv build network-dependent and leaving a regenerated template in
src/; it now only verifies the committed spa_app.html is present and
non-empty, and just frontend-build is the one place that regenerates it.
just build now also passes --no-build-isolation so it resolves hatchling from
uv.lock instead of a fresh PEP 517 install.

* feat(ci): fail the build when frontend/ changes without a regenerated template (GH-122) ([`4a90e2d`](https://github.com/ossiq/ossiq/commit/4a90e2d49a348b63e6da287ebacad1764d6fd49d))
spa_app.html is committed and packaging only ever reads it, so a frontend/
change that skips `just frontend-build` would silently ship a stale report.
The new job compares which paths a pull request touched, so it needs no
Node or build step of its own.

* feat(html): regenerate report types for the export profiles (GH-143) ([`272dbca`](https://github.com/ossiq/ossiq/commit/272dbca35a8261fa8fbd396e0e9392eec7621aa0))
The SPA's report types pick up the new optional export fields and
the provided engine source, and the report template is rebuilt.

* feat(cli): add export --full (GH-143) ([`25743ae`](https://github.com/ossiq/ossiq/commit/25743aea799f2d027061d2c97643d4f467a15299))
ossiq export writes the standard profile unless --full is given, and
names the profile in its settings panel.

* feat(export): add standard and full export profiles (GH-143) ([`ceb4868`](https://github.com/ossiq/ossiq/commit/ceb48681bc65109c81a7f72b2ff2e9a537e318bf))
The default standard profile keeps every direct dependency, the
transitives that need attention and decision fields only; full keeps
everything, and each has its own schema, held in step by a test
over the fields tagged full-only. Both gain CVE ranges and fixes,
transitive recommendations and roots, the runtime pin mismatch,
ignored packages, upgrade paths and the provided engine source.
The HTML report always embeds the full profile.

* feat(html): show the module-line ladder row and dependency_health_action (GH-143) ([`e97636b`](https://github.com/ossiq/ossiq/commit/e97636bbfed2d0071670d02fd4a1f91877fa33b9))
The SPA reads the renamed field, adds a Same module system rung and
the ESM note to the version ladder, and the report template is
rebuilt.

* feat(export): add module-line fields, rename triage_action (GH-143) ([`14fe6f5`](https://github.com/ossiq/ossiq/commit/14fe6f575ad6e3bce26909b755f2c2d478fb5293))
Export and console show latest_preserving_module_system,
module_system_note and the runtime pin mismatch. triage_action
becomes dependency_health_action in schema 1.5, which is unreleased.

* feat(mcp): require a runtime on MCP tools and add --engine to the CLI (GH-143) ([`4a0e33b`](https://github.com/ossiq/ossiq/commit/4a0e33b27d5f2978dbfe634652c3f6021e0433c5))
The three scanning MCP tools require runtime (an object or
"unknown") and never probe the server's own PATH. The CLI keeps
probing by default, and --engine ENGINE=VERSION states the runtime
instead.

* feat(strategy): add compare_target to judge a proposed update target (GH-143) ([`569ba93`](https://github.com/ossiq/ossiq/commit/569ba93d7d35282f252f762b957b907b0cfd6cc5))
Return a verdict (recommended, suboptimal, breaking, vulnerable,
deprecated, beyond_recommendation) with reasons and the better
version to take. It compares against recommended_version and never
picks a target itself.

* feat(runtime): let a stated runtime replace the PATH probe (GH-143) ([`59a8ce5`](https://github.com/ossiq/ossiq/commit/59a8ce5126fb002d47f0fafec2c2bb4068e6b7f8))
detect_engine_context takes a provided runtime that replaces the
probe but is still held to the manifest floor. A project pin that
disagrees with the runtime becomes a RuntimeMismatch value, and
settings_with_stated_runtime turns an MCP runtime argument into
settings.

* feat(runtime): add caller-stated runtime types and runtime pins (GH-143) ([`bd11813`](https://github.com/ossiq/ossiq/commit/bd11813597a6bb4d4ccfb3aea2bddcd04f103b04))
Add ProvidedRuntime, RuntimeMismatch, the PROVIDED engine source and
the Runtime Not Provided / Invalid Runtime errors. Settings carries
the stated runtime next to probe_runtime, and
sources/runtime_pins.py reads the version pins a project keeps
(.nvmrc, .tool-versions, mise.toml, volta, .python-version, .venv).

* feat(scan): name the packages a scan could not assess, and why (GH-127) ([`e3ad73c`](https://github.com/ossiq/ossiq/commit/e3ad73c0dd01994920892828148bee49f61a56d9))
SignalCoverage records whether each package's upstream signals were readable and
what stopped them - no repository, a non-GitHub host, a repository that returned
nothing, or a commit history that did not - so "7 unassessed" can name its seven.
RejectionDetail splits a rejection headline from its specs so a console table can
elide a dozen version strings instead of widening its first column, and
GITHUB_URL_RE no longer truncates a repository name at the first dot, which had
been 404ing every repo like `mustache.js`.

* feat(github): report why a source degraded and what quota is left (GH-127) ([`30e2f1e`](https://github.com/ossiq/ossiq/commit/30e2f1eeb80e16af9f7cca7a4d0cf02824fdfac6))
A bare `partial` could not tell three renamed repositories from an exhausted
quota, so fetches now carry a DegradeReason count and the rate-limit headers
they saw, surfaced in the console warning, agent/MCP payload and export. A free
/rate_limit pre-flight warns before a scan starts spending a quota too thin to
cover it.

* feat(strategy): withhold an update that is still inside its cooldown (GH-127) ([`7b7b296`](https://github.com/ossiq/ossiq/commit/7b7b296f4ccf7fe26d7936abf5229b0d2443c5be))
select_target now drops candidates younger than the cooldown period and reports
a CooldownHold when that leaves no target, so status stops promising an update
that apply would refuse. An exploitable CVE or end-of-life package bypasses the
wait and marks the pick cooldown_bypassed.

* feat(cli): refuse a security-tier answer built on missing vulnerability data ([`a1e4021`](https://github.com/ossiq/ossiq/commit/a1e402101695c6f06ddc6cdbe7c380ac0d2bd6ef))
--update-strategy security and deprecation move a package only on a qualifying
CVE or end-of-life marker. With OSV unreachable they find no motive anywhere and
print "No packages need updates under --update-strategy security — nothing to
do." — character for character what a clean project prints. The stderr warning
and data_completeness both said so, but nothing stopped the empty result being
read as an all-clear.
status, plan, export and the MCP evaluate_updates tool now refuse that answer:
non-zero exit with a titled SecurityDataIncomplete error on the CLI, the same
error as a payload over MCP. --allow-partial / allow_partial opts back in.
Deliberately narrow, because docs/recommendations.md §3 says ossiq status is not
a CI gate and any gate belongs in the consumer's own check over the export. This
is not a gate but a refusal to answer, and only for the two tiers whose result
goes empty rather than thin. Freshness tiers still exit 0 on a degraded run, and
a degraded repositories step is never grounds for refusing — GitHub thins
deprecation's coverage rather than emptying its result.
The rule lives in service/completeness.py so both front doors apply one
definition. Verified with OSV pointed at a dead host: security exits 1 and MCP
returns isError, --allow-partial and standard exit 0.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* feat(engines): check engines.npm, which nothing ever evaluated ([`56a29ab`](https://github.com/ossiq/ossiq/commit/56a29ab41ba0ad158aec2d9389a7ae0e7d273b71))
A release declaring `engines.npm` was unenforced by two independent routes.
engine_version_satisfies_requirement dispatched only python and node and
returned True for every other key; and engine_mismatch_reason iterates context
keys, while the context only ever carried node (probed) or the manifest's node
floor (declared). So neither half of the check could reach an npm requirement,
however far the installed CLI was from it.
npm, pnpm and yarn now dispatch through the npm semver matcher — they share one
range grammar with node. detect_actual_npm_cli_version was already being called
for display; its result now also enters the context. declared_engine_floors
replaces the inline node-only parse, so the --no-probe-runtime path carries the
same keys.
The npm probe deliberately does not select `detected` on its own: an npm-only
context would discard the project's declared node floor, which on a failed Node
probe is the only thing left to check against.
pnpm and yarn are dispatchable but unprobed, so they are checked only against a
declared floor. Documented rather than papered over.
Swept testdata/npm/* before and after: no new mismatches fire against npm 12.0.2,
and the agent payload now reports engine_versions {node, npm}.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* feat(report): draw the degraded-data banner the HTML report was missing ([`f3c5cfe`](https://github.com/ossiq/ossiq/commit/f3c5cfeabce3e13e9d70c0afbaed36e8f676f77f))
metadata.data_completeness was embedded in every HTML report and declared in the
generated TypeScript, but a grep across frontend/src found the type declaration
and nothing else — so an HTML report built on a rate-limited or firewalled scan
looked exactly like a clean one. metadata.warnings had no reader either.
New ReportBanner component, drawn above the table only when a source did not
come back ok or a warning was recorded. It names each degraded source with the
host it stands for (OSV.dev, GitHub, api.first.org) and what its status means,
since "partial" alone does not tell a reader what they have lost.
Verified against a report built with the OSV host unreachable: the payload
carries overall=unreachable and the banner is in the bundle.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* feat(export): carry next_action and requires_constraint_widening ([`5107276`](https://github.com/ossiq/ossiq/commit/5107276804caccbf4beaf3e43de2834eb49866e5))
Both are derived from data already on the record, but every consumer had to
re-derive them — and the HTML report's copy of the next-action rules had
drifted. Exporting them makes next_action_label the single writer.
next_action declares an enum of the six labels, so the generated TypeScript
union is the label set rather than a second list maintained by hand.
Amended into export_schema_v1.5.json in place, both optional and neither in
required; README.md now records that exception and when it expires.

* feat(ui): show the version ladder in the info Policy Compliance block ([`9a37128`](https://github.com/ossiq/ossiq/commit/9a371287fa07a702498e5795ca816a4563765f62))
The block named the declared constraint, the installed version, the latest
and the recommendation — plus a "requires widening" caveat pointing at a
ladder it never showed. It now lists In Range / In Major / Compatible Major
between Resolved and Latest, and marks the rung the recommendation came from.
A rung equal to the installed version is rendered dimmed rather than dropped:
"nothing to do" is an explicit equality here, never a missing row. Compatible
Major is omitted only when it restates In Major, i.e. when no known break
sits in between.

* feat: update-context command and MCP tool; consolidate CLI strategy options ([`c34643c`](https://github.com/ossiq/ossiq/commit/c34643c6a0617cbe4fe2bd92450e346990bcf1fc))
New `ossiq update-context` command and `ossiq_update_context` MCP tool: diff
a package's installed (or prospective) version against an arbitrary target
version — module-system/API breaking changes, engine (Node/Python)
compatibility against the detected or declared runtime, and structural
rejections along the way. Unlike `recommended_version`, the target need not
be OSS IQ's own pick, so an agent can ask "what changes if I go to 6.0.0"
before applying an update to a version other than the recommended one. Both
front doors call the same service.update_context.build_update_context_payload,
which itself is built from the service.agent.build_update_context /
service.package.build_installed_detail helpers.
Alongside it, consolidate the six CLI commands (status/html/export/info/plan/
apply) that each hand-declared `--update-strategy`/`--strategy-override` and
re-derived the same parse-then-validate sequence: UpdateStrategyOption /
StrategyOverrideOption are now declared once and reused, and
cli.resolve_strategy() replaces the per-command parse_update_strategy /
parse_strategy_overrides / check_strategy_override_ignore_conflict sequence
with one call. `ossiq status --allow-partial` is dropped along with it.
commands/plan.py gains confirm_acknowledged(), replacing the
widening-only confirmation prompt: a pick now needs explicit
acknowledgement if it widens the declared constraint *or* carries a known
API/module-system break, since a break can sit inside the declared range and
previously skipped the second look entirely.

* feat: added runtime probe and engine constraints (GH-127) ([`4c266bf`](https://github.com/ossiq/ossiq/commit/4c266bf13a82bcf774e34cee673c77207df7cb4c))

* feat: added breaking change concept for NPM and bit of python (GH-127) ([`5507b85`](https://github.com/ossiq/ossiq/commit/5507b85a7e3922f1972b8c80d57cb169c10ae3bd))
There was a specific case when a package switched module system
and it caused a wrong suggestion. Now it detects such kind of
changes and corrects recommendations.

* feat: PEP621 support (no lockfile), version constraint LWW (GH-127) ([`ec48d3b`](https://github.com/ossiq/ossiq/commit/ec48d3b9bfef929c068ee2b83c73bc0b4ef86442))
Added bare pyproject.toml support (PEP 621) for python projects
and fixed constraint provenance (there was last-write-wins situation
for constraint - transitive dependency was able to override
direct dependency constraint).

* feat: integrated strategy into TUI, MCP/Skills and export (GH-127) ([`78a2d37`](https://github.com/ossiq/ossiq/commit/78a2d3788ffa02414bbcfdf01359f9a6228f3e25))
Integrated Update Strategy concept across all input
and output parameters/interfaces.

* feat: introduced update strategy concept (GH-127) ([`982a8b7`](https://github.com/ossiq/ossiq/commit/982a8b7abda7a4acf4f7a66329f3f69a019a8abe))
This is necessary step to fix many bugs which are
not bugs, but rather ambiguities between different
update strategies. With Update Strategy now there
are four distinct categories to express how
much risk user wants to take applying updates.

* feat: updated HTML report to show what's next (GH-60) ([`42171d2`](https://github.com/ossiq/ossiq/commit/42171d2ccbd9b988c1fccd1e57d8c7a4dd7a00c5))
Align HTML report with the CLI/SKILL.md output
to show what to do next with each dependency.

* feat: updated UI/UX, MCP and SKILL.md with repository stability (GH-60) ([`441dffc`](https://github.com/ossiq/ossiq/commit/441dffcb1f77d12d8d32c51449096d2931dea84d))
Updated console UI/UX to show clearly new action, changed
default report to show just what needs to be updated and
introduced --full mode to show the rest.
Also, updated SKILL.md template and changed lingo
from verdict to next_action to instruct clearly
what LLM needs to do next.

* feat: updated export schema fields to match CSI and EPSSg (GH-60) ([`25caf1b`](https://github.com/ossiq/ossiq/commit/25caf1ba3852ca6d9cc260d1d03f4838d19f986c))

* feat: wired CSI and EPSSg into HTML renderer (GH-60) ([`5d4d6a9`](https://github.com/ossiq/ossiq/commit/5d4d6a94005606baf1f9a7b9b565054d581ac915))

* feat: wired EPSSg and CSI into UI renderers (GH-60) ([`e9a4731`](https://github.com/ossiq/ossiq/commit/e9a4731c7a51f870186dce129a790ad9877b0757))

* feat: wired stability into respective service entities (GH-60) ([`6d23e5a`](https://github.com/ossiq/ossiq/commit/6d23e5a9ba4d2c08d2c6c42ee491b1a856ed0374))
Wired stability to properly fetch and propogate
data about CSI and interpret maintenance signals.

* feat: added github commits/readme/graphql pull (GH-60) ([`c7225e1`](https://github.com/ossiq/ossiq/commit/c7225e11da461155069ce07c7053a9c8b9cf732e))
Added new fetching logic to the github client
to pull PR/comments/commits/README.md as well
as updated batch logic to accomodate more
github API behavior.

* feat: refactored risk module to use CSI stability index (GH-60) ([`b0afb01`](https://github.com/ossiq/ossiq/commit/b0afb0110023815c14f8a5f177ee9c88d990c07e))
Refactored Health Score to use second metric
Composite Stability Index (CSI) with some additional
tweaks to accomodate Github requests budgets.

* feat: finished health score integration (GH-60) ([`0839fd5`](https://github.com/ossiq/ossiq/commit/0839fd58cd71cde2fef52dd631b52c19b25afd96))

* feat: added remaining health score related fields to the HTML report (GH-65) ([`fe90d49`](https://github.com/ossiq/ossiq/commit/fe90d499c13efc2cd1cc846fa8abd4427f42acd5))

* feat: updated frontend schema version/types and added fitness field (GH-65) ([`d7937db`](https://github.com/ossiq/ossiq/commit/d7937db38bba70f7eb0a7763e45ea6f34097e254))

* feat: expose health metrics via console UI (GH-65) ([`fdabf23`](https://github.com/ossiq/ossiq/commit/fdabf2302bd184cfc19d5322c14cefe85f65344a))

* feat: added 1.5 to the cli and integration tests (GH-65) ([`62c0003`](https://github.com/ossiq/ossiq/commit/62c000364d67aeff114ea17f4f363e17275ae984))

* feat: added CSV export version 1.5 (GH-65) ([`d3580bb`](https://github.com/ossiq/ossiq/commit/d3580bbc53f272c53244c28032761f764014082f))
Added new health score fields to the new
CSV export schema v1.5

* feat: added new 1.5 version for json schema (GH-65) ([`60f37af`](https://github.com/ossiq/ossiq/commit/60f37af9ca23c5ee151536322e4fd46709c1af06))
Added new JSON Schema 1.5 version for export to
JSON feature and wired all the health score metrics.

* feat: added new schema version for JSON export (GH-65) ([`d26267d`](https://github.com/ossiq/ossiq/commit/d26267de283a19ebf208779b5d81c24ee9ed2a4d))

* feat: integrated dependency tree packages metrics into project scan (GH-64) ([`2856174`](https://github.com/ossiq/ossiq/commit/2856174587bf45c2b579bcada3d77c9ce67d1a42))
Integrated calculation of currently implemented Health Score
metrics into ScanRecord in scan.py

* feat: Transitive dependencies aggregated counter (GH-64) ([`fadd414`](https://github.com/ossiq/ossiq/commit/fadd41476a5b1aa16e1bf0dc8bc67410e5848e19))
Aggregation graph walker to collect transitive
dependencies counts.

* feat: added impact, incident probability and expected exposure (GH-61) ([`c0b7fa2`](https://github.com/ossiq/ossiq/commit/c0b7fa2605efa77d911f1b4dfb339c18b5b9da5d))
Added few more components to the Health Score as well as
new input information in PackageVersion related to
pre/post install scripts execution or implicit dependencies
requires to build on the target machine (node gyp).

* feat: added P_vuln computation function and model fields (GH-100) ([`8f898bc`](https://github.com/ossiq/ossiq/commit/8f898bc8eef18ca6893e53f8dc9e2b8ac9eb3940))
Compute the probability that a known vulnerability gets
exploited against the installed package over
a 365-day horizon, from EPSS and the Exposure Window
Note, that Reachability analysis doesn't exist in this repo yet.

* feat: Added P_supplychain to quantify unvetted dependency risk (GH-101) ([`5530eac`](https://github.com/ossiq/ossiq/commit/5530eacbbc652426927a621982b870f1ee4ab42f))
First iteration of supplychain probability to quantify unvetted
depenency risks independently from the known CVEs.

* feat: added gate decision to provide useful explanation to the user (GH-102) ([`a78e3a8`](https://github.com/ossiq/ossiq/commit/a78e3a8fb064031d75b8c7d9c970ad4ba749ab41))
Added special function get_gate_decision to explicitly
provide state (block/pass/quarantine) of the gate and
comprehensive message to the end user about why specific
version is gated.

* feat: integrated exposure_window_days into ScanRecord (GH-99) ([`ebd8ab0`](https://github.com/ossiq/ossiq/commit/ebd8ab02f6aab246d58e21ad1689d39beb48a2d7))
Added computation of exposure window to the ScanRecord,
but without actual exposure via UI or export interfaces.

* feat: aded computed exposure window estimate (GH-99) ([`4a477a0`](https://github.com/ossiq/ossiq/commit/4a477a0c69b139f569150cc14be7b830f8e9e1f0))
Added estimated number of days needed to
remediate a dependency based on a specific
range for an ecosystem (NPM, PyPI).

* feat: added CVE details strategy and EPSS score (GH-50) ([`5d45902`](https://github.com/ossiq/ossiq/commit/5d45902471969037542df953b915a2f827ae1adc))
Since /querybatch api from osv.dev doesn't return
CVE aliases, there was no way to map CVE to
EPSS score, hence new OSV strategy was added
to pull specific CVE, so that there's mapping
between main CVE id and its aliases. EPSS
scores are enriched and passed in scan, but
not used anywhere just yet.
Additionally, refactored Batch to allow
hand off queue control to a particular
strategy, so that pagination could be
handled properly. Fixed crafty pagination
in OSV /querybatch strategy.

* feat: added EPSS scores enrichment for CVE initial implementation (GH-50) ([`0936fdd`](https://github.com/ossiq/ossiq/commit/0936fdd334767af98c4f24dee7cda88153cefe54))
Added EPSS enrichment data and some additional
logic around fix version selection.

* feat: wired epss scores to the ProjectSources (GH-50) ([`cfaf3e0`](https://github.com/ossiq/ossiq/commit/cfaf3e034d023a03123e278d1a84c2f6f6f67186))
Wired EPSS score API client next to cve_database
in ProjectSources.

* feat: added EPSS score API adapter and client (GH-50) ([`9a450c7`](https://github.com/ossiq/ossiq/commit/9a450c792f2d0a5c54476933da405fa1986d5543))
Added first.org's EPSS API client and API adapter
to pull epsss score from the api.first.org
(see more on https://www.first.org/epss/ )


### Fix

* fix(release): base the changelog on the current version's tag ([`f4cf449`](https://github.com/ossiq/ossiq/commit/f4cf4498dbbe4f4a0b1fcb2452c6ad8ed7a779cf))
A stray v1.0.0 tag outranked v0.1.10, so the changelog reached back
to March and the release body exceeded GitHub's size limit. Add
--since-tag, name the rejected field on a failed release, and
require the token before anything is tagged.

* fix(ci): build macOS binaries on hosted runners that still exist (GH-122) ([`75b1944`](https://github.com/ossiq/ossiq/commit/75b1944f1bbe0fa7bc9dd314594fe65a9484bf38))
macos-13 is retired and macos-14 deprecated, so darwin-x64 queued
forever; both targets move to macos-15 and macos-15-intel. The
Package step also picks bsdtar's --uid/--gid over GNU's
--owner/--group, which bsdtar rejects.

* fix(packaging): track the pyinstaller spec file (GH-122) ([`149c32a`](https://github.com/ossiq/ossiq/commit/149c32a53cbef805c10dc93c9aead25edcd953fb))
The blanket *.spec rule in .gitignore kept ossiq.spec out of the
repo, so every binaries.yml build failed with the spec not found.
An exception for this one hand-written file keeps generated specs
ignored.

* fix(release): strip non-distribution files in testpypi rehearsal (GH-122) ([`0468095`](https://github.com/ossiq/ossiq/commit/0468095fd982cc456eb53f4620760ffa86b40566))
Mirrors the rm -f SHA256SUMS/sbom step the real publish job already
does; pypa/gh-action-pypi-publish rejects them as an unknown
distribution format.

* fix(tests): key MaintenanceState posterior fixtures by .value (GH-122) ([`556a327`](https://github.com/ossiq/ossiq/commit/556a327018ef7bc8352cbeb27345bafec978fe75))
make_maintenance built its posterior dict from StrEnum members directly, but
MaintenanceAssessment.posterior is typed dict[str, float] and dict key types
are invariant, so ty flagged every call site. Keys are now s.value.

* fix(install): write skill files as UTF-8 (GH-143) ([`587fd1e`](https://github.com/ossiq/ossiq/commit/587fd1eb39d9d1f604dbbd147222421229f8feef))
install skills reads and writes SKILL.md, mcp.json and the Copilot
instructions as UTF-8 rather than the locale encoding, so Windows no
longer fails on the skill's non-cp1252 characters. The install tests
read the files back as UTF-8, and test_install.py moves to LF line
endings as .gitattributes requires.

* fix(agent): judge fixes by advisory ranges, add fixed_in (GH-143) ([`1785075`](https://github.com/ossiq/ossiq/commit/1785075210a8062c9582ef0382bf4ca03e6143c0))
recommendation_clears_cves and the update-context verdict use
cve_affects_version, so a target inside an npm advisory range is no
longer called a fix. Each CVE in the agent payload lists fixed_in,
the releases that close it.

* fix(strategy): step over releases inside an advisory range (GH-143) ([`162fe72`](https://github.com/ossiq/ossiq/commit/162fe727478bdfc65b11ab3515495179c3823c41))
The candidate ladder flags a release as carrying a qualifying CVE
when cve_affects_version says so. Under the security tier an npm
package no longer moves to the nearest release that is still inside
its advisory's range.

* fix(solver): judge CVE exposure by advisory ranges (GH-143) ([`613d379`](https://github.com/ossiq/ossiq/commit/613d379ca91fd5be9fac6d7722a8b2ae3ae96f85))
cve_affects_version checks a release against a CVE's enumerated
versions and its ranges, and counts an unparseable version or bound
as affected. The transitive solve forbids candidates by that check
instead of by enumerated versions alone, which never forbade an npm
release.

* fix(osv): read advisory ranges, match only the queried package (GH-143) ([`55233ad`](https://github.com/ossiq/ossiq/commit/55233adeb64e7c5cdd96998b475968788f4c4f6f))
parse_cve_response keeps an advisory's SEMVER and ECOSYSTEM ranges
as CVE.affected_ranges, pairing each introduced event with the next
fixed or last_affected. Versions, ranges and fixes now come only
from the affected entries for the queried package in its own
ecosystem, with PyPI names compared after normalisation. npm
advisories enumerate no versions, so the ranges are the only record
of what they affect.

* fix(agent): judge update-context targets, align next_action with to (GH-143) ([`5ad345e`](https://github.com/ossiq/ossiq/commit/5ad345e05ff2557dded38a20e971a63f6d537f5c))
update_context returns a comparison against the recommendation, so a
deprecated older target no longer reads as approval. Check for the
Fix now fires only when the recommendation does not clear the CVE,
triage is exposed as dependency_health with a question hint, and CVE
entries carry their EPSS score.

* fix(triage): name EPSS-suppressed CVEs in the retain reason (GH-143) ([`f717b4c`](https://github.com/ossiq/ossiq/commit/f717b4c2528f5eef4357db62819bab7145416134))
A retain verdict with CVEs scored below the EPSS noise floor now
says how many, instead of claiming there is no exploit signal.

* fix(scan): keep cutoff latest_version stable; pass stated runtime (GH-143) ([`b72d697`](https://github.com/ossiq/ossiq/commit/b72d6979cef52fbdb196db66f0ec408936961b4f))
apply_cutoff_date skips pre-releases unless they are allowed for the
package, so --cutoff-date no longer reports a pre-release as
latest_version. The scan passes the stated runtime and the project's
ESM flag to the record builders, and reports the runtime pin
mismatch on ScanResult.

* fix(strategy): keep CommonJS projects on their module line (GH-143) ([`eefcb9a`](https://github.com/ossiq/ossiq/commit/eefcb9ac11e95d883d07122d21b44b4da3e0967c))
A per-release module_system_gate keeps ESM-only releases away from
CommonJS projects unless the tier is latest/cutting-edge and Node
supports require(esm); a CVE or end-of-life motive with no clean fix
left still crosses, flagged. breaking_change no longer depends on
the runtime, unpublished releases no longer unflag an ESM-only
major, and records gain latest_preserving_module_system and
module_system_note.

* fix(osv): fall back to details when an advisory has no summary (GH-143) ([`4e34e64`](https://github.com/ossiq/ossiq/commit/4e34e6412dd4a532f3f019dfd454677c06ef16d5))
PYSEC records carry their text in details only, which left CVE
summaries empty. Use the first line of details, capped at 200
characters.

* fix(N3): Node's require(esm) support was detected but never consulted for ESM-only breaking-change decisions ([`22b77df`](https://github.com/ossiq/ossiq/commit/22b77df915de780ad77e3c45df7e1bf96f8ab613))
Confirmed by directly reproducing the reported scenario before writing any fix:
compute_latest_compatible_major on a uuid-shaped release history (installed on a
CJS major, every release in the next major ESM-only) stayed stuck at the installed
version regardless of the consuming project's actual Node version. With Node
22.12+ (Node's own release notes: https://nodejs.org/en/blog/release/v22.12.0,
backported to the 20.x LTS line at 20.19.0), require() can load a synchronous ES
module directly - so ESM-only is not automatically a break for a CommonJS
consumer on a sufficiently new runtime, which the code had no way to know.
Root cause: EngineContext already detects the real Node version (via
adapters.runtime_environment) and is threaded through scan.py, strategy.py,
recommendations.py and agent.py for an existing, unrelated check
(engine_mismatch_gate's engines.node floor). service/project/breaking_changes.py -
the module that actually decides whether an ESM-only major counts as breaking -
never imported or referenced it at all, so a Node version detection that already
existed simply never reached the one decision it was most relevant to.
Fix:
- breaking_changes.py: new node_supports_require_esm(), and breaking_majors now
  takes an optional node_version and skips flagging an ESM-only major when the
  detected/declared Node floor supports require(esm). Necessary, not sufficient:
  this cannot rule out the target's ESM build using top-level `await`, which would
  still fail under require() regardless of Node version, and no static
  package.json field records that - documented directly in the docstring as a
  real, irreducible gap rather than silently ignored.
- Threaded node_version through all 5 call sites: records.py (scan_record's core
  ladder computation - the one that actually determines what gets recommended),
  target_facts.py and agent.py's build_update_context (already received
  engine_context, just weren't passing it through), and strategy.py's candidate
  selection.
- Caught and fixed an ordering bug introduced while threading this through
  scan.py: one build_records call (building transitive records) ran before
  engine_context was computed, which would have been a NameError. Fixed by moving
  detect_engine_context() earlier in scan() - safe since it has no dependency on
  build_records' output (confirmed: it only reads project_info, project_path, and
  probe_runtime).
Verified directly: compute_latest_compatible_major on the uuid-shaped scenario
with node_version=None stays at the installed version (matching the pre-fix,
reported-wrong behavior); with node_version="22.22.2" it correctly reaches the
newest release, matching what was reported as the correct pre-regression result.
Scope note: the chalk-specific sub-claim in the original report ("dates chalk's
ESM switch to 6.0.0, actually 5.0.0") is not addressed here - direct testing with
realistic synthetic release data could not reproduce it (both majors were
correctly flagged independently), and I don't have live npm access from this
environment to rule out a real-data-specific issue. This fix addresses the
Node-awareness gap only, which is independently confirmed and does not depend on
how the chalk question resolves.
Tests: tests/service/test_breaking_changes.py - node_supports_require_esm's
version-threshold boundaries (22.12.0, 20.19.0, 21.x conservatively unsupported,
unparseable/None input), breaking_majors' new node-aware flagging (including that
it is npm-only and stays conservative when node_version is unknown, matching the
pre-fix default), the uuid-shaped regression through
compute_latest_compatible_major end to end, and module_system_label's note
suppression on modern vs. old Node. Confirmed these tests actually catch the
regression: temporarily hardcoded node_covers_require_esm to False (simulating
the pre-fix behavior while keeping the module's public API intact) and reran -
exactly the 3 tests that depend on the fix working failed, including the uuid
regression test showing the literal pre-fix result ('9.0.1' instead of
'14.0.2'); the 5 tests asserting old-Node/unknown-Node/PyPI behavior correctly
still passed, since those paths were never touched by the fix. Full suite: 2109
passed, 1 skipped, zero regressions.
Ref: N3 (review findings).

* fix(N2): CVSS vector strings were never parsed, so every CVE severity fell back to MEDIUM ([`f0f0955`](https://github.com/ossiq/ossiq/commit/f0f095559fbe7a6c3bec98d0466c2d5f98975ad0))
Confirmed by direct reproduction before writing any fix: a real CVSS 9.8 CRITICAL
vector string through the unmodified map_cve_severity returned MEDIUM. A bare
numeric string worked fine (float("9.8") -> 9.8), which is why this went
unnoticed - it only breaks on the input shape OSV actually sends.
Root cause: OSV's severity[].score field is a bare number for some severity
types, but for CVSS_V3/CVSS_V4 - the type essentially all real CVE data uses,
since that's what GHSA-sourced advisories carry - it's a full CVSS vector string
("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"). The numeric score is never
present in the vector itself; it has to be *computed* from the vector via the
CVSS formula. map_cve_severity called float() directly on it, caught the
resulting ValueError, and silently dropped the entry - so scores ended up empty
and every CVE fell back to the hardcoded MEDIUM default, regardless of actual
severity. The existing test suite's only severity test used bare Python floats
(`{"score": 9.5}`), which is not the shape OSV sends and never exercised this
path at all.
Fix: new module adapters/cvss.py implements the CVSS v3.0/v3.1 base score
formula (FIRST's spec, section 7.1/7.4) and the CVSS v2.0 formula (the v2 guide,
section 3.2.1) directly - no third-party CVSS library is a project dependency,
and adding one felt like a bigger, separate decision than this fix warranted.
map_cve_severity now tries float() first (for whatever severity types genuinely
do send a bare number), then falls through to the new parser for anything that
looks like a CVSS vector. CVSS v4.0 is deliberately not implemented: v4.0
scoring is a MacroVector/lookup-table system, materially more complex than v2/v3's
closed-form formulas, and adoption in OSV data is still rare - a v4.0 vector
returns None and falls back to MEDIUM, the same honest "couldn't determine"
result an unparseable vector already produced before this fix, not a silently
wrong number.
Correctness: verified against real, checkable reference values before wiring
anything in - not invented test data. CVE-2021-44228 (Log4Shell) scores exactly
10.0, matching its actual published CVSS v3.1 base score and exercising the
formula's more error-prone scope-changed branch (the 7.52/3.25/^15 term). The
CVSS v2 guide's own two worked examples (10.0 and 7.8) both match exactly. One
test value (1.8, for a low-severity local vector) had no real published source
to check against - I hand-derived it from the spec formula by hand and confirmed
the parser's output matches that derivation; the test docstring shows the work
rather than asserting an unverified number silently.
Tests: tests/adapters/test_cvss.py (new) - the parser in isolation, all of the
above reference vectors plus edge cases (missing/unrecognised metrics, v4.0,
garbage input, leading/trailing whitespace). tests/adapters/test_api_osv.py -
extended the existing (unrealistic, bare-float) severity test with a parallel
one using real CVSS vector strings, a v4.0-fallback case, and a case mixing a
CVSS vector with a bare-numeric entry from a different severity type to confirm
the max-across-both-parsing-paths logic. Confirmed these new tests actually
catch the regression: reverted just the api_osv.py change and reran - 4 of 5
vector-string cases failed loudly (the 5th "passed" only by coincidence, since
MEDIUM is the broken fallback value itself). Full suite: 2094 passed, 1 skipped,
zero regressions.

* fix: maintenance verdicts reached agents with no indication they were based on partial data ([`9bdb975`](https://github.com/ossiq/ossiq/commit/9bdb975c482414e013d5e6e35b52637b339e2f3b))
Confirmed by direct code reading: risk/maintenance.py's assess_maintenance only
returns None when *zero* observations are present - one weak signal out of
however many possible is enough to produce a full posterior and confidently pick
a state. That is arguably correct model behaviour (see below for why I did not
change it), but the resulting MaintenanceAssessment carried nothing to say so:
a package assessed from one signal and a package assessed from a full set
produced identically-shaped output.
Considered and rejected: adding a raw "N of 5 observations present" count
directly to assess_maintenance. gated_observations (risk/maintenance.py)
deliberately collapses the observation set for reasons that have nothing to do
with missing data - a strong deprecation marker intentionally drops every other
signal because it is treated as near-deterministic, and flow_trend/release_age
are dropped on a freshly-pushed repo to avoid double-counting the same fact. A
bare observation count would make those *correctly* confident verdicts look
artificially low-coverage, which is a worse kind of dishonesty than the one this
is trying to fix.
Used what already existed and was already correct instead: SignalCoverage
(domain/common.py) specifically measures whether the underlying repo data could
be fetched at all (FULL / NO_REPOSITORY / UNSUPPORTED_HOST /
REPOSITORY_UNAVAILABLE / ACTIVITY_UNAVAILABLE), independent of the model's own
gating logic. It was already being computed correctly on every record - but
consulted only by the console renderer's separate aggregate "N unassessed"
count (status/console.py), never inside the maintenance computation, and never
exposed to an agent reading one record over MCP or --format agent at all.
Fix: service/agent.py's triage_summary now adds `maintenance_signal_coverage`
whenever a maintenance verdict is present and record.signal_coverage is not
FULL. Applied uniformly regardless of which state was assessed - a "maintained"
verdict from partial data gets the same transparency as an "abandoned" one, not
just the alarming ones. Omitted (not `false`/"full") when coverage is complete,
matching the sparse-field convention already used for suppressed_cves and
cve_data_unavailable elsewhere in this same function.
Tests: tests/service/test_agent_decision.py - the reported scenario (a strong
verdict from degraded data reaches the agent JSON with the coverage gap
attached), the field is correctly omitted when coverage is full, and a healthy
"maintained" state still surfaces a coverage gap when one exists. Confirmed
these tests catch the regression: reverted just the new conditional block and
reran - exactly the 2 tests checking the field's presence failed with a
KeyError; the "omitted when full" test correctly still passed, since asserting
absence is trivially true when the field never exists at all. Full suite: 2129
passed, 1 skipped, zero regressions.
Ref: review findings, "maintenance verdicts at low data coverage".

* fix(N1): triage claimed "no exploit signal" when CVE data was unreachable, not just genuinely clean ([`dbe042a`](https://github.com/ossiq/ossiq/commit/dbe042a26c0abf567483e5cc7879b638ad587cd4))
Confirmed by direct code tracing before writing any fix: risk/triage.py's
triage(cves, unstable) takes `unstable: bool | None` with careful, explicitly
documented handling - "Unknown is not unstable: such a package keeps its
exploit-driven action and is never marked for refactoring on absent evidence."
There was no equivalent on the CVE side: an empty `cves` list read identically
whether OSV was reachable and genuinely found nothing, or was firewalled and
found nothing because it was never asked. Traced the only call site
(service/project/stability.py's populate_stability: `triage(record.cve,
unstable)`) and confirmed it has zero access to data_completeness - the B4
infrastructure that already tracks exactly this (DataCompleteness.status_for
(ScanStep.VULNERABILITIES)) existed and was simply never consulted here.
Fix: triage() takes a new `cve_data_unavailable: bool = False`, mirroring
`unstable`'s None handling as directly as the two concepts allow. Scoped
carefully, not a blanket disclaimer: only the final fallback branch (no exploit
evidence, no instability - what used to unconditionally say "No significant
exploit or stability signal") changes its wording; a package that genuinely
scored above the exploit threshold still gets evict/patch exactly as before; a
scan-level "partial" status does not mean *this* package's own chunk failed, so
real evidence found for it is never overridden. The new
TriageResult.cve_data_unavailable field is always set regardless of which branch
fired, so a consumer does not have to parse reason text to find this out.
Threaded from where the signal already existed: scan.py reads
prefetched.data_completeness.status_for(ScanStep.VULNERABILITIES) (unchanged,
already computed earlier in the pipeline) and passes it into
populate_stability's new cve_data_unavailable parameter, which forwards it to
every triage() call. service/agent.py's triage_summary (which feeds both
--format agent and both MCP tools) now surfaces the field too, so this is
visible to an agent as a discrete boolean, not just a change to a sentence a
human reads in a console table.
Tests: tests/risk/test_triage.py - the report's own scenario (empty cves from a
degraded fetch), that the default preserves the exact old wording unchanged, that
the field is set regardless of which action fired, and that real per-package
evidence is never overridden by a scan-level partial status. tests/service/
test_stability.py - the same forwarding through populate_stability into every
record's triage. tests/service/test_agent_decision.py - the field actually
reaches the agent/MCP JSON output, and is omitted (not `false`) when nothing was
degraded, matching the existing sparse-field convention for suppressed_cves/
deprecation_signals. Confirmed these tests catch the regression: temporarily
reverted just the reason-text branch to the old unconditional string and reran -
exactly the 2 tests checking that specific wording failed, showing the literal
old misleading message even with cve_data_unavailable=True; the other 6 (field
presence, default, action-independence) correctly still passed, since they don't
depend on that one branch. Full suite: 2117 passed, 1 skipped, zero regressions.
Ref: N1 (review findings).

* fix: latest_version showed a prerelease whenever it was the most recent upload, even without --allow-prerelease ([`1e9277e`](https://github.com/ossiq/ossiq/commit/1e9277eb5bc97a78420994fb6021f5ef765096cb))
Confirmed by direct code reading: PyPI's `info.version` field is simply the
maintainer's most recent upload - it applies no stability filtering of its own.
_map_raw_to_package used it directly as Package.latest_version, so a package
whose newest upload happened to be a beta (e.g. pydantic 2.14.0b2) reported that
as "latest" unconditionally - something `pip install pydantic` without --pre
would never resolve to.
The existing update_latest_versions_for_prerelease (prefetch.py) looked at first
like it should have caught this, but it does the opposite of what's needed here:
it *skips* every package unless --allow-prerelease / --allow-prerelease-packages
is set, so it only ever widens latest_version to include prereleases when opted
in - it never had a path to *exclude* one from the default, unopted-in case.
There was no mechanism anywhere that corrected the raw PyPI value back to the
newest stable release.
Fix: new _latest_stable_version(info_version, releases) on
PackageRegistryApiPypi. When info.version parses as a prerelease, falls back to
the newest non-prerelease version among `releases` - the same raw JSON payload
already fetched, no extra request - matching what an actual install would pick.
Returns info_version unchanged when it's already stable, unparseable, or when
the package genuinely has no stable release at all yet (showing the prerelease
is more informative than nothing in that case). This only corrects the default
value; update_latest_versions_for_prerelease needs no change and continues to
widen it back to the true overall newest exactly as before when prereleases are
explicitly opted into.
Tests: tests/adapters/test_api_pypi.py - TestLatestStableVersion (7 cases: the
reported pydantic-shaped scenario, already-stable is a no-op, no-stable-release-
exists, unparseable info_version, unparseable entries within releases skipped
rather than fatal, rc/alpha variants, empty releases dict), plus two end-to-end
cases through packages_info_batch itself (prerelease corrected, stable
unaffected). Confirmed these tests catch the regression: reverted the fix and
reran - 8 of 9 failed (AttributeError, the method no longer exists), the one
exception being the "already stable" case which correctly never depended on the
fix in the first place. Full suite: 2126 passed, 1 skipped, zero regressions.
Ref: review findings, "latest_version shows prereleases".

* fix(maintenance): a quiet six weeks were enough to call a package winding down (GH-127) ([`bc8ec2d`](https://github.com/ossiq/ossiq/commit/bc8ec2d28fdd1ab3ebba91e5b62aa4826ca455a8))
The `recent` push bucket was fitted on three dormant PyPI repos and leaned 0.60
to 0.18 against `maintained`, so a package that had pushed 42 days earlier and
shipped a release six weeks before that came out winding_down at P=0.92 with
every other signal neutral - and one day either side of the 30-day boundary
flipped the verdict by 87 points. The boundary moves to 45 days, `recent` and
the unfitted `flow_trend` rows are refit against the corpus, and a new
`release_age` observation reads the registry clock so a library that is
finished can be told from one that is dying. Corpus accuracy 87.3% -> 88.9%,
Brier 0.269 -> 0.264.

* fix(stability): an inbound pull-request spike read as maintainer silence (GH-127) ([`133635d`](https://github.com/ossiq/ossiq/commit/133635d3e896738a00d575c676f7475a6f129bca))
flow_ratio divides by items opened, so a burst of unsolicited PRs drove the
ratio to zero and forced `declining` on a repo whose maintainers had not slowed
down at all - bot filtering cannot catch it because the authors are human.
flow_ratios now caps each bucket's denominator at twice the median inflow and
reports buckets under three items as unmeasured instead of as a confident zero,
and a pull request counts as outflow when it closes rather than only when it
merges.

* fix(github): a null node in a partial GraphQL response crashed every scan (GH-127) ([`48bc342`](https://github.com/ossiq/ossiq/commit/48bc34276e315847f394240adb64eb62d7c5ed55))
GitHub answers a per-node INTERNAL error with HTTP 200 and a null inside
`nodes`, which reached stability's tally as None. The response is cached for the
stability TTL, so one bad node broke every scan of that project for a week.

* fix: fixed engine constraint for python (GH-127) ([`c41e241`](https://github.com/ossiq/ossiq/commit/c41e2412c730fe1978e5d79d99bcd074e138ba21))
There's difference in behavior between NPM and
Python ecosystems when it comes to an engine
constraint. In NPM ecosystem it is normal to
accept the risk of pulling newer dependency than
current node version (e.g. node 20.x installed,
and dependency constrained to node 24.x could
be installed but with a warning). For python
ecosystem it should be strictly followed:
if there's lower bound python engine, then
only compatible dependencies should be taken,
otherwise it would be rejected by the package manager.

* fix: alias support was half-done in --override and the status table ([`d7ccd49`](https://github.com/ossiq/ossiq/commit/d7ccd4901785f0aa591ef16f6ccea367a664ce47))
Two gaps left by the alias-identity commit, both the kind where one half of a
command accepts something the other half cannot handle.
--override: build_update_plan learned to accept a manifest key, but
warn_unknown_override_versions still asked the registry for a package literally
called "uuid-v11" and raised "Unable to load package". Both now resolve through
one find_override_record, which tries the manifest key before the registry name.
A registry name shared by several aliases names two separately installed copies
and can only be forced for one, so it now reports the keys it found and forces
none, instead of picking arbitrarily.
status: the plan table and the acknowledgement prompt named aliases after the
previous commit while the status table still printed the canonical name, so the
same project read as two identical `uuid` rows in one view and two distinct ones
in another. Both now go through domain.common.display_package_name — one writer,
so the two surfaces cannot drift apart again.
Also drops pnpm and yarn from the engine dispatch. Neither has an adapter, so
nothing probes them: a floor evaluated on the declared path and skipped on the
detected one is worse than an unevaluated key, which at least fails open
consistently. They pass through as satisfied until pnpm support lands, which is
one entry plus a probe.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* fix(ui): --verbose no longer swallows the degraded-data warning ([`b9df900`](https://github.com/ossiq/ossiq/commit/b9df900d00cd4792b15dac894882d85b4905aaf4))
show_scan_progress returned early for --verbose and for a missing Rich, yielding
a no-op ScanProgress. warn_about_degraded_steps was the last statement of the
Rich branch, so neither path ever reached it — and a verbose CI log is exactly
where someone would go looking for the warning that a scan ran on incomplete
data.
The early-return path now keeps a real on_step_done that records outcomes
(only the animation is dropped), and the warning moved into a finally around
the whole contextmanager, so a scan that dies partway still reports what it got.
show_warning already had a plain-stderr fallback, so the no-Rich path needed
nothing further.
Verified against a genuinely unreachable OSV host: the warning is now present
with and without --verbose, where before it appeared only without.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* fix(info): mark the ladder rung holding the recommendation, not the rung it came from ([`7003e00`](https://github.com/ossiq/ossiq/commit/7003e004e2726fd272aa8ec4d66661d3dfac4395))
RecommendationRung.LATEST means "reachable only by widening past the installed
major", not "the newest release". For uuid@^7.0.0 the pick is 11.1.1 because
build_candidates gated 12-14 behind the ESM break, and the rung is still LATEST
— so the Policy Compliance block printed "Latest 14.0.2 ← recommended" next to
"Recommended 11.1.1", naming a version the reader was not being recommended.
In Range and In Major were mismarkable the same way, since the minimal-diff
tiers pick the nearest candidate rather than the rung's top.
The rung is correct upstream: apply_update_strategy writes the version and the
rung from one Candidate. Only the renderer's assumption was wrong, so the marker
is now keyed on version equality.
When the pick matches no rung — the case that motivates the change — the ladder
alone cannot say where it landed, so the block now also names rejected_candidates,
which held exactly those releases and had no reader anywhere in info.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* fix(status): a tier withholding a package is not the declared range capping it ([`e61959a`](https://github.com/ossiq/ossiq/commit/e61959ab6ea2103b01cb02412c3ab4f6bea86d01))
scikit-learn 1.8.0 declared <2.0.0 under --update-strategy security printed
"Constrained. Check newer version" with a sub-row reading
"<2.0.0 caps this below 1.9.1" — but <2.0.0 admits 1.9.1 perfectly well. The
tier admitted no motive; the range withheld nothing. The agent payload emitted
the same false reason alongside its own, correct strategy_withheld_reason, in
the same entry.
next_action_label gains a seventh label, Withheld by strategy, returned when
strategy_selection.withheld_reason is set — the branch select_target takes for
exactly this case, and which is None when the tier admitted a motive but nothing
was reachable. The label is 20 chars, so the measured What's Next width
thresholds do not move.
The surviving "caps this below" row now also has to be true: it is drawn only
when latest_in_range is absent or equals the installed version. Across
testdata/, three fixtures still draw it and each one earns it (npm/project1's
^0.9.1 really does cap i18n below 0.15.4).
Carried to all six contract surfaces: the export schema enum (both $defs), the
generated TS union, the report legend and style map, the MCP tool description,
SKILL.md and docs/reference.md. docs/recommendations.md lands tracked here with
its §3.2 warning box — which existed only to describe this defect — replaced by
the distinction between the two labels.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* fix(plan): npm aliases collapsed onto one registry name ([`0c17110`](https://github.com/ossiq/ossiq/commit/0c1711052e2bd62f59ebffd133ebe33f12542d06))
Two npm aliases of one package (uuid-v7: "npm:uuid@^7.0.0" and uuid-v11:
"npm:uuid@>11.0.0") share a package_name, and build_update_plan subtracted the
widening and cooldown partitions by that name. Holding one alias dropped its
sibling from the plan entirely: on testdata/npm/version-constrained that removed
uuid 13.0.0 -> ESM-only 14.0.2 from both the plan table and the acknowledgement
prompt, while the agent payload still flagged it carries_known_break.
The npm writer had the same collapse one layer down and worse: apply_direct_specs
iterates manifest keys but looked entries up by package_name, so no aliased
dependency ever matched and apply silently wrote nothing for it.
UpdateEntry now carries dependency_name, with `identity` (the manifest key) as
the plan's unit of identity and `display_name` for the console. package_name
stays the registry name — the solver, OSV and the registry clients key on it.
installed_versions stays keyed on package_name too: update_impact and
--strategy-override validation both want the canonical name.
--override accepts either spelling; the agent payload carries dependency_name
when it differs, since two entries otherwise share "package" with nothing to
tell them apart.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* fix(report): read next_action instead of re-deriving it; show the ladder ([`acb482b`](https://github.com/ossiq/ossiq/commit/acb482b2a8a016b761351a5af67b30b6df7b8b27))
useReportFilters.ts::computeWhatsNext was a hand-written copy of
next_action_label with no notion of ladder rungs, so a recommendation only
reachable by widening the declared range read "Update Immediately" in the
HTML report where the CLI says "Constrained. Check newer version" — naming a
target the reader cannot apply. Two of five direct dependencies on
testdata/pypi/version-constraint. The copy is deleted; the report reads the
exported field.
The ladder itself is now visible: an "in range"/"in major" line under Latest
when the rung sits below the registry's latest, a "widen" badge on the
recommendation, and a Version Ladder block in the detail panel mirroring the
info block. Threading the fields through the tree-view copy layers turned up
recommended_version being declared on the node but never populated, so that
panel had always shown a blank recommendation; fixed here too.

* fix(ui): abbreviate What's Next on terminals too narrow for the label ([`8ae6f81`](https://github.com/ossiq/ossiq/commit/8ae6f81f7e422de8a419711938834d976e3ea912))
"Constrained. Check newer version" is 32 chars, the widest label in the set,
and wrapped the compact status table onto two lines below 110 columns (157
with --full). The renderer now shortens it to "Constrained" below those
widths; the canonical label still goes to agent JSON, MCP, the export and the
HTML report, since it is a contract there rather than a column. The --full
sub-row naming the range and what it caps is never abbreviated.
Both thresholds are measured, not guessed, and pinned by tests that render a
worst-case row at the threshold and assert nothing wraps or ellipsizes.

* fix: package-manager adapter precedence and engine-range correctness ([`11ba033`](https://github.com/ossiq/ossiq/commit/11ba033c2a67287287ed7a512c9f9a656c4b8704))
- create_package_managers() now enforces first-match-per-registry precedence
  itself (PACKAGE_MANAGERS order), instead of yielding every match and
  leaving each adapter to break ties against its siblings (api_pep621 used
  to call PackageManagerPythonUv/Pip's has_package_manager directly). A
  project with a real lockfile still gets the fuller-featured adapter, and
  two adapters matching the same registry no longer spuriously trips the
  "multiple registry types" warning.
- inspected_manifests() exposes the manifest filenames adapters actually
  probe for, so UnknownProjectPackageManager's hint can name them instead of
  sources/ keeping a separate hardcoded copy that would go stale.
- extract_min_node_version: dropped ">" from NODE_FLOOR_COMPARATORS. An
  exclusive floor like ">18.0.0" was being returned as "18.0.0", a version
  the range explicitly excludes — now falls through to None, matching
  extract_min_python_version's existing >=/~=/==-only contract.

* fix: fixes console output and updated docs (GH-127) ([`a19cd7f`](https://github.com/ossiq/ossiq/commit/a19cd7faf91d4d2361c25ced4cd468ec10631b5a))

* fix: ossiq-produced overrides separated from user overrides (GH-127) ([`732755a`](https://github.com/ossiq/ossiq/commit/732755a038299c80949d199e4759a8c28d2aba05))
To "freeze" transitive tree for NPM the "overrides" mechanism
is used. The problem is that once tree is frozen, there's
no way to know which was written by the OSS IQ and which
was intentional by the user (missing knowledge), kind of
pooling equilibrium for the next OSS IQ run. Now it is
clearly separated via metadata section.

* fix: refactor back code repository abstraction (GH-127) ([`4dfafad`](https://github.com/ossiq/ossiq/commit/4dfafada9dc9240d109cb84c945b07139c628af6))

* fix(B8): warnings/progress/settings never reach stdout; agent format carries data_completeness inline; export supports '-' for stdout (GH-127) ([`633a8bf`](https://github.com/ossiq/ossiq/commit/633a8bfd4ead61466042ff0591ac4e39cd8ec7d5))
Point 1 (all diagnostics/progress/warnings to stderr): verified first, rather than
assumed, that Python's logging module already defaults to stderr with zero explicit
configuration - proved with an isolated subprocess test. That part of the report's
evidence doesn't reproduce as literally described; logging.basicConfig (only called
under --debug) also defaults to stderr when no stream is given. The real, still-live
gap was in ui/system.py's Rich console usage: show_settings and show_scan_progress's
Live progress bar (plus its trailing print("\n")) wrote to the plain stdout-bound
`console` object, not `error_console`. Harmless today only because every command that
calls them currently writes its actual payload to a file rather than stdout - but
that was about to stop being true the moment stdout-streaming existed (see below),
and violates the report's blanket rule regardless. Fixed both, plus
show_operation_progress for the same reason. Confirmed the human-facing payload
renderers (status/plan/html console tables) construct their own separate Console()
instances and were untouched by this.
Point 3 (object repr in the rate-limit warning) was already fixed in the B4 commit
(BatchStrategy.__str__); confirmed still in place, nothing further needed here.
Point 2 (warnings belong inside machine-readable documents): found a gap not covered
by the B4 work - agent format (status --format agent, both MCP tools) never carried
data_completeness at all. The B4 warning mechanism lives inside show_scan_progress,
which agent/MCP callers bypass entirely via the silent on_step callback - so a
degraded non-vulnerability source (GitHub rate-limited but OSV fine, say) vanished
with zero signal in agent output even though the export format already surfaced it.
Added data_completeness directly to build_update_decide's output
(service/agent.py). Deliberately scoped to build_update_decide only:
build_add_decide's PackageDetailResult carries no scan-level completeness at all,
which would need separate plumbing through build_installed_detail/
fetch_prospective_detail - noted as a follow-up rather than expanding scope here.
Related minor issue: export -o - now streams to stdout instead of attempting to
create a file literally named "-". Only safe to add after the point-1 fix, since
command_export unconditionally calls show_settings and show_scan_progress before
the renderer runs.
Also checked commands/plan.py and commands/html.py for the same risk class: neither
has a machine-readable stdout mode (plan is always UserInterfaceType.CONSOLE, html
always writes a file), so neither was in scope.
Tests: tests/commands/test_export.py (new) runs the real command_export function end
to end - scan/sources mocked, show_settings/show_scan_progress/the renderer all
real - with destination="-", in both verbose and non-verbose mode (they exercise
different diagnostic code paths), and with a degraded data source in play, asserting
captured stdout parses as exactly one JSON document. tests/ui/renderers/export/
test_json.py: two tests for the "-" destination. tests/service/test_agent_decision.py:
two tests for data_completeness in the agent format (clean and degraded). Updated two
existing ui/test_system.py mocks (console -> error_console) to match the redirect.
Full suite: 1506 passed, 1 skipped, zero regressions.
test_export.py's make_options had the same untyped-dict-unpacking issue
as test_status.py's fix on the previous branch in this stack - build via
dataclasses.replace on a real CommandExportOptions instance instead.

* fix(B7): agent format no longer omits direct dependencies with nothing to report ([`31caffa`](https://github.com/ossiq/ossiq/commit/31caffa744b0a09db10f605cd9a04c00a7b13eff))
Verified first that the report's literal reproduction (6 pinned deps, all outdated,
only pydantic had a CVE -> only pydantic listed) no longer reproduces on this branch:
build_update_entry's actionable gate already included diff_index in BEHIND_DIFFS,
which fires independent of solver/ladder state, so all 6 already appeared before this
commit. The codebase moved on from the report's literal evidence here the same way
it had for B1's "verdict": "block" schema and B3's old terminology - this report was
written against an earlier state of the tool.
The report's correct-behaviour text asks for something the diff_index check alone
doesn't cover, though: "every direct dependency... regardless of whether the solver
proposes a change... an agent cannot distinguish 'this package is fine' from 'this
package was not analysed'." A genuinely fine package - not outdated, no CVE, actively
maintained - still cleared none of build_update_entry's actionability checks and was
omitted outright. That ambiguity is exactly what this fixes.
- service/agent.py: build_update_entry now always returns an entry (dropped the
  `| None` return type). A non-actionable package gets an explicit minimal entry
  (next_action="no action needed", to==from, empty reasons/cves) instead of being
  dropped. build_update_decide no longer filters for None.
- Every entry - actionable or not - now also carries latest_version (the absolute
  newest, previously only implicit via "to" or the ladder fields and not always equal
  to either, e.g. a package pinned behind an API break where latest_in_major and
  latest_version differ). The report explicitly lists "latest overall" among the
  fields every entry should carry; it was missing before this commit regardless of
  the omission bug.
- agent_next_action is not called for the no-action path: it defaults label=None to
  UPDATE_IMMEDIATELY, which is correct for its existing (actionable-only) callers but
  would have mislabeled a genuinely fine package - that branch was never exercised
  before since build_update_entry returned None first. Setting next_action directly
  for the no-action case avoids the mismatch without touching agent_next_action.
Tests: updated the one existing test that asserted the old omission behaviour
(test_update_no_action_when_nothing_actionable) to assert the new explicit entry
instead. Added the report's own 6-package scenario verbatim as a regression test,
plus a focused test that a fine package alongside an outdated one gets its own
explicit no-action entry rather than being silently dropped from the list. Full
suite: 1500 passed, 1 skipped, zero regressions.
Ref: ossiq-defect-report.md, B7.

* fix(B4): explicit per-source data completeness, ported onto #128's ladder branch (GH-127) ([`1780211`](https://github.com/ossiq/ossiq/commit/1780211fe80f6a2732564395ccf99997e75b6035))
All five points from the defect report's B4 correct-behaviour list, ported from the
original independent B4 work onto this branch's version-ladder implementation.
Genuinely independent concern from the ladder work here - #128 doesn't touch any of
clients/batch.py, adapters/api_osv.py, adapters/api_github.py, ui/system.py,
commands/status.py, or mcp/server.py, so most of this ports as a clean copy. The
handful of files both branches touch (domain/common.py, service/project/models.py,
service/project/scan.py, ui/renderers/export/models.py + schema) are merged by hand
below, keeping both sets of additions.
Root cause (point 1/5): BatchClient.run_batch already tracked chunks_ok/chunks_failed
internally but only ever logged them at debug level - a caller had no way to tell
"checked, found nothing" apart from "couldn't check at all." Combined with scan.py's
step() progress markers firing before each fetch even starts (purely positional, not
a success signal), this produced the report's headline bug: a green checkmark for a
step that silently failed end to end.
- clients/batch.py: BatchRunSummary classifies a run as ok/partial/unreachable/
  rate_limited (domain.common.DataSourceStatus, added here alongside this branch's
  own RecommendationRung enum). BatchClient.last_summary holds it after every
  run_batch() call. BatchStrategy.__str__ fixes the rate-limit warning leaking a raw
  object repr (point 5/5).
- adapters/api_osv.py, adapters/api_github.py: CveApiOsv and
  SourceCodeProviderApiGithub expose self.last_summary. GitHub's 4 batch methods
  previously each opened a throwaway BatchClient with no way for a caller to inspect
  it afterward; prefetch.py's corresponding functions now take an already-constructed
  provider instead of `sources`, so one provider (and one session) is shared across
  all 4 fetches per scan.
- domain/common.py: DataCompleteness, a per-step status map with .overall (worst-of)
  and .degraded_steps. Threaded onto PrefetchedData and ScanResult alongside this
  branch's existing ladder fields on the same two dataclasses.
- service/project/scan.py: prefetch_scan_data reads provider.last_summary and
  sources.cve_database.last_summary right after each fetch. scan()'s step() wrapper
  and the on_step callback contract both broadened to optionally carry a completion
  status; this function turned out to be untouched by #128, so the port applied
  cleanly.
- ui/system.py: the CLI checkmark rendering (point 2/5) - the actual headline bug.
  render_scan_steps (extracted from an inline closure so it's directly testable)
  looks up each completed step's recorded status and picks a distinct icon/color/
  suffix per DataSourceStatus; ok stays a plain green checkmark, partial/unreachable/
  rate_limited never do. A summary warning lists any degraded steps by name after the
  progress bar finishes.
- ui/renderers/export/models.py + v1.5 schema: DataCompletenessExport in
  ExportMetadata (point 3/5), alongside this branch's own ladder export fields
  (latest_in_range/latest_in_major/recommended_from_rung) on PackageMetrics.
- commands/status.py, cli.py: --allow-partial flag (point 4/5). command_status checks
  data_completeness.status_for("vulnerabilities") after the scan and, by default,
  refuses to render at all - fails closed rather than ever producing what looks like
  a clean report. Deliberately not gated behind --security: CVE data is fetched for
  every status run regardless of that flag, so gating the exit code behind it would
  mean the identical degraded-OSV scenario exits 0 or 1 depending on an unrelated
  flag.
Bug caught while porting (found and already fixed once during the original B4 work,
reintroduced here purely by the porting process - a useful confirmation of how easy
this class of bug is to reintroduce during a merge): commands/info.py's agent-format
on_step callback still had the old one-argument lambda signature
(`on_step=lambda _: None`). Since scan.py's step() wrapper now always calls on_step
with two positional arguments once completeness-reporting fires, this would have
crashed `ossiq info --format agent` on every real invocation. Fixed the same way as
mcp/server.py's noop_step was fixed the first time around
(`lambda _key, _status=None: None`).
Note: apply_ladder_fallback's own latest_in_range computation (service/project/
ladder.py, this branch) calls version_satisfies_constraint - the same function the
companion B3 commit (bbde7a5) fixes. That commit lands first in this branch's
history for exactly that reason: an npm exact pin's latest_in_range was wrong before
it, independent of anything in this commit.
Tests: ported clients/test_batch.py, adapters/test_api_{osv,github}.py,
service/test_prefetch.py, ui/test_system.py, commands/test_status.py,
test_mcp_server.py wholesale (zero overlap with this branch's existing tests). Added
two data_completeness cases to this branch's existing (and much larger)
ui/renderers/export/test_json.py rather than reconciling the whole file. Full
combined suite - both this branch's original 1338 tests and everything from the
original independent B1-B4 work - passes together: 1497 passed, 1 skipped, zero
failures, zero regressions in either direction.
Rebase fixups after landing on the corrected PR128 trunk (which now
includes the update-strategy selector, TODO #2):
- scan.py: step() is typed Callable[[str, DataSourceStatus | None], None],
  which requires exactly two positional args - several call sites still
  called it with one, a latent type error unrelated to this rebase.
- test_status.py: CommandStatusOptions is now typed with UpdateStrategy /
  StrategyPlan fields rather than plain strings; build options via
  dataclasses.replace on a real instance instead of an untyped dict, and
  drop the now-removed security_only kwarg.
- test_cross_ecosystem_parity.py: apply_ladder_fallback was deleted when
  the strategy selector replaced it - ported the test onto
  apply_update_strategy under the STANDARD tier.
- ruff format reformatting picked up along the way.

* fix(B3): npm bare-version exact pins were silently widened to caret ranges ([`9b59a5f`](https://github.com/ossiq/ossiq/commit/9b59a5f7f3226d7303c56f255335d467ab013f09))
Ported onto #128's version-ladder branch: this bug is independent of, and was not
fixed by, the ladder work here. compute_version_ladder's latest_in_range calls the
same version_satisfies_constraint this fixes, so the ladder inherited the bug too -
confirmed directly: before this commit, compute_version_ladder(installed="4.17.1",
constraint="4.17.1") returned latest_in_range="4.22.2" instead of the actual pin.
Root cause: npm_version_satisfies_range() caret-expanded *any* bare numeric version
string, including full X.Y.Z versions like '4.17.1' - the normal way npm writes an
exact pin (npm install --save-exact). Per the node-semver spec ('no operator
specified = equality assumed') and confirmed against univers's own unmodified
behavior, only *partial* bare versions ('14', '14.2') are supposed to expand into a
range; a full bare version should mean exact equality. The old blanket regex meant a
declared exact pin such as "express": "4.17.1" was solved against effectively as
"^4.17.1" (anything below 5.0.0) - so npm's solver looked like it could move past a
pin that PyPI's "==4.17.1" correctly refused to cross.
Narrowed the caret-expansion regex to partial bare versions only
(solver/version_matchers.py: BARE_VERSION_RE -> PARTIAL_BARE_VERSION_RE). Verified
zero regressions: this branch's full test suite (1338 tests, including its own new
test_version_ladder.py) passes unchanged before and after - their own tests never
covered a bare/exact npm pin either (only caret ranges and alias specs), so this
gap existed independently on both sides until checked for directly.
Tests: ported test_cross_ecosystem_parity.py onto this branch's actual module
structure (service.project.ladder.compute_version_ladder,
service.project.recommendations.apply_ladder_fallback) - runs the real parser, real
solver, and real ladder end to end for both PyPI and npm on structurally equivalent
exact-pin scenarios. Confirmed the test actually catches the regression by reverting
the fix and rerunning: only the npm case fails, exactly as expected.
Ref: ossiq-defect-report.md, B3.

* fix: standard tier no longer strands drift-only packages with no target (GH-127) ([`3ef5ae0`](https://github.com/ossiq/ossiq/commit/3ef5ae06976d5b114143c4e8fd2c0d7aa73b7e07))
MAX_REACH[STANDARD] caps reach at IN_RANGE, and DRIFT isn't an escalating
motive, so a package held back only by version drift (an exact pin broken
by an API-incompatible major, e.g. pydantic==1.10.13) had no candidates
within reach at the default tier and select_target returned no target at
all. That's the exact TODO #1 scenario (0% vs 90% benchmark) the version
ladder exists to fix, reintroduced by the strategy selector replacing
apply_ladder_fallback.
Freshness tiers (standard/latest/cutting-edge) now widen one rung at a
time when drift alone leaves nothing in reach, same ascending walk
apply_ladder_fallback used, so a same-major patch is still preferred over
jumping straight to a breaking major when both exist. Minimal-diff tiers
(security/deprecation) are unaffected - drift alone was never their
motive to move.

* fix: fixed a undetermined behavior for pinned versions (GH-127) ([`0ac547e`](https://github.com/ossiq/ossiq/commit/0ac547ee6617a2794f9aced2c124314df6825ee4))
A project pinning `pydantic==1.10.13` gets `latest_version: 2.13.5`,
`recommended_version: None`. With correct refusal of the migration to 2.x,
OSS IQ left user with nowhere to go, so the dependency is never touched.
However, there is pydantic version `1.10.26` with a single PyPI query.
The fix is done through introduction of the versions "ladder" to clearly
determine latest version within a major release, so that recommendation
could be deduced from the ladder rather than just from the pure
solver output.

* fix: fixed encodings for windows, build without NPM and OSS IQ quality gate (GH-122) ([`9a84e11`](https://github.com/ossiq/ossiq/commit/9a84e11542f2979c7f62d8223f337cee14fbb46b))

* fix: fixed peerDependency issue for plan->apply sequence (GH-100) ([`2e03af2`](https://github.com/ossiq/ossiq/commit/2e03af267b9b8e7a412cfa2628746c402510df23))
During update of the dependencies, there was an issue
with the frontend caused by peerDependency settings
of transitive package and typescript.

* fix: fixed typos and small mistake (GH-50) ([`17daa81`](https://github.com/ossiq/ossiq/commit/17daa817c076c99c13c71ac757f85b071604726e))


### Refactor

* refactor(ui): render CompatibilityFacts fields; export schema mixins ([`97f3a1b`](https://github.com/ossiq/ossiq/commit/97f3a1b1c75b989e2cd98ac0ef994e2a9cf34ec8))
- status/plan/info console renderers and the export models read the new
  CompatibilityFacts cluster (record.compatibility.*) instead of the flat
  ScanRecord fields it replaced, and use the shared WIDENING_RUNGS /
  rung_scope_label instead of each defining its own {IN_MAJOR, LATEST} set
  and "new major"/"same major" string.
- export/models.py: LadderFields/CompatibilityFields mixins replace ~100
  lines of byte-identical Field(...) declarations duplicated between
  PackageMetrics and TransitivePackageMetrics (which had already drifted —
  one said "Absent when undeterminable", the copy still said "Null only").
  export_schema_v1.5.json amended in place to match (still unreleased, no
  version bump); frontend/src/types/report.ts regenerated from it.
- ui/system.py: reads DataCompleteness/ScanStep directly instead of
  duplicating its degraded-steps filter.

* refactor: move build_installed_detail/matches into service/package.py ([`aaf39d0`](https://github.com/ossiq/ossiq/commit/aaf39d09e0f8e7029f3b93cf8350369152c5efd9))
commands/info.py owned build_installed_detail (running the strategy selector
against a synthetic, unfiltered versions_since) and matches(), even though
nothing about either is specific to the `info` command — mcp/server.py was
already importing both from commands/info.py, a CLAUDE.md-documented
deviation (front doors should be thin; anything reachable from both CLI and
MCP belongs in service/). Moving them clears the way for a shared
update-context payload builder to use the same two functions instead of
picking a different one from a different place.

* refactor: consolidate ScanRecord's ladder/module-system/engine facts into CompatibilityFacts ([`6811afd`](https://github.com/ossiq/ossiq/commit/6811afda3a7a0e41cad82696f5df1b4463e95285))
ScanRecord had grown ~50 flat fields covering three different concerns
(version ladder, module-system/API breaks, engine compatibility) with
duplicated bucketing logic and multiple writers for the same derived field.
This collapses them into one CompatibilityFacts value (domain/compatibility,
added previously) with exactly two writers: service.project.records.scan_record
builds the ladder half at construction, and the new
service.project.target_facts.annotate_target_facts/clear_target_facts owns
the target half, called from both service.project.strategy.apply_update_strategy
(direct records) and service.project.recommendations.apply_recommendations
(transitive records) instead of each duplicating the annotation logic.
Also lands in this pass:
- classify_rung now classifies against version_constraint_declared (falling
  back to the last-writer-wins version_constraint only for transitives with
  no declaration of their own), so the value that gates whether `ossiq apply`
  may write matches the value shown to the user. Previously a record's rung
  could be computed against a constraint the root manifest never declared.
- service/project/runtime_context.py: engine-context detection gated on the
  project's own registry, so a pure-PyPI scan no longer spawns `node
  --version` / `npm --version` subprocesses for two answers nothing uses.
- ScanProgress splits the old single `on_step(key, status=None)` callback
  (disambiguated by `status is None`) into on_step_start/on_step_done, using
  the new ScanStep enum instead of magic strings duplicated across scan.py
  and the UI stepper.
- service/agent.py: build_update_entry/build_add_decide read the record's
  CompatibilityFacts instead of flat fields; engine-mismatch text now comes
  from one reason-returning function instead of three call sites building
  three different strings; a pick whose major line carries a known break is
  flagged with `carries_known_break` even when it sits inside the declared
  range (so it isn't missed just because requires_constraint_widening only
  fires on out-of-range picks).
- tests/test_import_boundaries.py: forbid ui/renderers/** from importing
  ossiq.strategy, closing the gap that let a pure package go unchecked.

* refactor: value-based diagnostics and shared version/compatibility primitives ([`f96fcce`](https://github.com/ossiq/ossiq/commit/f96fcce04ed5e1517a51bb459eed3c4afbeffa03))
Foundational additions used by the rest of this branch's cleanup pass:
- SourceFetch[T] + combine_statuses(): batch adapter methods (GitHub, EPSS,
  OSV, npm) now return their payload paired with a DataSourceStatus instead
  of leaving a mutable `last_summary` on the adapter for the caller to read
  back afterwards. Lower layers return diagnostics as values, per the house
  rule, instead of stashing them on adapter state.
- EngineContext, ScanStep, WIDENING_RUNGS/RUNG_ORDER/rung_scope_label: single
  definitions for facts and orderings that had drifted across call sites.
- normalize_dist_name / NameValueSpecError / parse_name_value_specs: moved
  into domain/ (pure) so `strategy/` no longer has to reach into
  adapters/package_managers/utils.py for a string-normalization helper, and
  so `--override` and `--strategy-override` parse and dedupe consistently.
- pad_npm_version: one npm version-padding implementation shared by
  major_key, npm_sort_key and library_scan instead of three copies.
- ApplicationError.render(): one title+hint formatter both CLI and MCP can
  use, rather than each re-deriving the same three-part message.
- domain/compatibility.py: CompatibilityFacts, the ladder + module-system +
  engine cluster lifted off ScanRecord (wired up in a later commit).
- solver/version_matchers.py: fixed npm_version_satisfies_range's handling
  of a `||` union of tilde ranges (e.g. "~5.5.8 || ~5.5.10"), which univers
  was flattening into an ungrouped constraint list and evaluating as if the
  branches were joined by AND — silently reclassifying an out-of-range
  version as satisfying the constraint.

* refactor: renamed binary ossiq-cli -> ossiq (GH-122) ([`193a8b5`](https://github.com/ossiq/ossiq/commit/193a8b5357f8a038fcc5780ffc65076fa4cb131a))
Renamed binary to align with the package name
and fixed some version identification.

* refactor: removed CSV export and older export versions (GH-121) ([`0f8c28d`](https://github.com/ossiq/ossiq/commit/0f8c28d2ee9deabfb61bdb0d78ee4ff7c9a6d352))
Removed totally CSV export cabaility: there's nothing
impossible to do with the JSON export. Also, sunset
older export versions.

* refactor: Health Score pivot, roll back logic and introduction of EPSSg (GH-60) ([`c56b784`](https://github.com/ossiq/ossiq/commit/c56b784d366632dfc38e4008a4fc54e42e08763c))
After long considerations, Health Score is not the right
direction. There are too many unbacked assumptions to make
it useful at this moment. Instead, implemented a prototype
of the Grouped EPSS, the concept introduced by
Stephen Shaffer in the article "Modeling Asset Risk Using EPSS".
Grouped Risk combines the individual probabilities
of every CVE into a single score that answers one question:
What are the overall odds that an attacker
exploits at least one of them over the next month?

* refactor: streamlined console renderers code (GH-65) ([`66549d3`](https://github.com/ossiq/ossiq/commit/66549d3418c2027c69e3647a8520b28a1b737a97))
`info` renderer needed to be changed, so I go
ahead and streamlined how different blocks rendered
as well as combined same blocks renderers for
info and status commands.


### Documentation

* docs: document the provenance chain and how to verify a release (GH-122) ([`68ae93c`](https://github.com/ossiq/ossiq/commit/68ae93c955a39c69b6b86ddff4fc16550b096622))
New SECURITY.md covers the vulnerability-reporting policy and the supply-
chain posture (Trusted Publishing, pinned/hashed deps, SLSA L3 provenance).
docs/how-to/verifying-a-release.md gives the exact gh attestation verify
commands per channel; RELEASE.md cross-references both and explains why the
release.yml/binaries.yml filenames and the reusable workflow names are fixed.

* docs: document export profiles and fixed_in (GH-143) ([`aa2f27e`](https://github.com/ossiq/ossiq/commit/aa2f27e5eb1ea60a9d3ca5f5bdd9ed6046bc215c))
The export README covers the two profiles, where a field's profile
is decided and the second schema a version bump now needs. SKILL.md
tells agents which export to hand over and how to read fixed_in.

* docs: document stated runtime, module-line policy, update verdict (GH-143) ([`3566501`](https://github.com/ossiq/ossiq/commit/35665010db546a3fe6348bec8d15cfeaa6f784ee))
Reference, recommendations, repository-stability and SKILL.md cover
the MCP runtime argument, --engine, tier-qualified ESM-only
recommendations, the comparison verdict and the dependency_health
rename.

* docs: reconcile recommendations.md with what the tool now does ([`4756a92`](https://github.com/ossiq/ossiq/commit/4756a92acf41cd12935ce6db6cc216e4f31e053d))
Sweep after the seven fixes. The §3.2 warning box, both §6 warning bullets and
the §6 HTML/exit-code rows described defects that no longer exist; §1's worked
example and §4's engine tables were re-run against actual output rather than
edited by hand.
Also fixes the links the file broke when it moved out of explanation/ — its
../reference.md and repository-stability.md targets resolved from the old
location — and wires it into the toctree, which still pointed at use-cases.
Sphinx goes from 9 warnings to a clean build.
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

* docs: updated documentation and landing with new binary name (GH-122) ([`5464bb4`](https://github.com/ossiq/ossiq/commit/5464bb46df915f272ddd76e6819885262e0d49d3))

* docs: Updated README.md (GH-121) ([`fceed6e`](https://github.com/ossiq/ossiq/commit/fceed6e3209588371757061018fab6f86cc88af6))
Reflected lack of CSV/older versions of JSON export schema

* docs: updated docs to remove CSV/reference to the older export versions (GH-121) ([`e39b1a0`](https://github.com/ossiq/ossiq/commit/e39b1a0640b08f677a804ea6c608c7c6693cf9b4))

* docs: updated README, getting started, reference (GH-60) ([`3bf874c`](https://github.com/ossiq/ossiq/commit/3bf874c878365d1d1755a23fbeb52b8ea4c0d238))

* docs: added QA instruction how to calibrate CSI and updated the docs (GH-60) ([`37679a4`](https://github.com/ossiq/ossiq/commit/37679a4a9fd1d59f97ce6ba70288d4f425a23e5a))

* docs: updated documentation and added tests (GH-65) ([`97840e4`](https://github.com/ossiq/ossiq/commit/97840e4690b8006e508202bfdc32d5c0df1a74a0))

* docs: added comprehensive spec for the Health Score (GH-100) ([`8a22442`](https://github.com/ossiq/ossiq/commit/8a224420743466d29cafb109ff2527fb8b524838))
Added comprehensive spec for the Health Score for
the reference as well as Mermaid diagramming tool
to the Sphinx documentation.

* docs: updated docstring for compute_exposure_window (GH-99) ([`5cf7a24`](https://github.com/ossiq/ossiq/commit/5cf7a24e5e0788c36de8256227d8c82f333b3584))

* docs: updated SEO and changed hero section for the Poisoned Well ([`370e773`](https://github.com/ossiq/ossiq/commit/370e77350f940886a9bb3e0a8542c48e7f55e641))


### Test

* test(release): remove the testpypi rehearsal job (GH-122) ([`671360d`](https://github.com/ossiq/ossiq/commit/671360d438de539d00aed4ec0a9224241947f288))
TODO.md #3: the OIDC exchange against TestPyPI's pending publisher
was proven (run 36060445758, no invalid-publisher, both files
uploaded to test.pypi.org). release.yml is back to its pre-rehearsal
state.

* test(release): gate testpypi rehearsal on a tag, not a branch (GH-122) ([`703b4fa`](https://github.com/ossiq/ossiq/commit/703b4fa5dbc9c0e3b72a41a39cfac55507bbbe1b))
The release environment's deployment-branch-policy only admits refs
matching v*, so a branch-guarded if condition can never satisfy it.

* test(release): rehearse the TestPyPI trusted publisher (GH-122) ([`d445945`](https://github.com/ossiq/ossiq/commit/d445945186ff75fc9c41c88cfb1cf5f47ae8feb1))
Temporary: adds a branch-guarded publish-testpypi job so the OIDC
exchange against TestPyPI's pending publisher can be proven before a
real PyPI release is cut. Gates the real publish job to release
events so the new workflow_dispatch trigger can't reach it.
Remove once TODO.md #3 is checked off.

* test(ci): assert the supply-chain invariants across .github/workflows/ (GH-122) ([`f069777`](https://github.com/ossiq/ossiq/commit/f0697776c75cb1e1eaed5291bd2b2c9bfe59b110))
Encodes the SLSA L3 posture as tests rather than tribal knowledge: every
non-local action pinned to a full commit SHA, no workflow missing a
permissions block, secrets only reaching trusted action owners, and the
PyPI/npm trusted-publisher bindings (workflow filename, environment) left
intact. Needs pyyaml, added as a dev dependency, to parse the workflow files.

* test: measure both export profiles in export_size.py (GH-143) ([`df96951`](https://github.com/ossiq/ossiq/commit/df969519ef5ff30a41bce168d58bdd929d4e3db8))
export_size.py reports the standard and full export next to the
agent payload, and reads development_packages instead of
optional_packages.

* test: add MCP determinism and export-size repro scripts (GH-143) ([`516ce20`](https://github.com/ossiq/ossiq/commit/516ce201bca0e22c5850e763a9950beaa373a627))
mcp_determinism.py starts a fresh MCP server per run and varies one
input at a time, including the stated runtime. export_size.py
measures the export payload per field.

* test: add small CommonJS and PyPI fixture projects (GH-143) ([`7ba8158`](https://github.com/ossiq/ossiq/commit/7ba81581d85fa3ebbc06eb66eea26e2be5870e8f))
Add testdata/npm/small-cjs and testdata/pypi/small-py with exact
pins, lockfiles and a smoke test that require()s or imports every
dependency. Exclude testdata/ from ty, since the fixtures import
their own outdated dependencies.


### Chore

* chore: renormalize remaining CRLF files to LF ([`48ecdd4`](https://github.com/ossiq/ossiq/commit/48ecdd4c4231c15b4b8d4272ebd8b19551bf2fc1))
Four files were committed with CRLF before .gitattributes pinned
eol=lf, so Git kept reporting them as modified whenever it
re-checked them.

* chore(tests): store test_install.py with LF line endings (GH-122) ([`cbe8d76`](https://github.com/ossiq/ossiq/commit/cbe8d76f52e126a8742cd58e6f2d8d6e1fd103b8))
The file was committed with CRLF, which .gitattributes forbids for
*.py, so it showed as modified on every checkout. No content change.

* chore(ci): pin third-party GitHub Actions to commit SHAs (GH-122) ([`ea10482`](https://github.com/ossiq/ossiq/commit/ea10482a755e52a4142ab98f62e90345b6622b53))
Floating tags (@v6, @v7, ...) are mutable, so a workflow using one can build
against different code than what was reviewed; every third-party action now
pins a full commit SHA, kept current by the new Dependabot config. Two
workflows also gained an explicit permissions block where none previously
existed, and extractions/setup-just (which needed a PAT) is dropped in favor
of the now-locked rust-just dev dependency.

* chore(build): bound the build backend and freeze the lock's resolution cutoff (GH-122) ([`8faa51b`](https://github.com/ossiq/ossiq/commit/8faa51b609c5a7615c9649dcf134d6761d777858))
hatchling now resolves from a range (with an upper bound) instead of unpinned,
so a fresh PEP 517 resolve can't silently pull in a breaking major; the
release build still takes it from uv.lock via --no-build-isolation. exclude-
newer moved from a relative "5 days" to an absolute UTC timestamp so re-
locking to pick up a fix no longer depends on the day it happens to run.

* chore: ignore local TODO.md and PLAN.md (GH-122) ([`d9e3e0b`](https://github.com/ossiq/ossiq/commit/d9e3e0b0b014200865ae08cc160a09e1c5c1dfa2))
These are scratch planning files for in-progress work, not project docs.

* chore: newline in getting-started.md and ossiq deps update (GH-140) ([`df6f5ab`](https://github.com/ossiq/ossiq/commit/df6f5ab7fe39b8276f4568e421fe37844c7396e7))

* chore: simplified few unit tests (GH-127) ([`a7af49d`](https://github.com/ossiq/ossiq/commit/a7af49d1372db61ecae7015d43761d9e5733dd05))

* chore: normalize CRLF line endings and add .gitattributes ([`1e5e4e1`](https://github.com/ossiq/ossiq/commit/1e5e4e1b068fec7da051fd90d2f0709f005d6b14))
Four tracked files (docs/reference.md, ui/renderers/agent/console.py,
test_project_sources.py, test_json_schema_registry_v1_5.py) were stored with
CRLF endings and kept flipping to LF on edit, inflating review diffs by
thousands of phantom lines. Add .gitattributes (* text=auto eol=lf, with
per-extension pins) and normalize these four to LF so future edits produce
clean diffs.

* chore: remaining strategy artefacts (GH-127) ([`c9afc57`](https://github.com/ossiq/ossiq/commit/c9afc57094ed12bc4379feac4204132f7bfedf2e))

* chore: added LR as default line breaker (GH-122) ([`daa2fde`](https://github.com/ossiq/ossiq/commit/daa2fdefe2038b0b41752287d39f54678235b5d8))

* chore: updated QA test cases with the new binary name (GH-122) ([`1173d2f`](https://github.com/ossiq/ossiq/commit/1173d2f77edc793921d51092f0650b03501e27d9))

* chore(deps): Bump tornado in the uv group across 1 directory ([`6feea89`](https://github.com/ossiq/ossiq/commit/6feea89002cc991bde2af7c202aadbe623e884f3))
Bumps the uv group with 1 update in the / directory: [tornado](https://github.com/tornadoweb/tornado).
Updates `tornado` from 6.5.5 to 6.5.8
- [Changelog](https://github.com/tornadoweb/tornado/blob/master/docs/releases.rst)
- [Commits](https://github.com/tornadoweb/tornado/compare/v6.5.5...v6.5.8)
---
updated-dependencies:
- dependency-name: tornado
  dependency-version: 6.5.7
  dependency-type: indirect
...

* chore: Omitted json export format (GH-121) ([`cce3123`](https://github.com/ossiq/ossiq/commit/cce3123e0ae7cccec6dc4c6c0359691ba2864115))
Omitted JSON export format from the GA workflow
since there's only one option left.

* chore: updated QA documentation related to CSV and export versions (GH-121) ([`d8e1eb7`](https://github.com/ossiq/ossiq/commit/d8e1eb7940281bff246786314bb924798444dfd4))

* chore: fixed broken frontend build process due to argument passed to the npm 12 (GH-60) ([`75cac40`](https://github.com/ossiq/ossiq/commit/75cac40ebeb20c01c4923a19e1f4d10a98429820))

* chore: updated pyproject and reference doc (GH-60) ([`8a4299c`](https://github.com/ossiq/ossiq/commit/8a4299cc2fb2eb520481a22d29929803ab2074e2))

* chore: added QA scripts and classfier calibration guide (GH-60) ([`77f00c8`](https://github.com/ossiq/ossiq/commit/77f00c8b24c0f7a6bebb48d5e5fb3b11f6e3bdab))
Updated docs how to quality check LLM integratio and
calibrate Bayesian classifier.

* chore: removed CSI references from the HTML report (GH-60) ([`718fff5`](https://github.com/ossiq/ossiq/commit/718fff534c138dda6d8f7d54987e44a015362111))

* chore: clearned up CSI references (GH-60) ([`6e0ffde`](https://github.com/ossiq/ossiq/commit/6e0ffde38cf318b6a3c8fb737d0fb1dc377cc93b))
Cleanup after CSI implementation in favour of
Bayesian classifier: removed naming and
references in the docstrings.

* chore: updated FE and BE dependencies (GH-60) ([`689c297`](https://github.com/ossiq/ossiq/commit/689c2973c3b80bb783698f83be69f5f3545b69dc))

* chore: bumped transitive and direct dependencies with ossiq (GH-64) ([`4ab1e7b`](https://github.com/ossiq/ossiq/commit/4ab1e7bde577858d00394c2578c014cc5fee807f))

* chore: updated dependencies for ossiq python and frontend projects (GH-100) ([`c2444a7`](https://github.com/ossiq/ossiq/commit/c2444a7685e96e36020e1b16214b540702f1e904))


### Unknown

* unknown: docs+fix: manifest-inspection hint names actual adapters; doc sync ([`33e2558`](https://github.com/ossiq/ossiq/commit/33e25582fc6b5621f64a5f1000ac649cd9282cb1))
sources/project_sources.py's UnknownProjectPackageManager hint now calls
adapters.package_managers.api.inspected_manifests() to name the manifest
files that were actually probed, instead of a hardcoded
("pyproject.toml", "package.json", "requirements.txt") tuple that both
duplicated adapter knowledge and claimed Poetry support that doesn't exist.
docs/reference.md and data/SKILL.md updated to match this pass's behaviour
changes (ladder/compatibility fields, update-context, strategy options).

* unknown: fix(item 13): execute_update parses pyproject.toml once instead of per-package (GH-127) ([`9603a21`](https://github.com/ossiq/ossiq/commit/9603a21cc9755c14037bde7f6580356e57b4f597))
find_pyproject_direct_specifiers was called once per changed direct
dependency inside execute_update's rewrite loop, each call re-parsing
the whole document with tomllib.loads from scratch - an O(n) redundant
re-parse for n changed packages. Worse: a TOMLDecodeError there was
swallowed and returned [], so a parse failure on any iteration would
silently make every *remaining* package in the loop receive no rewrite
with no error raised - a new silent-partial-success mode in code whose
entire purpose was eliminating exactly that failure class.
execute_update now parses pyproject.toml once up front and buckets every
direct dependency string by normalised name before rewriting anything; a
parse failure now raises PackageManagerExecutionError for the whole
update instead of degrading package-by-package. Split
find_pyproject_direct_specifiers's parsing into a reusable
_direct_dependency_strings(data) helper so both call sites share one
parse-and-bucket path without re-parsing; find_pyproject_direct_specifiers
itself is unchanged for its existing callers/tests.

* unknown: fix(item 13): manifest writer silently destroyed packages sharing a name prefix (GH-127) ([`f4dd886`](https://github.com/ossiq/ossiq/commit/f4dd88660a3cb488e7dbaf0e0264f44febec1be7))
Confirmed, not just suspected. Reproduced the exact corruption the plan describes
(duplicate pydantic==X where pydantic-settings==Y belonged) through the real
execute_update function end to end, in a real temp project, with only subprocess.run
mocked:
  before: "pydantic==1.10.13", "pydantic-settings==2.15.0", "requests==2.28.1"
  updating pydantic to 1.10.26, old code produced:
  after:  "pydantic==1.10.26", "pydantic==1.10.26",          "requests==2.28.1"
pydantic-settings wasn't just left stale - it was gone, overwritten by a duplicate
pydantic line.
Root cause: execute_update's pyproject.toml rewrite matched
`"{package_name}[^"]*"` via regex - a bare prefix, not a package-name boundary.
"pydantic-settings==2.15.0" starts with "pydantic", so it matched too, and re.sub
replaces every match with the same new spec. This is an extremely common naming
pattern in the Python ecosystem (flask/flask-cors, pytest/pytest-cov,
click/click-plugins, numpy/numpydoc, ...), so the practical blast radius is large -
not a pydantic-specific edge case.
Checked the other two writers for the same pattern: api_pip_classic.py writes a
temp constraints file and never rewrites requirements.txt directly (unaffected);
api_npm.py parses package.json into a dict and does exact key lookups (unaffected).
The bug is isolated to api_uv.py.
Fix: find_pyproject_direct_specifiers (new) parses pyproject.toml with tomllib
(read-only, already used elsewhere in this file) and returns the exact, verbatim
dependency string(s) whose name normalises to the target package - reusing
Requirement/normalize_dist_name, both already established patterns in this exact
file (parse_pyproject_direct_specifiers uses the same combination for a different
purpose). execute_update now replaces those exact literal strings instead of
matching by prefix. Considered switching to tomlkit for fully structural editing,
but it's not currently a direct project dependency - adding one felt like a bigger,
separate decision than this fix warranted, so this stays consistent with the
file's existing text-based-edit-with-structural-lookup approach (see
upsert_uv_override_dependencies's docstring for the same rationale: keep the rest
of the file byte-identical).
Handles what the previous approach couldn't: name matching now goes through the
same PyPI normalisation used to parse the file in the first place (case,
-/_/. equivalence), and a package declared in more than one place (main list and
an optional-dependencies group) is correctly updated in every location rather than
only the first regex match.
Tests: tests/adapters/package_managers/test_api_uv.py - unit tests for
find_pyproject_direct_specifiers (prefix rejection, normalisation, multiple
sections, invalid TOML, unparseable requirement strings), and an
execute_update suite covering the exact reported corruption, the reverse
direction (updating the longer name must not touch the shorter one), four other
real-world prefix pairs (flask/flask-cors, pytest/pytest-cov, click/click-plugins,
numpy/numpydoc), the plan's own prescribed round-trip property (every dependency
present before a write is present after it, with only the intended specifier
changed), multi-section updates, and a no-op case. Confirmed these tests actually
catch the regression: temporarily restored the old regex, reran, and got exactly
the 6 failures touching the corruption scenario - the 3 unrelated cases (reverse
direction, multi-section, no-op) correctly still passed on the buggy code, since
they don't exercise the prefix collision. Full suite: 1522 passed, 1 skipped, zero
regressions.
ruff format reformatting after rebase, no semantic change.

* unknown: feature: added NPM release and updated Github Actions (GH-122) ([`c1fd08a`](https://github.com/ossiq/ossiq/commit/c1fd08ada0ef1143c9c3533a24f6d9ec3b215b73))
Added `binaries.yml` github actions to build NPM
binaries as well as updated other actions with
the new binary name.

* unknown: feature: html report new action "constrained" (GH-60) ([`b322d0f`](https://github.com/ossiq/ossiq/commit/b322d0fc69165dc2576e9550c1f7371a396cf0d1))

* unknown: feature: added "constrained" action (GH-60) ([`e401d1d`](https://github.com/ossiq/ossiq/commit/e401d1d4d83aecf96d72d40077244b0629275a5c))
For dependencies constrained by the ~ or ^
and offer what needs to be done next.

* unknown: added a new report overview to the index page, created a new report on supply chain attacks ([`ceb4760`](https://github.com/ossiq/ossiq/commit/ceb4760c3f8c765a4a1b9534fa4cf9bfa0fcdb70))

## v0.1.10 (2026-07-15)


### Feature

* feat: added mcp/skill MVP implementation (GH-94) ([`f676bb3`](https://github.com/ossiq/ossiq/commit/f676bb3e74497e095a470c4536d6fdbc9713a926))
Introduced MCP and SKILL.md initial implementations
via special formatting to minimize token usage and
maximize utility.

* feat: split status command HTML report into separate command and update UI (GH-96) ([`98f08ff`](https://github.com/ossiq/ossiq/commit/98f08ffd5891c7914b7fcb1610d713e1013819b5))
Split `status` command HTML report generation into separate `html` command
to streamline flows and simplify UX. Simplified `info` command for
a package representation. Updated user-facing documentation.

* feat: add command and respective implementations for different package managers (GH-96) ([`6dd542c`](https://github.com/ossiq/ossiq/commit/6dd542ca4cfeba7ca7c995314c8cd4f1e28baea6))
Added interface to install new dependencies as well as implementations
of it in all supported package managers.

* feat: introduced add command and package info (GH-96) ([`9b6c671`](https://github.com/ossiq/ossiq/commit/9b6c671f875c09aeb7e94819c6eb5cad4ac1fe88))
Introduced non-installed package details
option (for `info` command) and separate `add`
command boilerplate (WIP) to add new dependencies.

* feat: added comprehensive error handling mechanism (GH-95) ([`d8968ff`](https://github.com/ossiq/ossiq/commit/d8968ffc08ed2e024d0e82ce97a95c0018287494))


### Fix

* fix: secured github.com url detection in package path (GH-94) ([`3122f64`](https://github.com/ossiq/ossiq/commit/3122f64d235f29ac6950e280ad59b1566c53d2ac))

* fix: fixed --ignore behavior which makes it dissapear from the report (GH-94) ([`4165d01`](https://github.com/ossiq/ossiq/commit/4165d01fb4d07d7b2b875c9f643406298ef10b86))
With --ignore flag there'll be no recommendations generated, but
dependency still will be shown in the report.

* fix: fixed behavior for aliased package names in NPM (GH-94) ([`e5fbfb4`](https://github.com/ossiq/ossiq/commit/e5fbfb410532b4507eb4bacf803001379b422a98))
package.json aliases one real package under multiple names
(e.g. "ms-zero-caret": "npm:ms@^0.7.0", "ms-zero-tilde": "npm:ms@*")
wasn't correctly recommended by the solver.

* fix: Fix solver recommending unsatisfiable dependency constraints (GH-94) ([`2c41fc5`](https://github.com/ossiq/ossiq/commit/2c41fc5d94578137a83289fa8dc41e65ad034cdb))
Fixed unsatisfiable update for test case when
project direct dependency constraints contradiction when
version constraint is package>$version, but transitive
dependency contains version constraints with
the contradiction package<$version

* fix: fixed accidental exposure of github-token via --verbose flag (GH-94) ([`052a8bc`](https://github.com/ossiq/ossiq/commit/052a8bcb435f08baf78e3fc13183dcf9c2044aaa))

* fix: fixed install command naming for dev mode (GH-94) ([`788dc7b`](https://github.com/ossiq/ossiq/commit/788dc7bd660e04c22b1f09b71360c27c616f7df6))

* fix: fixed beta-ended versions handling for NPM (GH-94) ([`0f39085`](https://github.com/ossiq/ossiq/commit/0f39085cc08f1acf5ac5ed8e042c20d67f99a065))
If there are "beta" versions with endings like
9.0.0-rc2 comparison didn't work prpoerly and
were not able to check for version validity.

* fix: reverted status behavior to always show depenencies status (GH-95) ([`6e2752a`](https://github.com/ossiq/ossiq/commit/6e2752ab73f418769be654dc8106e5fd2838465b))


### Refactor

* refactor: broke down project service into smaller pieces (GH-94) ([`f925be5`](https://github.com/ossiq/ossiq/commit/f925be59031332a05a2fbcbf31b1d412de65cc49))
service/project.py became too large to comprehend with
the direct packages references from git gets ignored,
hence broke down it into smaller pieces.

* refactor: removed --script parameter of the plan command (GH-94) ([`763447a`](https://github.com/ossiq/ossiq/commit/763447aa4115b2d847d66b7a892b4cb3ca4b2dcb))
--script parameter was introduced in the previous release
to demonstrate what would be run on `apply`, but
there's no real need as for now.

* refactor: introduced pydantic-settings for the OSS IQ config file (GH-94) ([`9aedeb1`](https://github.com/ossiq/ossiq/commit/9aedeb199d030971c834e5fb8b416f542a168023))
Introduced pytdantic-settings to leverage as much as possible
standartized solution for configuration management as well
as modified install command to leverage dotenv package
(transitive to pydantic-setting) to write github token
for the SKILLS/MCP server.

* refactor: fixed generic Exception handlers across the codebase (GH-96) ([`d2fe26d`](https://github.com/ossiq/ossiq/commit/d2fe26d7767c098182c1747558a54d12571c27f5))

* refactor: streamlined package structure for commands and renderers (GH-96) ([`4cbb5b8`](https://github.com/ossiq/ossiq/commit/4cbb5b8e963575e4ef8129a2a4da081668896649))

* refactor: added vertical stepper to show what is going on (GH-95) ([`46f2e46`](https://github.com/ossiq/ossiq/commit/46f2e461f9d8b80fdd4ef08bc9b132b7c940e42e))

* refactor: refactored out Unit of work naming since it is not UoW (GH-95) ([`101fdc4`](https://github.com/ossiq/ossiq/commit/101fdc46bdb66e857de750ec5109b28eace18aa4))
Refactored remaining files/names mention Unit of work and split
unit_of_work module into solver and sources modules to reflect
what is inside in more precise manner.

* refactor: slashed unused abstract classes (GH-95) ([`f96fb2b`](https://github.com/ossiq/ossiq/commit/f96fb2b1b47abcd5f5f5c4b00d1ccfca39016347))
Removed API OSV abstract class and Github repository
abstract class.

* refactor: refactored Unit of Work to Sources and extracted VersionRules (GH-95) ([`60a7385`](https://github.com/ossiq/ossiq/commit/60a738590ef78308f56f03b50d3931cca12fecfb))
Renamed Unit Of Work to ProjectSources and abstracted out
VersionRules from package registries abstract class. Also,
fixed method names.


### Documentation

* docs: updated screenshots with the new UI of status and info commands (GH-94) ([`63dfcab`](https://github.com/ossiq/ossiq/commit/63dfcab27067a0a13b245e1e90e2642aa010df4b))

* docs: updated reference, getting started and readme (GH-94) ([`caa1f41`](https://github.com/ossiq/ossiq/commit/caa1f417e5f54e6b427452ea219ee26fa15687f0))
Updated References with more detailed description
of states as well as with the recovery paths.

* docs: update docs for the solver and other minor changes (GH-94) ([`8de00d8`](https://github.com/ossiq/ossiq/commit/8de00d8fc580509498b62938d759dd40dfc97031))
Updated landing.html, README.md and solver/README.md
to reflect respective changes in configuration and
support of SKILLS.md/MCP Server.

* docs: aligned domain README with the implementation (GH-95) ([`1b1a3c6`](https://github.com/ossiq/ossiq/commit/1b1a3c6ce6ae8fc91ce5438e09973ecda8854650))

* docs: updated public API MSR docs (GH-95) ([`2b9f7a9`](https://github.com/ossiq/ossiq/commit/2b9f7a9de48125608db588cea8d6ba03b6928773))


### Chore

* chore: fixed docs and small gaps in docker workflow (GH-94) ([`c5305b6`](https://github.com/ossiq/ossiq/commit/c5305b6f0ad9971cc70ac700a966e17c97add5d2))

* chore: aligned test cases with --script removal (GH-94) ([`0710561`](https://github.com/ossiq/ossiq/commit/0710561c03d7fe04617d17f3fea0e56e5c7bee7e))

* chore: removed not needed pyproject.toml file (GH-95) ([`8fb20f4`](https://github.com/ossiq/ossiq/commit/8fb20f4b5c9cb04d95cdab3fe821454077da65f7))

* chore: updated dependencies (GH-95) ([`8ce6564`](https://github.com/ossiq/ossiq/commit/8ce65641189f57550b87ce9443e09573093297de))

* chore: updated test cases to do the qa (GH-95) ([`94afc05`](https://github.com/ossiq/ossiq/commit/94afc053aaa5165ffc6fd1af7331589dfaceeef1))

## v0.1.9 (2026-06-23)


### Feature

* feat: separate MSR APIs from cli (GH-75) ([`314c828`](https://github.com/ossiq/ossiq/commit/314c8283ccb4b6d4f20e21a09f90a86e08bb2609))
There are two very different use cases provided by
the OSS IQ package: a CLI, the command line interface
to manage dependencies for NPM/PyPI and MSR APIs
(Mining Software Repositories) to enable other
projects leverage infrastructure to aggregate
information across different dependencies sources.
Also, updated Reference documentation to document
MSR APIs.

* feat: cooldown period, override package and security (GH-75) ([`9ca042c`](https://github.com/ossiq/ossiq/commit/9ca042c0ac783eec4dc7885b9b3134d30e5ff8e7))
Finished consistent UX for the plan/apply behavior to
cover use cases with cooldown period (7 days) with exception
of the new transitive dependencies (warning for now).
Added --override pkg==version option to force package
versions which in quarantine (outside of cooldown period).
Wrapped up --security option to just focus on security-related
updates.

* feat: added experimental implementation for lockfile-less projects (GH-75) ([`3d4ae22`](https://github.com/ossiq/ossiq/commit/3d4ae224bb5aa38254538e21f81d83f63a61f7cc))
Additional use case for packages without lockfile. The example
would be open source packages like React which are not final
product and must keep dependencies flexible instead of locked.

* feat: added cutoff date and update plan commands (GH-75) ([`1de85bc`](https://github.com/ossiq/ossiq/commit/1de85bcb152ad1c874a5b1c93a018a046a2fd795))
Adde cutoff date param to produce deterministic
update plans as well as execution of update plans
directly via ossiq-cli without intermediate shell script.

* feat: added concept of helper functions to simplify update process (GH-75) ([`f8ddb05`](https://github.com/ossiq/ossiq/commit/f8ddb05422274ba782cb5e47b3a1035d92ff4182))
For NPM there's complicated process to freeze/unfreeze
dependency tree which requires additional manipulations
with package.json - hence added helpers (semi) dynamic
interface to simplify update scripts.

* feat: added NPM override diff subcommand to recover update state (GH-75) ([`f15b712`](https://github.com/ossiq/ossiq/commit/f15b71267b19c962d586807b7b2431a5eadfdd7e))
After locking in package.json dependencies tree state leveraging
override configuration special command needed to get package.json
to the previous state, since everything is locked in now in package-lock.json

* feat: introduced --ignore/-i option for the oss-iq (GH-75) ([`7418d5a`](https://github.com/ossiq/ossiq/commit/7418d5ab186059e32858ce9e6c4ac7f88b425c62))
Introduced parameter to specify packages to ignore
during solver phase/recommendations generation. It would
allow to properly support overrides/internal knowledge
about compatibility beyond what is in pyproject.toml/package.json

* feat: Updated update command to accomodate new parameters (GH-75) ([`1e1ae16`](https://github.com/ossiq/ossiq/commit/1e1ae16d2eccc836ec61c019894d50f1b82d8c9d))
Added new parameters to update command, to accomodate
new user experience.

* feat: version specifier rewrite for pypi and npm (GH-75) ([`2442812`](https://github.com/ossiq/ossiq/commit/24428125e752c72d4e4eca4818d2295d5f8c9342))
First step of several to allow to modify version
specifier during update process.

* feat: added consideration of engine/python version (GH-75) ([`aa74569`](https://github.com/ossiq/ossiq/commit/aa74569360155e4bffa1fda4e3290ccd3ace00be))
Completed the infrastructure to consider node engine
and python version during update versions recommendations.

* feat: added update command to udpate transitive and direct dependencies (GH-75) ([`d7f8847`](https://github.com/ossiq/ossiq/commit/d7f884702b734a6f09b2e887aa8432a9fca7674a))
Added prototype of udpate command to generate commands (bash)
for the respective package manager (pip/uv/npm) to properly
update transitive and direct dependencies recommended by
the solver.

* feat: updated adapters to streamline work with versions (GH-75) ([`1758ae6`](https://github.com/ossiq/ossiq/commit/1758ae6083a7c6c790c1614c34221e6f53f2c338))
Updated registry adapters as well as package manager adapter
for UV to work with update command.

* feat: prototype of separate transitive dependencies recommendations (GH-75) ([`1fe5088`](https://github.com/ossiq/ossiq/commit/1fe5088d80ce4c392f06cb7e606634cf1c05342f))
Added --transitive command line (default: false) to show
transitive dependencies recommendations report.

* feat: update to solver to support dimond transitive dependency (GH-75) ([`28b31c6`](https://github.com/ossiq/ossiq/commit/28b31c6517c8801ad695c497afaa30ab9ef9eea1))
Added initial step to support dimont transitive dependencies
constraints as well as prepare for the transitive-aware
update recommendations/actionable update recommendations.

* feat: prototype of update command interface (GH-75) ([`c8edefd`](https://github.com/ossiq/ossiq/commit/c8edefdef21665a99e8561f1652df3a340a036dc))
Prototype of the update command to generate atomic
updates. In current implementation no transitive
dependencies supported.

* feat: refactored versions constraint parser to universe package (GH-76) ([`9c38772`](https://github.com/ossiq/ossiq/commit/9c3877287b0000790dd2128f69888e0f305d66ab))
Refactored from hand-made prototype level dependencies versions
constraint parser to `universe` package which is the most
popular package for this task. Also, refactored SAT encoder
to more readable version, so it is clear what variable/
constraints are encoded into what. Fixed some comments.

* feat: refactored solver prototype to consider transitive dependencies (GH-76) ([`9a40c60`](https://github.com/ossiq/ossiq/commit/9a40c604d9700ba4afc7ea4e8e1b2a4f81738562))
Initial version were too slow even for small projects
and disn't consider transitive dependencies. For larger
projects it is important, since there might be hard
constraints for what versions have to be used in
the transitive dependencies.

* feat: updated with transitive dependencies solver (GH-76) ([`44941bc`](https://github.com/ossiq/ossiq/commit/44941bce66910f93edcea69c5a6493ac1d5afbde))

* feat: added use_solver command temporarily for solver validation (GH-76) ([`dbfab89`](https://github.com/ossiq/ossiq/commit/dbfab8973011bc515a4f9dc0b443d856b592ed70))

* feat: added constraints encoder prototype (GH-76) ([`5667dc6`](https://github.com/ossiq/ossiq/commit/5667dc6dc5547be480d45b409b26c1cf90d88e53))

* feat: initial implementation of solvable pool (GH-76) ([`0d8de3d`](https://github.com/ossiq/ossiq/commit/0d8de3d68fec7c9ebbd0f37c67abdad98d6a8895))
Initial implementation of wiring dependencies
data into a solver problem.

* feat: initial steps for the dependency resolution solver (GH-76) ([`244d39a`](https://github.com/ossiq/ossiq/commit/244d39a17187a64856b5f5cb2f8ada0f4641bb0f))

* feat: added version age to the HTML report (GH-43) ([`c4e43c4`](https://github.com/ossiq/ossiq/commit/c4e43c42f6fd118030df136abeaaf3fd826264f8))
Added version age to the HTML report, also
removed datasets -> generated dataset items and
replaced with a UV script to generate datasets
from testdata.

* feat: added Version Age field to show age in absolute units (GH-43) ([`63d04cf`](https://github.com/ossiq/ossiq/commit/63d04cf855a72e820c265fc9a39a0a14ba610c4d))
Added absolute age (days, months, years) in relation to
the date of report generation to show how old package is.
Sometimes, package could be on the latest version and
Drift Status is Latest, but version age is 6 years.
For 6 years package either is extremely good, or
abandoned by the maintainer.

* feat: added deprecated flag to the html report (GH-43) ([`0b9f71c`](https://github.com/ossiq/ossiq/commit/0b9f71ca0fb319f03cf29df8fe9773837bd88ae4))

* feat: added console badge for deprecatred package (GH-43) ([`e619237`](https://github.com/ossiq/ossiq/commit/e61923742c14c58a8eaf4f47cbe5a5e3e5ffc9a7))

* feat: updated schema with deprecated and unpublished attributes (GH-43) ([`07db3f8`](https://github.com/ossiq/ossiq/commit/07db3f8d7f946a87fb01988bc969edc727842257))

* feat: added support of is_deprecated package and version for NPM (GH-43) ([`04fcbc8`](https://github.com/ossiq/ossiq/commit/04fcbc8a5c809625340f4efe0184599e0dd00d7e))

* feat: added yanked/prerelease labels to package details in console (GH-43) ([`70c5a8a`](https://github.com/ossiq/ossiq/commit/70c5a8a5df6f5c033382145c4170561ba8e8433f))

* feat: yanked and prerelease tags in the HTML report (GH-43) ([`afb8e97`](https://github.com/ossiq/ossiq/commit/afb8e97dd88e4745952b4a2edaf8e6699db6a06f))
Added visual indication that installed version is
yanked or pre-release in the HTML report:
 - for Table View there's label "yanked"
 - for Package Details there's label "yanked" next to
   the package version
 - for Dependency Tree Explorer it is new color (purple)
   coding for nodes which are yanked from the PyPI.

* feat: added export schema v1.4 for JSON and CSV (GH-43) ([`b62de5f`](https://github.com/ossiq/ossiq/commit/b62de5f6bdf2f0fa6d337886b3b2e9719e01d1bc))
Added new export schema version to expose
is_yanked and is_prerelease attributes.

* feat: added --allow-prerelease and --allow-prerelease-package commands (GH-43) ([`0a19211`](https://github.com/ossiq/ossiq/commit/0a19211de20268328e5c5e3764015bf4422c786d))
Added two command line parameters:
 - `--allow-prerelease` - allows to install the "latest and greatest"
   pre-release packages versions to risk it all.
 - `--allow-prerelease-package=package-name` - allow to install
   pre-release version of a specific package. Should be useful for
   OSS contributors or for urgent CVE fixes.

* feat: added package version attributes for yanked/prerelease versions (GH-43) ([`6050cac`](https://github.com/ossiq/ossiq/commit/6050cac250518dbb93301aac524fd69a4e67b851))
Added package version attributes to reflect yankdex pypy package,
or prerelease packages (e.g. 1.2.3rc1 and similar). Updated
respective tests.


### Fix

* fix: issue with NPM and transitive dependencies overrides (GH-45) ([`1dd5c13`](https://github.com/ossiq/ossiq/commit/1dd5c137403a4b9feaf3c4c20cc47b6352015b8f))
The issue is leftovers from GH-45 issue related to
the method used to apply and keep transitive dependencies
version. The original idea was to generate recommendations,
write to `overrides`, run `npm install` and then remove
overrides from the package.json. This approach doesn't work
with NPM, since it is mandatory to keep package.json and
package-lock.json in sync. But since specific (pinned)
versions of transitivity is security/deterministic
measure (we actually want to make sure recommended
version will be installed regardless of `npm ci` or
`npm install` methods to prevent "greedy" NPM behavior).

* fix: fixed markup and styling for Scan Report view in HTML report ([`b267f44`](https://github.com/ossiq/ossiq/commit/b267f44f69ce7ee62d3e9fbe037c08636bd6ba7b))
The Recommended Version column was missing and license wasn't
visible in the table. Fixed both.

* fix: fixed stale exact pin issue for NPM (GH-45) ([`8e954c0`](https://github.com/ossiq/ossiq/commit/8e954c0b1c425c23e2135cc84714d3e2c28821ea))
vite 8.0.7 pins rolldown to "==1.0.0rc1" exactly.
After vite bumps to 8.0.15, rolldown is pinned to
"==1.0.0rc3". The old exact constraint from vite 8.0.7
is in rolldown's all_constraints. Without the fix,
merged constraints ["==1.0.0rc1", "==1.0.0rc3"]
are impossible, hence is_actionable=False. Tagged
with the closed GH-45 issue, since it is related.

* fix: fixed various npm-related issues with transitive dependencies (GH-75) ([`8bc5297`](https://github.com/ossiq/ossiq/commit/8bc529716f880cb3ec04ea07b7da0c113067877f))
 - Simplified NPM_BARE_SEMVER regexp
 - Fixed optional dependencies traversal for transitive dependencies
 - Changed behavior of `apply` command for the NPM to keep
   overwritten versions inside package.json due to
   package.json/package-lock.json divergence.

* fix: fixed import for cli and recommended version for uv (GH-75) ([`60accda`](https://github.com/ossiq/ossiq/commit/60accdabbb90655732e0fe9a8d8cb0ce9741b023))
There was wrong version of package used during update
bash script generation.

* fix: fixed detection of installed packages for recommendations report (GH-75) ([`baffd7f`](https://github.com/ossiq/ossiq/commit/baffd7f19eab8547fc29ab6c3423aa571fa9f4ae))
Transitive dependencies from optional section were not considered
during scan, hence updates for the transitive dependencies
recommendations were considered as the "new" dependencies.

* fix: fixed issue with version age and updated console UI (GH-76) ([`5a774ac`](https://github.com/ossiq/ossiq/commit/5a774aceedef439f4f9ffc57b9c6698131cf40cb))
Fixed an issue with too large version age options,
added highlight to recommended version in the scan output
in case recommended doesn't match the latest and removed
duplicates in transitive dependencies recommendations.

* fix: fixed schema issues in 1.4 and version_age_days (GH-43) ([`f6e08ec`](https://github.com/ossiq/ossiq/commit/f6e08ec95647cf1e101acbe15712be6b3bccf5e6))
Fixed issue with the version_age_days field and
refactored tests to follow the same pattern as
JSON schema tests.

* fix: fixed package view in console to show unpublished and deprecated (GH-43) ([`0e7a6a4`](https://github.com/ossiq/ossiq/commit/0e7a6a4166e393533865392dc240b16f43043035))

* fix: fixed conflict with installed beta versions and allow prerelease flag (GH-43) ([`f7d68df`](https://github.com/ossiq/ossiq/commit/f7d68df180b3bcac03c6ec0f08abf38c0847a441))

* fix: fixed bug with legacy licenses in NPM and path expantion (GH-43) ([`ac8425a`](https://github.com/ossiq/ossiq/commit/ac8425a9a893fbb6e50de139f11fd06944212460))
Fixed use case with legacy licenses representation in NPM and
path expantion which haven't supported tilde ~ home folder.


### Refactor

* refactor: overhauled UX for the command line interface (GH-75) ([`c745276`](https://github.com/ossiq/ossiq/commit/c745276a9bf939cca21b4f17f8ecf15870fc2d8b))
Inspired by the article
https://www.loopwerk.io/articles/2026/uv-ux-mess/
and overhauled UX with the command line, since after
introduction of all the parameters it was confusing
and very non-intuitive how to use command line tool.

* refactor: changed solver to PySAT/Glucose (GH-75) ([`8f8c617`](https://github.com/ossiq/ossiq/commit/8f8c617f67c73d1a73a69592a0b21f8924c88937))
Changed RC2Stratified MaxSAT optimization solver
to Glucose to basically pick the newest version,
avoid deprecated preference without MaxSAT overhead.

* refactor: report peer dependencies violations status only in --full mode (GH-75) ([`8558feb`](https://github.com/ossiq/ossiq/commit/8558feb3c573df43d3f207aee981a894b720997b))
By default, only conflicting NPM Peers Dependencies
violations are reported, status of all violations,
even successfull ones reported onder --full scan mode.

* refactor: simplified console UX for scan and export commands (GH-75) ([`8f96896`](https://github.com/ossiq/ossiq/commit/8f968966f346e40fc36cc396eba44f7c185f6caf))
Removed --solver and --transitive modes and enable behavior
by default (we always want to recommend both) as well as
introduce --full flag and change default scan behavior: now
it reports only actionable updates and with --full it will
report state of the all dependencies on the project. The
intent is to reduce noise for the end user, since most
likely sequence of `scan`, then `update` would be used.

* refactor: refactored ladder_amo to be a bit more readable (GH-76) ([`cf80040`](https://github.com/ossiq/ossiq/commit/cf80040c941d72358693094da344996a2a4cbab5))
The original prototype has hard to read implementation of the
ladder encoding.


### Documentation

* docs: udpated READMEs, QA checklist ([`ad1c16c`](https://github.com/ossiq/ossiq/commit/ad1c16ce16b7a927d73093009a8122ff1db7119d))

* docs: fixed left padding for mobile view on landing ([`9b0c2b1`](https://github.com/ossiq/ossiq/commit/9b0c2b1dc99e311b4c22215cb23eeacd804c7c6e))

* docs: updated documentation, landing and screenshots ([`9d54afe`](https://github.com/ossiq/ossiq/commit/9d54afe59c2589ac5db6a5062d93d4f128440b02))

* docs: udpated reports, screenshots and getting started document ([`06a1c1a`](https://github.com/ossiq/ossiq/commit/06a1c1a7a6eaff1a32c543dbf71de12c10642b2d))

* docs: updated landing and fixed journal navigation ([`3b4a8ee`](https://github.com/ossiq/ossiq/commit/3b4a8eee3f59a3dfe9e7f9d3e5507143f51b582e))

* docs: udpated landing and fixed some mistakes in other docs ([`e95d0f5`](https://github.com/ossiq/ossiq/commit/e95d0f5a9ff62490382e9aeb16d52c426d7d2baa))

* docs: added Github Read-Only PAT section ([`0a99c79`](https://github.com/ossiq/ossiq/commit/0a99c7993c6544d3a2b1aaaf5904a07a518385fb))
Added section how ot expose Github Token
securely via Read-Only PAT.

* docs: updated reference and explanation (GH-75) ([`31f2289`](https://github.com/ossiq/ossiq/commit/31f2289792c53f0cba5652c0431b75c034bd50c0))
Added motivation and process description around
--security, --pin-all, plan/apply behavior and
--override.

* docs: fixed mistakes for the AI-generated code article ([`4e893d8`](https://github.com/ossiq/ossiq/commit/4e893d83d7332c02305aa4595521a0ed75c8fc9e))
 - added mobile version with hamburger menu
 - added "subscribe" option
 - fixed mistakes in layout and text
 - added "authors" and "designed by" sections
 - fixed mistakes in references and sources
docs: initial iteration for hamburger menu
docs: refactored chart to use same charting library
docs: finished chapters 4 and 5
docs: updated chapters up to 11
docs: finished main chapter content edits
docs: wrapped up article references
docs: added authors to the article
docs: cleaned up artifacts and some little details

* docs: added journal with initial iteration of the first article ([`dc2e501`](https://github.com/ossiq/ossiq/commit/dc2e5010e0d2ac918533b63908876a6319650321))

* docs: updated documentation and qa test cases (GH-75) ([`78e21da`](https://github.com/ossiq/ossiq/commit/78e21da9af23ba1ffe13a03952d2033b1a48a2f6))

* docs: added high level docs for the dependencies solver (GH-76) ([`a467e27`](https://github.com/ossiq/ossiq/commit/a467e27f9e4b8cecfa03c75e852426b75016e056))


### Chore

* chore: updated frontend build and transitive dependencies ([`63cb1b5`](https://github.com/ossiq/ossiq/commit/63cb1b5df36cfa4bf6056a30f9c129f013cda728))

* chore: bumped few packages with plan/apply commands ([`4bb49e2`](https://github.com/ossiq/ossiq/commit/4bb49e2c0c0b5eaac8bf185d314ab6f5f40ab0e2))

* chore: fixed some tests and minor api_github adapter refactoring (GH-75) ([`3f36360`](https://github.com/ossiq/ossiq/commit/3f36360ba53a42601cbc8330873fafc332576e8a))
Refactored back underscore methods names inside
api_github.py, since it makes it less readable.

* chore: updated packages for the html renderer (GH-75) ([`f2e77b7`](https://github.com/ossiq/ossiq/commit/f2e77b7e9ce02f34fa8054f473e0f80c1da610cd))

* chore: added automated tests script for QA at scale (GH-75) ([`50f2171`](https://github.com/ossiq/ossiq/commit/50f2171ba83bed6b47081c81353d856a1941f1b4))

* chore: added recommended version to export schema and fixed npm (GH-75) ([`af9fee1`](https://github.com/ossiq/ossiq/commit/af9fee1aad993354b294fe294387a22c3d79ee41))
The restore override state logic wasn't correct and fixed.

* chore: dogfooded own ossiq update command to update versions (GH-75) ([`4efafee`](https://github.com/ossiq/ossiq/commit/4efafee9462db78d441061b22bc377b9b5d8e2ba))
Used output of update command to introduce changes into lockfile
with the latest recommended versions. Didin't work well with
pyproject.toml, since it is a library and pinning could mess
up dependent projects.

* chore: updated readme, QA test cases and some minor fixes (GH-75) ([`388b12e`](https://github.com/ossiq/ossiq/commit/388b12ecde16f7d4fd1fd59bc8ae639bf7d9a5d6))

* chore: increased default solver timeout to 120 (GH-76) ([`c0ff58d`](https://github.com/ossiq/ossiq/commit/c0ff58d5feba45586c8158c98c4f20f2a7d15e86))
Increased solver timeout to 120 seconds by default
for larger projects. Later on should be moved to
a command line parameter.

* chore: added preliminary QA process to validate that release is good (GH-76) ([`14ccf46`](https://github.com/ossiq/ossiq/commit/14ccf46126e0cf8c5622a0d1ff4042ea5ac1ba04))
There are enough functionality now in the OSS IQ, so that QA
need to be structured. Added lightweight process to
QA new releases.

* chore: simplified schema versions tests (GH-43) ([`447a271`](https://github.com/ossiq/ossiq/commit/447a271a561c2350c915c7a557323b957e078d98))

* chore: bumped postcss version (GH-43) ([`81d7b4d`](https://github.com/ossiq/ossiq/commit/81d7b4d2a31c6939363f9745521996e9efdfc8d1))


### Unknown

* unknown: light edits on the text ([`a207967`](https://github.com/ossiq/ossiq/commit/a207967075993a5ffaf3b69a0eb067c4f2d9dc95))

* unknown: fixup! feat: prototype of update command interface ([`7090e09`](https://github.com/ossiq/ossiq/commit/7090e091b3e827fa4206c68263ca1c20089bd03b))

* unknown: fixup! feat: refactored versions constraint parser to universe package ([`0754494`](https://github.com/ossiq/ossiq/commit/07544948f04859c56c10cd95eea77a9d49d137ed))

## v0.1.8 (2026-04-29)


### Feature

* feat: Optimized dependency tree explorer (GH-78) ([`652466d`](https://github.com/ossiq/ossiq/commit/652466dee2531f03893dce68c998329c3847a9ed))
Updated UI and UX of the dependency tree representation
with overly deep transitive dependencies. Introduced
new concept of the "super", aggregated node and
separate subtree visualisation. Added CVE highlight
and aggregated duplicate dependencies links to
the grouped nodes.
Additionally, updated documentation, integration
test and UI description for the frontend.

* feat: updated frontend to support compressed schema v1.3 (GH-78) ([`4ed665c`](https://github.com/ossiq/ossiq/commit/4ed665c07c7951842dbfdc184f793b907ebf5768))

* feat: compressed json schema even more (GH-78) ([`a6beedc`](https://github.com/ossiq/ossiq/commit/a6beedc89d55c0cb763715f45ac0f01f23f98d06))
Compressed schema a bit over 10x (120mb to 9mb)
for larger transitive dependencies trees.

* feat: udpated frontend to support schema v1.3 (GH-78) ([`0d66185`](https://github.com/ossiq/ossiq/commit/0d6618557c337ed4775adf88b3558f12fc349bc0))
Added support of the new schema for the frontend.

* feat: introduced initial export schema optimization (GH-78) ([`a40735b`](https://github.com/ossiq/ossiq/commit/a40735bfd16531c33c49ac981dbf7c4947743d74))
Introduced export schema optimization to avoid
duplication of transitive dependency details.

* feat: added version constraints enrichment and tree parser for pip classic (GH-36) ([`ce5df44`](https://github.com/ossiq/ossiq/commit/ce5df44fe4ad13245a98403c444382e69f7afcc7))
Added fetching of version constraints from the PyPI for all python package
managers, since this information is not available in the lockfile unlike
in NPM. Additionally, extended PIP classic (requirements.txt) package
manager to traverse dependencies tree, so it is not flat in
the Transitive Dependencies Explorer.

* feat: updated color coding, filtering to support constraint types (GH-36) ([`ac5e733`](https://github.com/ossiq/ossiq/commit/ac5e7336b66dafeaa787be549e7e7fd14b12d121))
Changed color coding to communicate version constraints types.
Added same color coding to the table report as well. Updated
filters in Transitive Dependencies viewer.

* feat: extend v1.2 export schemas with NARROWED/PINNED constraint types and extras field (GH-36) ([`240fff7`](https://github.com/ossiq/ossiq/commit/240fff7b5b51bfa70fea6df3b2afcc4c10df6a9e))
Added NARROWED and PINNED to constraint_type enum in JSON and CSV v1.2 schemas,
and extras field (PyPI extras, e.g. requests[security,tests]) to
the export pipeline: DependencyDescriptor, ScanRecord, PackageMetrics, JSON schema,
CSV packages schema, and CSV renderer

* feat: add PINNED/NARROWED constraint types and PyPI extras parsing (GH-36) ([`64ae6f2`](https://github.com/ossiq/ossiq/commit/64ae6f220ce9483737617cfaa65120c73fbf253e))
Extend ConstraintType with PINNED (exact version) and NARROWED (explicit
range with bounds) to enable color-coding of dependency constraints in
the UI. Add structured extras storage for PyPI deps.
Classification rules:
- npm: ^/~ - DECLARED, bare x.y.z - PINNED, >=/<= ranges - NARROWED
- PyPI: single >= - DECLARED, ==x.y.z - PINNED, ~=/==x.*/compound - NARROWED
Also expands api_pip_classic to parse non-== specifiers (>=, ~=,
ranges) and stores PyPI extras (e.g. requests[security]) as a structured
list on Dependency.extras.

* feat: new export schema version v1.2 (GH-36) ([`be721b8`](https://github.com/ossiq/ossiq/commit/be721b8ef537f728e147893cb36069a1e6402edc))
Added new schema version v1.2 to make sure version constraints
exposed both to CSV and JSON formats. Additionally,
updated UIs to highlight versions difference with
exception of the HTML report part.

* feat: added support of global version constraint mechanisms in uv and pip (GH-36) ([`b0e03fa`](https://github.com/ossiq/ossiq/commit/b0e03facc0a63e6ce805749a3f0f5162e889aefb))
Added support of constraint-dependencies and override-dependencies for
UV and pip -c Constrain versions directive inside requirements.txt
The intent is to provide additional insights into project
direct and transitive dependencies versions constraints.

* feat: added constraints parsing to NPM lockfile parser (GH-36) ([`6d90b05`](https://github.com/ossiq/ossiq/commit/6d90b05d62d5ac9fd38f15cb9d6cf79ca5b3c2f1))
Added NPM to parse transitive dependencies constraints
extracted from the package-lock.json. Also, additionally
refactored parser to aggregate similar logic.

* feat: added domain schemas for dependency version constraint (GH-36) ([`c755c0f`](https://github.com/ossiq/ossiq/commit/c755c0f471be9b0e18b47c2a25b7aee0ab82c235))
Added initial ConstraintSource schema to represent type
of constraint override and its source. Possible options are
DECLARED, ADDITIVE or OVERRIDE. In this iteration the constraint
itself is not parsed.


### Fix

* fix: fixed some minor mismaatches with export schema and comments (GH-36) ([`20b3ecc`](https://github.com/ossiq/ossiq/commit/20b3ecc5e297beadb54111452c72b81efa94bb4a))

* fix: fixed batch status code processing (GH-36) ([`1207b4d`](https://github.com/ossiq/ossiq/commit/1207b4df02997ee8830cab168b4a720e67a4cbd3))
After some response from github optimizations,
there was a gap to process non-20x codes
and any non 429/403 or 404 code.

* fix: fixed gaps in uv, pip classic and npm implementations (GH-36) ([`f103265`](https://github.com/ossiq/ossiq/commit/f103265fe58ac5941b1f897e0d311067a18236be))
Fixed gaps in transitive dependnecy version constraint
classification in uv, pip classic and npm without lockfile.

* fix: fixed typos and inconsistencies in integration tests (GH-36) ([`92b4c3f`](https://github.com/ossiq/ossiq/commit/92b4c3f451bb9e6dee58da26b4cb2889e39178dd))

* fix: fixed tests for CSV export with frictionless (GH-36) ([`b366608`](https://github.com/ossiq/ossiq/commit/b366608a34481a2fb5e8f27ae15187ac5d0b0f2e))
Bumped frictionless version to 5.19.1 and fixed
tests.


### Chore

* chore: generated fresh version of spa_app.html (GH-36) ([`526fb96`](https://github.com/ossiq/ossiq/commit/526fb96b8441c7df70394576249c04f8d91e84fd))
Generated fresh version of the nuxt/vue-based SPA
html template with non-minified code.

* chore: fixed type scheme generation for FE (GH-36) ([`115309b`](https://github.com/ossiq/ossiq/commit/115309b9bc9388b7687896eb20705016b7d3865f))

* chore: updated frictionless and reduced cooldown  period to 5d (GH-36) ([`a36f3a1`](https://github.com/ossiq/ossiq/commit/a36f3a1133e1b04c0b4b92fb96a350608bfd9374))
This is something needed to be addressed later in future
versions of the OSS IQ: When target library released
before the max distance between versions, but new
version is within dependency cooldown period.

* chore: docs: lowered down min dependencies and update docs (GH-36) ([`47f036e`](https://github.com/ossiq/ossiq/commit/47f036e5568345ddbe0f78d73268f54c16e6d7b7))
There's no need to constraint min versions of packages,
since there's no hard dependencies on its particular
functionality. Also, updated documentation with very
description of why chasing latest version for
a package.

* chore: fixed issues with naming for PyPI and NPM package managers (GH-36) ([`fe713bb`](https://github.com/ossiq/ossiq/commit/fe713bb33f84c8a003634c66f7067ecf56be06ce))

## v0.1.7 (2026-04-08)


### Feature

* feat: added 403 graceful handling for github rate limits and updated FE deps (GH-70) ([`7e6af47`](https://github.com/ossiq/ossiq/commit/7e6af47aa8c33bb00dd36063688a178ecf5e4705))
Added separate  branch to handle combination of 403 and Retry-After header with
X-Ratelimit-Remaining header (see more in Github APIs documentation
"Checking the status of your rate limit") - hard stop for entire
strategy.

* feat: added caching versions comparison, fixed typing (GH-70) ([`0965a17`](https://github.com/ossiq/ossiq/commit/0965a17d90afcc907b662b5ce92acb1c842b591f))
For larger projects with a lot of interdependent transitive
dependencies (like @aws/* npm packages), there might be
large amount of transitive dependencies on the same packages
with the same version. There's a fix for this (via simple mapping)
as well as semver comparison caching with LRU cache.

* feat: refactored license source from clearlydefined to github (GH-70) ([`732b146`](https://github.com/ossiq/ossiq/commit/732b1465e56766307cf4d57e19c116f96e8cda49))
Prototype of refactoring of clearlydefined.io API to Github API.

* feat: batching request to the packages registries ([`795803f`](https://github.com/ossiq/ossiq/commit/795803f05e84299260febbe931e703324ae9f749))
Refactored API client to make requests to NPM and
PyPI using Batch API with batchSize=1, so that
there are 3 requests in parallel.
Identified serios performance issue with ClearlyDefined API.

* feat: batched requets, debug parameter, simple NPM cache, requests pool (GH-70) ([`e402048`](https://github.com/ossiq/ossiq/commit/e40204848d3b2d4b28daa9cbd8bf1961443a414d))
During debugging Batch fixed OSV strategy and ClearlyDefined strategy.
For sample project, there was 170K transitive packages (mostly, duplicates,
hello AWS) for around 40 dependencies. This led to fix for NPM (and local cache)
and requests pooling.
Removed requests-cache code, since semantically it wouldn't be useful for
batched (any change would lead to discard entire cache).

* feat: added integration test for the abstract batch client (GH-70) ([`7ee26eb`](https://github.com/ossiq/ossiq/commit/7ee26eb78d78342a88de1e06c97b424b7d80d397))
Added integration tests to test retry-after, 500 errors,
traffic light pattern and jitter to validate that
batching client applies respective strategies correctly.

* feat: added initial requests batching implementation (GH-70) ([`38c18bf`](https://github.com/ossiq/ossiq/commit/38c18bf9258bf8283be9199857e83fb0d6b0bc59))
Added initial implementation of BatchClient and
some tests to perform parallel requests to
I/O network bound APIs in more robust manner.


### Documentation

* docs: fixed dark theme logo for documentation ([`f2a692c`](https://github.com/ossiq/ossiq/commit/f2a692c84b00c72fd0fbf8b217120fd3d32c27a6))

* docs: fixed documentation search caused by sphinx-immaterial and sphinx 9.x ([`e0d2a30`](https://github.com/ossiq/ossiq/commit/e0d2a30d5b2c8cf50de8a966eb0f76788dfbb52e))

* docs: updated landing to work on mobile ([`0484168`](https://github.com/ossiq/ossiq/commit/0484168f575afbd9d3583c048fd84c09805597ea))
Updated landing so that hamburger menu works
and update some wording for social platform shares.


### Chore

* chore: fixed typos, removed unused dependencies (GH-70) ([`f9d6078`](https://github.com/ossiq/ossiq/commit/f9d607875d690861b35f4a261970f5bc7ed35f3a))

* chore: fixed dependency conflict between vite-plugin-vue-devtools and vite 8.x ([`7776062`](https://github.com/ossiq/ossiq/commit/77760629a6decd8304ac66457872e2f511ccddec))
vite-plugin-vue-devtools constrained vite dependency version to 6.x and 7.x,
so freshly released vite 8.x fail cannot be installed. This is exactly
why OSS IQ is developed - to provide visibility and clear plan how to
work this around.

* chore: fixed uv.lock (GH-70) ([`176824d`](https://github.com/ossiq/ossiq/commit/176824d072eee0ed2b7f49eeab8ca94ec6495747))

* chore: bumped requets due to CVE in the specified version ([`f8dfddb`](https://github.com/ossiq/ossiq/commit/f8dfddb4680f158d4d5b93f6b9576776bf7ca24b))

* chore(deps): bump requests in the uv group across 1 directory ([`0367a96`](https://github.com/ossiq/ossiq/commit/0367a961d6aad45d5bc7e6d3d487d731d09bc71b))
Bumps the uv group with 1 update in the / directory: [requests](https://github.com/psf/requests).
Updates `requests` from 2.32.5 to 2.33.0
- [Release notes](https://github.com/psf/requests/releases)
- [Changelog](https://github.com/psf/requests/blob/main/HISTORY.md)
- [Commits](https://github.com/psf/requests/compare/v2.32.5...v2.33.0)
---
updated-dependencies:
- dependency-name: requests
  dependency-version: 2.33.0
  dependency-type: direct:production
  dependency-group: uv
...

* chore(deps): bump simpleeval in the uv group across 1 directory ([`86ba4f0`](https://github.com/ossiq/ossiq/commit/86ba4f06a2934bb40478f7a1489cee5eaef0c3a9))
Bumps the uv group with 1 update in the / directory: [simpleeval](https://github.com/danthedeckie/simpleeval).
Updates `simpleeval` from 1.0.3 to 1.0.5
- [Release notes](https://github.com/danthedeckie/simpleeval/releases)
- [Commits](https://github.com/danthedeckie/simpleeval/compare/1.0.3...1.0.5)
---
updated-dependencies:
- dependency-name: simpleeval
  dependency-version: 1.0.5
  dependency-type: indirect
  dependency-group: uv
...

## v0.1.6 (2026-03-20)


### Feature

* feat: added package command to show package details in CLI (GH-18) ([`06191b3`](https://github.com/ossiq/ossiq/commit/06191b3e98e0120aa7efd8e7084163ae8be07453))
Added `package` command to show package details
in the console with transitive dependencies support
as well. Now, there's feature parity between HTML
and Terminal CLI.

* feat: added clearlydefined to main licenses information (GH-18) ([`e64ccb3`](https://github.com/ossiq/ossiq/commit/e64ccb3040b46ed0dae023b06264fa6022de543c))
ClearlyDefined.io is a project to collect and crowdsource
proper licensing information per package version. Now,
licensing information correctly provided in SPDX format.

* feat: simplified dependency panel design (GH-18) ([`c75b4e9`](https://github.com/ossiq/ossiq/commit/c75b4e9cd4f604c1d5964a1d713b4d37a7d8ffc5))
Simplified Dependencies Panel design to maximize
space and ergonomics.

* feat: licenses and transitive cves (GH-18) ([`e51f337`](https://github.com/ossiq/ossiq/commit/e51f337e98b57d1961845f312d6b22f8ba13a65c))
Dependencies licenses exposed for Dependency Detail panel
and in the report. Transitive CVEs also exposed next to
direct CVEs section.

* feat: added license from ClearlyDefined source (GH-18) ([`4849e70`](https://github.com/ossiq/ossiq/commit/4849e70f259d5811fe183894b568cbb8badb09df))
Added new source of information about Licenses in SPDX format
(ClearlyDefined) together with caching and updates to the
export model.

* feat: exposed license and purl fields (GH-18) ([`5b034e4`](https://github.com/ossiq/ossiq/commit/5b034e4b8d0cc1383441d24fe6af82431751e5bf))
Added license and purl fields to the export schema.
Note, that for PyPI license is a mess and needs to be
normalized in the future.

* feat: added OSV optimization with batch requests (GH-18) ([`d168bf7`](https://github.com/ossiq/ossiq/commit/d168bf78402830913bd9e780dbf7362b6ef1bd40))
Leveraged OSV API to perform batched requests instead
of per-package. Significantly improved performance.

* feat: added caching for Github and OSV (GH-18) ([`eb7d36b`](https://github.com/ossiq/ossiq/commit/eb7d36bcbda98d3976fea7af3f236c22a26fff4b))
Added requests-caching dependency to handle caching
for Github and OSV. Github is integrated, OSV is not.

* feat: updated dependency details dialogue and transitive explorer (GH-18) ([`5b51de5`](https://github.com/ossiq/ossiq/commit/5b51de530e93e754561e18cc6d15391d42bc4049))
Improved transitive dependency explorer with additional UX
when specific dependency is selected as well as designed
package details side panel. Refactored report to
open package details panel as well instead of direct
link to the registry.

* feat: added repo url/homepage url and package urls (GH-18) ([`a908788`](https://github.com/ossiq/ossiq/commit/a9087888f979d7cb00ec0432831201e80bebb2aa))
Extended schema with repo_url, homepage_url and
package_url of a package for more detailed information
about the package.

* feat: added version constraints, overwrites and aliases for NPM (GH-18) ([`f35143b`](https://github.com/ossiq/ossiq/commit/f35143b3fc359f518fe9680d68998efbe7bbfb31))
Added support of aliases in dependencies with multiple versions
of the same dependency support as well as overrides for NPM.
Aliases exposed via dependency_name property in export schema
and overrides just separately categorized as "overrides" category.
For PyPI added versions constraints, so it could be properly
highlighted in the frontend.

* feat: added new field version_constraint to PackageVersion (GH-18) ([`468be8d`](https://github.com/ossiq/ossiq/commit/468be8d87c401cdc4798fbaf3311d0dc00ef3838))
Added new field `version_constraint` to keep constraints of
a dependency. This is especially important for PyPI for explicit
upper bound version constraint which in combination with
version lag could indicate accumulated tech debt/risk exposure.
Added CSV schema version 1.1 to align with JSON schema version.
Added src/ossiq/domain/README.md with references to specs and
motivation behind certain features.

* feat: added filtering capability to explorer (GH-18) ([`02fdac7`](https://github.com/ossiq/ossiq/commit/02fdac706619589aaa1f7728a5681e268e07befc))
Added filtering by keyword (fuse.js), CVEs,
pinned and upper bound constrained versions.
Additionally, added legend and some UX help.

* feat: Mapping in dependency explorer (GH-18) ([`2a01db2`](https://github.com/ossiq/ossiq/commit/2a01db20ae946364d665c76ef3767b657323cad1))
Implemented exploration UI and UX for transitive dependencies,
handling of same dependencies by different packages as well
as CVEs highlight and pinned/upper version constrained dependencies.

* feat: transitive dependencies rendering code (GH-18) ([`4cce69b`](https://github.com/ossiq/ossiq/commit/4cce69bbca18ea59e90b43b621eb4e23f2a77008))
Initial iteration of transitive dependencies
rendering with D3.

* feat: introduced new export schema version 1.1 with transitive dependencies (GH-18) ([`dfa4492`](https://github.com/ossiq/ossiq/commit/dfa449284ee18c12c247f9766435bcc3f57edd75))
Introduced export schema 1.1 to cover use case with
transitive dependencies. Needed to render dependency
tree with D3 in frontend.

* feat: added support of transitive dependencies to the scan command (GH-18) ([`f2c027d`](https://github.com/ossiq/ossiq/commit/f2c027d5b1b7176229e1bbd53b3a8cf845072a6a))
Streamlined naming for ProjectVersion from generic dependencies to
declared_dependencies with aim to improve semantic meaning.
Added transitive dependencies traverse and extraction into
the scan command models. Additionally, renamed ProjectMetrics
to ScanResult to make it more semantically meaningful.
Added DESIGN.md file to track code-level gaps/improvements.

* feat: initial integration of Vue SPA and OSS IQ backend (GH-18) ([`50e7a2d`](https://github.com/ossiq/ossiq/commit/50e7a2df948492e8fbafb4b9f51254fb2849e179))
 - refactored Jinja2-based template to Vue-based SPA for scan command
 - removed Jinja2 templates and respective tags
 - reduced dependency on uow for scan-related commands to simplify
   project usage for MSR-specific research.

* feat: added initial frontend implementation for the OSS IQ report (GH-18) ([`cc4e62f`](https://github.com/ossiq/ossiq/commit/cc4e62fd323db00f7544832b48f53735f087c888))
Added two sections to the Vue-based app for the frontend:
 - Added Vue version of the current HTML-based report;
 - Added D3-based directed graph to represent transitive dependencies
Furthermore, created initial implementation to build frontend both
using hatch build hook and justfile command to maintain good
development experience.

* feat: strawmen reports for scan command and for transitive dependencies (GH-18) ([`113ef0c`](https://github.com/ossiq/ossiq/commit/113ef0c8ba427340f8e3e59e5b0448f2046d6ea6))
Added pretty much production-ready report for scan command and
strawmen implementation for transitive dependencies analysis
visualisation view with D3.

* feat: added frontend builder based on vue.js (GH-18) ([`fc6fded`](https://github.com/ossiq/ossiq/commit/fc6fdede22f03296f69cc936e7750fdea49cfa49))
Added VueJS application and build system to
build a self-contained SPA for HTML reports.
The ultimate goal is to generate SPA during
python package normal build process (facilitated
by Hatch) and distribute only built version.
Since there's attestation process happening,
distributed SPA would have same security
attributes as python package itself.
To provide best UX for the HTML report,
especially with introduction of Transitive
Dependencies, the tooling should have
enough capabilities to sustain development.

* feat: implemented dependency tree parsers for pylock and pip classic (GH-18) ([`4afa462`](https://github.com/ossiq/ossiq/commit/4afa462733c4ac12299edb778aaf49a667c97eb5))
 - Finilized implementaiton for pylock and pip classic requirements.txt
 - Modified tests respectively. Added test for dependency_tree.py interface

* feat: refactored tests and NPM package manager (GH-18) ([`620ed34`](https://github.com/ossiq/ossiq/commit/620ed3487b53c8aa3f076ac6020b16fadf240c13))
Refactored NPM package manager and tests to support
dependency tree structure.

* feat: refactored tests for uv and bug in dependency_tree parser (GH-18) ([`0ca1729`](https://github.com/ossiq/ossiq/commit/0ca1729e9a72d54f8ffe9dc6b9468ff461db301b))
Refactored/fixed tests for UV package manager dependencies parser
and small fix for categorization error in dependency tree.

* feat: introduced dependency tree parser (GH-18) ([`1c0b647`](https://github.com/ossiq/ossiq/commit/1c0b647d4d155917acc4f819bd41e868d594d556))
Implemented Dependency Tree abstract class and
implementations for UV and NPM (and NPM without lockfile).
Refactored Project service to work with new data structure.
Enhanced Depenency structure to work better with tree-like
structure.
WIP! Pylock is not finished as well as classic PIP is not
refactored yet.
Additionally, improved organization of pyproject.toml
in accordance with PEP735 and adjusted justfile respectively.


### Fix

* fix: fixed docs build workflow (GH-18) ([`72e5634`](https://github.com/ossiq/ossiq/commit/72e563455b5121df265d52d2201b270e9fd9a5a0))

* fix: fixed catalog: pnpm versioning in package.json (GH-18) ([`32e4a52`](https://github.com/ossiq/ossiq/commit/32e4a52a6b5dc25054a8d73fb5d0b0d1667f0584))
Fixed handling of pnpm artifacts (for an
example project @vue/core) to properly
handle `catalog:` version modifier.
Fixed request timeout for ClearlyDefined
due to large request size.

* fix: aligned behavior for transitive CVEs with Explorer view (GH-18) ([`0071804`](https://github.com/ossiq/ossiq/commit/007180453a8e88719966de31bcd804bbb4a76d7c))
Aligned transitive CVEs view in Dependency Details panel with
Explorer. Improved table layout slightly to fit license information.


### Refactor

* refactor: documentation migrated from mkdocs to sphinx (GH-18) ([`6ede725`](https://github.com/ossiq/ossiq/commit/6ede725b88d8292f2cf5ba89f2ff262c6c7c1912))
There's a mess with MkDocs support together with MkDocs-Material
folks who are hostages of the situation:
https://squidfunk.github.io/mkdocs-material/blog/2026/02/18/mkdocs-2.0/
Since this is just a beginning for OSS IQ, current
documentation is migrated to Sphinx with similar to
MkDocs-Material design.

* refactor: refactored scan function for better readibility (GH-18) ([`576e416`](https://github.com/ossiq/ossiq/commit/576e416addf58053c06eadb9241670775b18d003))
Refactored scan function for better readibility, fixed
tests for github/osv and project service.

* refactor: Refactored out dependency on pandas (GH-18) ([`932a174`](https://github.com/ossiq/ossiq/commit/932a174e04dd8f6ead9c710579e48d0a33331d30))
Removed the only piece of code dependend on pandas
to reduce dependencies from larger packages.

* refactor: refactored initial dependency tree parser (GH-18) ([`a5e6e1f`](https://github.com/ossiq/ossiq/commit/a5e6e1fb72d1d221e40119488203dea2e0929e4e))
Refactored initial implementation with packageName@version
keys and original unnecessary complexity.


### Documentation

* docs: updated README.md and fixed some mistakes in landing ([`b5baa3a`](https://github.com/ossiq/ossiq/commit/b5baa3aa078685868dd2d3253250a356f15ff875))

* docs: moved quality gates section next to try it out ([`c5abbf3`](https://github.com/ossiq/ossiq/commit/c5abbf3acfd0077e2b507949ffb16c92fbcdd92d))

* docs: added positioning to the landing page ([`a14595c`](https://github.com/ossiq/ossiq/commit/a14595cd8b0573ee4900b79c299c3fd768c693e1))

* docs: updated headline for the landing ([`00f3924`](https://github.com/ossiq/ossiq/commit/00f3924dc3a4d301d0e45d77f05e2ae50b01d189))

* docs: updated landing with better wording ([`9af3d58`](https://github.com/ossiq/ossiq/commit/9af3d5812a6daea8a5cdd37395126b9f88b3a902))
Improved some phrasing on the landing page,
simplified menu and removed redundant example.
Also, removed mentions of pnpm and poetry.

* docs: updated README to align with documentation (GH-18) ([`e49e683`](https://github.com/ossiq/ossiq/commit/e49e68364148a21aabbc6f56c98a28e5f3a9ac32))

* docs: finished documentation and updated landing (GH-18) ([`0f2cf65`](https://github.com/ossiq/ossiq/commit/0f2cf651a6de2c7f11e9825f17ba89ccb36cb544))
Finished documentation with the new tool Sphinx as well
as updated landing page for the tool. Aligned what is
currently implemented with what is on the landing. Removed
forward-looking references for now to clearly communicate
what value is already possible to unlock.

* docs: added reference documentation and updatd getting started (GH-18) ([`c8a2218`](https://github.com/ossiq/ossiq/commit/c8a2218cdefcbffc0b579a6143716ceb0c7ecee3))


### Chore

* chore: disabled docker image generation on publish and vscode setting ([`b80f8b0`](https://github.com/ossiq/ossiq/commit/b80f8b048e507b9391cdced98fb226d12b62d3cc))

* chore: updated frontend dependencies ([`d51dad9`](https://github.com/ossiq/ossiq/commit/d51dad9f822b138c90269d96f77ff6f71303386d))
Another demonstration why OSS IQ is needed -
around 10 dependencies were updated since
last week.

* chore(deps): bump undici ([`2c576f5`](https://github.com/ossiq/ossiq/commit/2c576f5fb2a9841c0d8a37446b5ac07ddadcfc1e))
Bumps the npm_and_yarn group with 1 update in the /frontend directory: [undici](https://github.com/nodejs/undici).
Updates `undici` from 7.22.0 to 7.24.4
- [Release notes](https://github.com/nodejs/undici/releases)
- [Commits](https://github.com/nodejs/undici/compare/v7.22.0...v7.24.4)
---
updated-dependencies:
- dependency-name: undici
  dependency-version: 7.24.4
  dependency-type: indirect
  dependency-group: npm_and_yarn
...

* chore: tests for clearlydefined and README updates (GH-18) ([`1f291f0`](https://github.com/ossiq/ossiq/commit/1f291f0d6334e9663e48fa0251f96a65454af6de))
Added sources used to README and added tests
for clearlydefined code.

* chore: updated frontend dependencies and some config to FE (GH-18) ([`38658e2`](https://github.com/ossiq/ossiq/commit/38658e2aae0ac80707d5d76cfe9ce87f867f6559))
 - updated all FE depndencies to the latest versions
 - changed green transitive descendant edges color to light blue
 - built frontend and placed as spa_app.html

* chore: Updated dependencies and fixed types (GH-18) ([`ad8bedd`](https://github.com/ossiq/ossiq/commit/ad8beddf2cb9bedc8c8f09f890af544380202360))
Updated packages using OSS IQ MCP server and
fixed typing (str, Enum -> StrEnum) as well as
fix frontend builder test.

* chore: simplified few places for future use (GH-18) ([`fe83c7b`](https://github.com/ossiq/ossiq/commit/fe83c7bbcbaa642c5ebc135496c81f80cd5d708a))
During development noticed that few places has
some type dependencies not needed for the use case.
Removed and added FIXME suggestion for gap in
implementation.

* chore(deps): bump cryptography in the uv group across 1 directory ([`de448fe`](https://github.com/ossiq/ossiq/commit/de448fee974b2afb9ea0ec3f8e869eb98b626c5a))
Bumps the uv group with 1 update in the / directory: [cryptography](https://github.com/pyca/cryptography).
Updates `cryptography` from 46.0.3 to 46.0.5
- [Changelog](https://github.com/pyca/cryptography/blob/main/CHANGELOG.rst)
- [Commits](https://github.com/pyca/cryptography/compare/46.0.3...46.0.5)
---
updated-dependencies:
- dependency-name: cryptography
  dependency-version: 46.0.5
  dependency-type: indirect
  dependency-group: uv
...

## v0.1.5 (2026-01-25)


### CI

* ci: fix duplicate assets record inside wheel archive (GH-5) ([`d29f4c8`](https://github.com/ossiq/ossiq/commit/d29f4c8ce3b909cf0cb6d485f8b8d19177795243))

## v0.1.4 (2026-01-25)


### Feature

* feat: initial Dockerfile implementation with documentation (GH-6) ([`e1068f9`](https://github.com/ossiq/ossiq/commit/e1068f97954731aca251a14b69eb7535046239c8))
Added initial Dockerfile implementation
and tested with colored and black-and-white output.
b/c of Rust dependency in common-expression-language
had to build two-phase (build, prod) Dockerfile.


### Fix

* fix: fixed test for csv schema validation and updated readme screenshot GH-5 ([`875a120`](https://github.com/ossiq/ossiq/commit/875a120269159870f2b09758293c9504eda81312))

* fix: aligned terminology with html report (GH-5) ([`7edf901`](https://github.com/ossiq/ossiq/commit/7edf90141c0b7821e3d6db4a6ebe60de155d449d))
Aligned terminology to be more sharp with each
metric collected for console report.

* fix: html templates in python package and template improvements (GH-5) ([`ce26cdd`](https://github.com/ossiq/ossiq/commit/ce26cdd2f5e94b581d03dbd72d69f348aaa8133b))
Fixed assets build for pypi package to include html report templates.
Additionally, improved wording and added date to HTML report for
better clarity.


### Documentation

* docs: updated docs with latest screenshots and console reports (GH-5) ([`e8f2733`](https://github.com/ossiq/ossiq/commit/e8f2733855bf82be18f51b9d77812ad58e8dc67a))
Updated all the screenshots, added sample report to the landing
and some other maintenance stuff.

* docs: finished first analysis and github actions tutorials (GH-5) ([`9c4bed5`](https://github.com/ossiq/ossiq/commit/9c4bed565d2e1e5bfd3ef22317b66385d1f9ebfd))
Updated Getting Started with slightly sharper framing and
finished two tutorials: First Analysis and Github Actions.
Added Google Analytics for the landing page.

* docs: updated getting started and landing (GH-6) ([`2c995a8`](https://github.com/ossiq/ossiq/commit/2c995a8311b34115d04079a829cec73d8725af17))

 - Updated Getting Started section with Export and Docker subsections
 - Updated Landing page with new HTML report screenshot

* docs(contribution): Updated CONTRIBUTING.md with latest changes (GH-11) ([`7a44238`](https://github.com/ossiq/ossiq/commit/7a44238093cca18cbccdd454383563feef6603e1))


### CI

* ci: added quality gate dogfood workflow (GH-5) ([`dfc7401`](https://github.com/ossiq/ossiq/commit/dfc74016cfe3359c44ee27e5e9ac9922bb071acc))
Created quality gate based on own tutorial
to threshould versions lag and fail on CVEs.

* ci: updated workflows for tests and release to docker hub (GH-6) ([`f1eba1b`](https://github.com/ossiq/ossiq/commit/f1eba1b794f8bb7fcfea1f61764d4c7091870619))

 - Added python 3.11-3.14 to test workflow
 - Added GA environment name to docker.yml


### Chore

* chore: removed python 3.10 from the list of supported versions (GH-6) ([`be2d64f`](https://github.com/ossiq/ossiq/commit/be2d64f533c45a32c8482bd32d78b9b833d32e52))
common-expression-language requires python 3.11+

* chore: Added RELEASE.md documentation (GH-11) ([`41ef530`](https://github.com/ossiq/ossiq/commit/41ef530e2f0605e2759797d8c0863f9a7c29b186))

* chore: fixed tip after the release (GH-11) ([`f57781b`](https://github.com/ossiq/ossiq/commit/f57781b2558e05b57d8d99a603ff6043a5d7eb28))


### Unknown

* unknown: Bump urllib3 from 2.5.0 to 2.6.3 in the uv group across 1 directory ([`e85bb3e`](https://github.com/ossiq/ossiq/commit/e85bb3e975f5015c6670aaa1369c4eef8ef60995))
Bumps the uv group with 1 update in the / directory: [urllib3](https://github.com/urllib3/urllib3).
Updates `urllib3` from 2.5.0 to 2.6.3
- [Release notes](https://github.com/urllib3/urllib3/releases)
- [Changelog](https://github.com/urllib3/urllib3/blob/main/CHANGES.rst)
- [Commits](https://github.com/urllib3/urllib3/compare/2.5.0...2.6.3)
---
updated-dependencies:
- dependency-name: urllib3
  dependency-version: 2.6.3
  dependency-type: indirect
  dependency-group: uv
...

* unknown: Bump virtualenv in the uv group across 1 directory ([`2cefc8b`](https://github.com/ossiq/ossiq/commit/2cefc8b6b75ae8633e71b9ab9061d9bca3e9d275))
Bumps the uv group with 1 update in the / directory: [virtualenv](https://github.com/pypa/virtualenv).
Updates `virtualenv` from 20.35.4 to 20.36.1
- [Release notes](https://github.com/pypa/virtualenv/releases)
- [Changelog](https://github.com/pypa/virtualenv/blob/main/docs/changelog.rst)
- [Commits](https://github.com/pypa/virtualenv/compare/20.35.4...20.36.1)
---
updated-dependencies:
- dependency-name: virtualenv
  dependency-version: 20.36.1
  dependency-type: indirect
  dependency-group: uv
...

## v0.1.3 (2026-01-15)


### Chore

* chore: fixed release.yml and added license to pyproject.toml (GH-11) ([`43e4bae`](https://github.com/ossiq/ossiq/commit/43e4bae0f603f0c71c7678db644589d3f909a083))

## v0.1.2 (2026-01-15)


### Feature

* feat: Added release.py script and release.yml GA workflow (GH-11) ([`ce6baeb`](https://github.com/ossiq/ossiq/commit/ce6baeb8b0f45628cb28467bd53e1752dfcffc03))
 - Added release.py script instead of python-semantic-release,
   which is confusing and doesn't work well with semi-manual
   release process I wanted to have initially.
 - Added release.yml Github Actions workflow with
   `release` GH Environment to work with PyPI
   Trusted Release with Release Attestation
 - Removed RELEASE.md in its current form, will
   add back newer version later.
 - Cleaned up pyproject.toml and justfile from
   python-semantic-release junk.


### Fix

* fix: added check for OSSIQ_GITHUB_TOKEN to release (GH-11) ([`2836b81`](https://github.com/ossiq/ossiq/commit/2836b81b505e9098c8b2decbcd1bc8ad8ee9e06a))
Added check to validate OSSIQ_GITHUB_TOKEN, otherwise
release.py fail on the last step (basically, broken state).

* fix: added explicit newline control to release notes (GH-11) ([`d2bfeef`](https://github.com/ossiq/ossiq/commit/d2bfeefd4f4db9c026cd7e8d860c1a6d7a16a515))
Added `**` character to explicitly control newline
character in git commit messages. This would be handy
to accurately generate changelog.

* fix: updated RELEASE.md to validate release process (GH-11) ([`68ae7c3`](https://github.com/ossiq/ossiq/commit/68ae7c36e3784ac13470299b4a2750c2669bae49))


### Chore

* chore: added twine to manually upload to pypi when needed (GH-11) ([`44a349e`](https://github.com/ossiq/ossiq/commit/44a349e06103fd7f8792b853a7f3efe97f75fe4b))

## v0.1.0 (2026-01-13)

### Feature

* feat: changed commit message for python-semantic-versioning

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`b4041e7`](https://github.com/ossiq/ossiq/commit/b4041e7e006ff35f44dbb921ae4f3e2ef8631573))

### Unknown

* Merge pull request #22 from ossiq/chore/GH-11--semantic-release-config

Chore/gh 11  semantic release config ([`fedaacd`](https://github.com/ossiq/ossiq/commit/fedaacd9ee78145a8960db53a925f431aa808ca1))


## v0.0.1 (2026-01-13)

### Chore

* chore: configure python-semantic-release for semi-manual release

Initial version of Release process. The idea is to keep it
as simple as possible and in semi-manual process, since
there&#39;s only one engineer to work on the project for now.

GH-11

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`e7e1167`](https://github.com/ossiq/ossiq/commit/e7e11678f6a376abc598a401a0684288f5d9a653))

### Unknown

* Merge pull request #20 from ossiq/GH-3--export-to-json-and-command-rebrand

GH-3  export to json and overview command rebrand ([`8b5ec76`](https://github.com/ossiq/ossiq/commit/8b5ec76470d0852974a96f0b0be11cec637b1d07))

* FIX: Fixed failing tests for CSV export

With help of Claude, refactored tests to
pass tests and be more precise with schema validation
tests. Requires additional review.

GH-3

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`d283d3c`](https://github.com/ossiq/ossiq/commit/d283d3cc0cd649629d0847dc0154c5cf088963c5))

* ADD: Added experimental CSV implementation with frictionless data standard

Added export to CSV with Tabular Data Package schema
https://specs.frictionlessdata.io/tabular-data-package/
to simplify data exchange when needed with OSS IQ.

There&#39;s schema validation functionality which is leveraged
just for testing and is not used during export operation.

Schemas are available alongside JSON schema in
`ui/renderers/export/schemas`.

Validation could be performed manually as well with
`uv run frictionless validate &lt;path_to_datapackage.json&gt;`

GH-3

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`2fb37d0`](https://github.com/ossiq/ossiq/commit/2fb37d0714516c5ce189358a851b123592ff9d39))

* MOD: Wrapped up JSON export functionality and prepared CSV export

Wrapped up implementation of JSON export as well as
added infrastructure to implement CSV export via tabular
package.

GH-3

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`aa7cf55`](https://github.com/ossiq/ossiq/commit/aa7cf55129012f7c800dff91714703109b8bdaf4))

* ADD: Added complete implementation of JSON exporter

 - Implemented export to JSON with JSONSchema and test
   to conform the schema and exported shape.
 - Refactored completely presentation layer and renamed it to
   `ui` as more straighforward way to comprehend. Simplified
   implementation of Console and HTML renderers.
 - Streamlined some argument naming and expected values,
   added usage of Literal instead of strings.
 - Added guideline for Claude to write tests using
   AAA Pattern (Arrange/Act/Assert) as well as
   other recommendations.

GH-3

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`97dee97`](https://github.com/ossiq/ossiq/commit/97dee9781c41293ca376b86f3e46fdd6cdc6c116))

* MOD: Refactored presentation to follow registry pattern

Refactored Presentation to follow pattern closer to
adapters/package_managers. The goal is to unify
patterns, so it is more manageable and easier
to comprehend. Additional goal is to lay groundwork
for the export command, so the implementation would
be a bit cleaner. Majority of the refactoring done
by Claude Code, but seems like it is pretty clean.

GH-3

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`e965250`](https://github.com/ossiq/ossiq/commit/e96525033258f226d79742ec31ea90347c6c1e09))

* MOD: Documented refactoring of overview to scan command

 - Fixed justfile, especially around integration tests
 - fixed documentation and README

GH-3

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`c4e63c1`](https://github.com/ossiq/ossiq/commit/c4e63c109d69dbdcb8402d7706ea618d924e3afd))

* MOD: Refactored overview command to scan

 - Refactored all the instances of overview command
   and renamed it to scan. Fixed wording.
 - Moved command parameters --presentation
   and --output to the scan command level.
 - Renamed output of project service to
   ProjectMetrics (ProjectOverviewSummary before).
   Fixed respective Jinja2 templates.

GH-3

Signed-off-by: Maksym Klymyshyn &lt;klymyshyn@gmail.com&gt; ([`c9c0843`](https://github.com/ossiq/ossiq/commit/c9c084359b2b9c87066de5385c3cf6f3c5a1752b))

* Merge pull request #15 from ossiq/GH-4-add-pypi-ecosystem

GH-4 add pypi ecosystem with uv, pylock.toml and plain requirements.txt ([`7eb5c0c`](https://github.com/ossiq/ossiq/commit/7eb5c0c0e929d1d6ff28fcd2a4c37722150ada37))

* FIX: fixed typos detected by copilot

GH-4 ([`0cb9e61`](https://github.com/ossiq/ossiq/commit/0cb9e6101c0b93f9f509a42c9f3b8cb14700faea))

* ADD: Added --registry-type option and changed behavior for --output option

Added --registry-type option to narrow down a specific registry for
case when two different ecosystem projects are in the same folder.

Changed --output option behavior, so that by default it would
generate overview_report_{project_name}.html in the current
directory, otherwise custom name would be used provided with
this option.

GH-4 ([`079a029`](https://github.com/ossiq/ossiq/commit/079a02930f60b7cf55923b9facca593f8d18b5cc))

* MOD: Updated test_api_github test

GH-4 ([`d45dcb1`](https://github.com/ossiq/ossiq/commit/d45dcb14d46573117f96e84f1bae45e06b4ac764))

* MOD: Reorganized pyproject dependencies and updated docs

Updated docs to clearly communicate what is possible and
what is not possible with the current implementation,
especially around PyPI ecosystem.

Reorganized dependencies in pyproject to have two
categories of optional dependencies: one is dev and
another one is docs to keep dependencies for documentation
and active development respectively.

GH-4 ([`ce87f41`](https://github.com/ossiq/ossiq/commit/ce87f41ca66da7e2d4deb2270cebe09fb471f344))

* MOD: Modified OSV database to align with types and generalized version sorting

Version sorting haven&#39;t worked properly due to two possible
inputs with the same properties. Refactored to use Generic Type
with respective possile inputs.

Refactored OSV CVEs list getter to return set of CVEs instead of
Iterator, since it would go to domain model and iterator
is not the best structure (at least from current understanding)
for this task. It will eventually end up in memory, so no point
streaming of it.

GH-4 ([`d5e20c3`](https://github.com/ossiq/ossiq/commit/d5e20c3733b55027fe51753f7ccbc971add3c6cb))

* MOD: Fixed linting issues with tests

GH-4 ([`edb2614`](https://github.com/ossiq/ossiq/commit/edb26143a408017304f47ca35e0485f38e23e4f1))

* MOD: Refactored requirements.txt parser

Initial implementation was overly verbose,
what claude offered was too granular Java-style
one condition/one method approach. Balanced out
to minimize if/continue branches.

GH-4 ([`a2ce15a`](https://github.com/ossiq/ossiq/commit/a2ce15a7629afa93544ab95bb6e340943d21d859))

* MOD: Fixed field name to align terminology

Changed field name from `package_manager` to
`package_manager_type` to align with other parts
as well as better represent its meaning, since
it contains not an instance of Package Manager, but
its type.

GH-4 ([`c00d076`](https://github.com/ossiq/ossiq/commit/c00d076f42e3f3c2a70f7ba659690f89ef0c43cf))

* MOD: Refactored Ecosystem term to Packages Manager

Ecosystem is not intuitive and doesn&#39;t reflect semantic
meaning of how it is  used throughout a project and rather
confusing.

GH-4 ([`99fbcfb`](https://github.com/ossiq/ossiq/commit/99fbcfbedfbba14ea057283752171fe08ae180e5))

* ADD: Added PIP classic tests and renamed pylock to pip

Added tests to cover PIP classic (claude generated) as well as
renamed pylock (since it&#39;s not a package manager) to pip.

Not there are two PIP implementations of adapters:
 - one for pylock PEP 751 modern standard
 - one for older requirements.txt files without pyproject.toml

GH-4 ([`b191b82`](https://github.com/ossiq/ossiq/commit/b191b8276bf9ac188b84b8427729ea2e368a907f))

* MOD: Removed black and added qa-integration command

Removed black since it conflicting with ruff. Ruff
is the way to format code for now for the project.

Added `qa-integration` command to justfile, so that
commands could be run against testdata/* sample projects.

GH-4 ([`cf008b6`](https://github.com/ossiq/ossiq/commit/cf008b688939f9ecc65d1f03c3e45bd7c31f1419))

* ADD: Added classic PIP requirements.txt support

requirements.txt is typically serves dual purpose:
intent (what was added by an engineer) and
a fact (result of pip freeze command). PIP classic
implementation assumes that input is result of
`pip freeze` command, so that it would reflect
what is installed currently in the python environment.

Intent use case could work also, but would be
more noisy, since there might be differences
introduced by resolved during pip install.

GH-4 ([`8cd21d9`](https://github.com/ossiq/ossiq/commit/8cd21d9006e8fc0efe3d77914eb1f1fec615397e))

* ADD: Added tests for domain version and adapters

Added tests, mostly generated with Claude for NPM, PyPI
and respective package managers. The idea behind is to
have some baseline with refactoring in the future.

GH-4 ([`8ba10da`](https://github.com/ossiq/ossiq/commit/8ba10dabc501bb42533f7695cf81761a281267d9))

* MOD: Adjusted presentation layer to accomodate PyPI

Adjusted presentation layer to support PyPI, especially
around categorizing difference significance between
versions (e.g. MINOR lag, MAJOR lag etc.)

Added CLAUDE.md context to help development with
Claude Code.

GH-4 ([`c9337ea`](https://github.com/ossiq/ossiq/commit/c9337ea20e6ddfc13be124c391e424da951ebdec))

* MOD: Modified versions and typing for some domain entities

Removed hardcoded semver dependency in versions: PyPI
infrastructure relying on PEP440 versioning standard which
is different from Semantic Versioning slightly.

Decision build-in to not support packages released before
2014 (when PEP440 was enforced).

Added support of pylock.toml (PEP751). The naming is PIP
as it is the most popular package manager and goes by
default with Python. There&#39;s no separation between
file format and package manager at the moment, so PIP
is good enough.

GH-4 ([`5df7068`](https://github.com/ossiq/ossiq/commit/5df706803f26b8f11ae8da84b3645a026dcb0ff8))

* MOD: Modified implementation of api_npm and api_uv

Simplified verbose implemenetation in api_npm.py and
fixed resource leaks in uv implementation.

GH-4 ([`70d6602`](https://github.com/ossiq/ossiq/commit/70d660212aedc83e70712a871868559404acab55))

* ADD: Added common-expression-language and pandas back to dependencies

Pandas needed to correctl parse human-readable data (potentially,
could be refactored out later).

Added common-expression-language (CEL) to constraint lockfile
schemas with human-readable rules, like:
  `&#34;version == 1 &amp;&amp; revision &gt;= 3&#34;`
So that there&#39;ll be some flexibility to cover more than
one version per handler for the future.

GH-4 ([`557dc77`](https://github.com/ossiq/ossiq/commit/557dc776ebc0159829728910d263541e3a018aec))

* MOD: Refactored UoW and Service to align with adapters

Refactored UoW and service to support new naming
and updated versions of initialization. Not much changes
needed, since most of it happened on the adapters level.

GH-4 ([`e2ab767`](https://github.com/ossiq/ossiq/commit/e2ab767e173e0df8384f8ded6980eb135ae098ca))

* MOD: Modified domain to support more complex Dependency representation

Added dataclass Dependency to keep both defined and installed versions
as well as support multiple categories of optional dependencies).

The idea is to use &#34;tags&#34; or &#34;labels&#34; UI elmeents to represent
categories inside report.

GH-4 ([`ce6f548`](https://github.com/ossiq/ossiq/commit/ce6f5484e64b5d22d9e9b80f33d20419dcaa3ecd))

* MOD: Finished refactoring of Registries

Moved out package management related functionality
out, only package registry communication left. Updated
interfaces to correctly follow naming.

GH-4 ([`82d2ce2`](https://github.com/ossiq/ossiq/commit/82d2ce2aadfbac64395a7445eb8af8ec478c753b))

* ADD: Added NPM package manager support with lockfiles

Added support for NPM package parser as well as
streamlined lockfile parsers and finished UV parser.

GHL-4 ([`79b826c`](https://github.com/ossiq/ossiq/commit/79b826ca6b4f116759b5df3a9270263392fe0b07))

* MOD: Fixed linting issues

This is result of `uv run just qa` command.
Need to streamline how to deal with it: probably
this command should be runned before each commit, since
it would produce useless diff (just linting).

GH-4 ([`85f9266`](https://github.com/ossiq/ossiq/commit/85f92661894f5a552a1af0a067185eba18429de6))

* MOD: Aligned some package versions for documentation

GH-4 ([`0c42ff4`](https://github.com/ossiq/ossiq/commit/0c42ff40b4f2d8c25dbb7302b0e7a486c9217dad))

* MOD: Refactored Project Unit of Work and respective service consumer

Refactored Project Unit Of Work (UoW) to reflect separation
between packages manager and packages registry. Now initialization
happening within UoW instance. Changed respective consumer
(project service).

Additionally, fixed some linting issues.

GH-4 ([`47f0fac`](https://github.com/ossiq/ossiq/commit/47f0fac6713090e2c1a2374aa9ee1cdf10ac9983))

* ADD/MOD: Introduced PyPi and UV package manager

Introduced adapters/package_managers to work with
different package managers (UV, NPM, Poetry in plans),
later on probably PNPM. The ultimate idea is that
there are much fewer registries in comparison to
package managers, hence should be treated differently.

Additionally, introduced new pattern of identifying
package manager base on project filename/lockfile
and pushed that logic into Package Manager implementation
itself. Supposedly, it would be easier to maintain/keep
localized.

GH-4 ([`7afe14e`](https://github.com/ossiq/ossiq/commit/7afe14ef952eb18b3b0c10ea05fbe0f13b833ae2))

* ADD: Added ecosystem domain entity

Added Ecosystem domain entity and adjusted
respectively other entities to split
Ecosystem (package registry) from Package
Manager (local tool). Currently,
Ecosystem term is not settled yet, might
be refactored to Package Manager to be more
intuitive.

GH-4 ([`17101be`](https://github.com/ossiq/ossiq/commit/17101beb41339f734e179234cd3c66ba131ff5bc))

* Merge pull request #14 from ossiq/GH-1-fixed-mkdocs-for-github-pages-custom-domain

MOD: Added custom domain name ossiq.dev ([`c22963d`](https://github.com/ossiq/ossiq/commit/c22963ddd2a5ae4c9de8094c4181b577b25f4ee6))

* MOD: Added custom domain name ossiq.dev

Added custom domain ossiq.dev instead of
github pages default domain which is a subfolder.

GH-1 ([`a1a991a`](https://github.com/ossiq/ossiq/commit/a1a991accfbb3a1518a4260281bf1a6cb028f08c))

* Merge pull request #13 from ossiq/GH-1-fixed-mkdocs-for-github-pages

MOD: Modified links to accomodate github pages ([`be12057`](https://github.com/ossiq/ossiq/commit/be12057e0d705194d269143c8d6018b48721762d))

* MOD: Modified links to accomodate github pages

The way github pages works is a bit different than
default configuration of MkDocs. Now fixed.

GH-1 ([`d1daaea`](https://github.com/ossiq/ossiq/commit/d1daaea0b1f0fb3c7202791140adb220aa4aeb43))

* Merge pull request #12 from ossiq/GH-1-documentation-workflow

Update checkout action and simplify workflow ([`505b6f7`](https://github.com/ossiq/ossiq/commit/505b6f76db69520bccc56b50e148c930f8a1462e))

* MOD: Modified github action to publish github pages

 - fixed material-mkdocs to align with the latest version
 - added recommended docs github action to publish docs
 - fixed mkdocs `info` plugin to not break mkdocs build

GH-1 ([`92a67a1`](https://github.com/ossiq/ossiq/commit/92a67a1ffa1d9d14598ff574e7d302b60d3ad282))

* Update checkout action and simplify workflow

Updated checkout action version and removed multi-line script. ([`a680d57`](https://github.com/ossiq/ossiq/commit/a680d570d7765b005388b900605afff4d8f5cc77))

* Merge pull request #2 from ossiq/GH-1--documentation

ADD: Added MkDoc and some initial configuration ([`6601bf2`](https://github.com/ossiq/ossiq/commit/6601bf2a428184538432320d8a3b7aa617a039d2))

* MOD: Cleaned Up PR Github Action

 - Cleaned up justfile to run proper commands
   as well as streamlined github action to leverage uv.
 - Added just to github actions
 - Added project uv sync
 - Fixed reference to just command inside just

GH-1 ([`38030b0`](https://github.com/ossiq/ossiq/commit/38030b0af73c3014cc0b601f62ae308e3123c439))

* MOD: Modified Readme to reflect landing content

Modified README.md to reflect what is in documentation
and landing.

GH-1 ([`0a29271`](https://github.com/ossiq/ossiq/commit/0a292710aba961fe36f07867635de632533f4808))

* MOD: Polished first iteration of Reference file

Polished first iteration of Refernce file:
removed full model descriptions, since there&#39;s
no way it would be possible to keep code
and documentation aligned without some
auto-generation tool. Additionally, described
version differences in version.py for further
reference

GH-1 ([`eab22d6`](https://github.com/ossiq/ossiq/commit/eab22d60528042fa8c841c8aeb6d4c38545d7485))

* MOD: Finalized initial draft of the documentation

 - finilized draft of documentation
 - finilized landing page and MkDocs configuration
 - aligned slogan everywhere

GH-1 ([`7d910cf`](https://github.com/ossiq/ossiq/commit/7d910cf709177168479655a53bbeabb5b1188021))

* ADD: Added first iteration of Getting Started

Added first iteration of Getting Started instruction.
Additionally, fixed use case for unpublished packages
as well as adjusted reports accordingly. Unpublished
packages now on the top of default priorities list.

GH-1 ([`262edad`](https://github.com/ossiq/ossiq/commit/262edadf289e3be8cdb5a3d400bec3ac0d17c3d9))

* fixup! MOD: Fixed unpublished package use case ([`165c81d`](https://github.com/ossiq/ossiq/commit/165c81daf0c1e7922b8d2b51ad19af264717f2db))

* MOD: Fixed unpublished package use case

Fixed some remaining accidental typing issues
and also added support for unpublished packages
from the NPM registry

GH-1 ([`219a61f`](https://github.com/ossiq/ossiq/commit/219a61f6f4f09e7246329061d85c4277b4133dc2))

* MOD: Fixed typing issues and redesigned settings access pattern

 - fixed remaning typing issues
 - refactored how to deal with Settings: leveraged
   Typer Context instead of &#34;global&#34; variable approach
   with wrong types

GH-1 ([`1ff4c69`](https://github.com/ossiq/ossiq/commit/1ff4c69eb44a186bbabb31e123b8ce3588240166))

* MOD: Reverted justfile commands and fixed some typign errors

 - with revert of `qa` command there are a lot of typing surprises.
   So far fixed 9 out of 35-ish.
 - reverted back Justfile command like test and qa which are actually
   useful and should be used.
 - removed unused/not needed AST-related code, would be needed
   later in the future.

GH-1 ([`ebbcf04`](https://github.com/ossiq/ossiq/commit/ebbcf04dc013a34ee983bcc2cc41db7ec5b49427))

* ADD: Added Landing and Explanation sections

 - Added Landing with more-or-less clear description, partially
generated with LLM.
 - Added Explanation section focused on audiences but with
   no links with the existing features (yet).
 - Setup for MkDocs

GH-1 ([`569d64f`](https://github.com/ossiq/ossiq/commit/569d64f5cfdde8db488d7e53d2269a735ba9d2bb))

* ADD: Added MkDoc and some initial configuration

Added MkDoc and few example files just to get a feeling.

GH-1 ([`62871bd`](https://github.com/ossiq/ossiq/commit/62871bd924672ea5a4a1cfa115dd51f9340e8158))

* ADD: Added AUTHORS and changed license to GNU AGPL v3 ([`5f97901`](https://github.com/ossiq/ossiq/commit/5f979019ab0b257477c392a3ef17c80d1343e965))

* ADD: Added CVE report to HTML

Added CVE report (count) with direct link to osv.org for now.

Next Steps:
 - Separate issue to abstract out OSV.dev
 - Refactor back CVE severity score instead of converstion to categories
   since there&#39;s apparently standard, so likely other source will be compatible
   or has clear conversion.
 - Add larger scores highlights above the table with report data (separate issue) ([`98e9a57`](https://github.com/ossiq/ossiq/commit/98e9a57380097967f61ea6d09a3e3185803c4c95))

* ADD: Added CVE from OSV.dev and integrated into Console report

Added CVE database and adapter for osv.dev, so that
quantity of CVEs could be displayed in the report. No
transitive dependencies reporting yet.

Next Steps:
 - Make sure theme is good in Light mode
 - Integrate CVEs into HTML report
 - Solidify CSV export, currently prototype implementation
 - Start adding tests ([`d800dc6`](https://github.com/ossiq/ossiq/commit/d800dc6ebe38d94ca57ec25ab53e573e11232cad))

* MOD: Major refactoring/rebranding from udpate_burden to ossiq

Python module renamed to ossiq for simplicity and
package/project renamed to ossiq-cli for nicer
naming and clarity. Requirements migrated to UV package
manager, so now there&#39;s uv.lock file.

Next Step:
 - add CVE repository from osv.dev ([`8cb55c5`](https://github.com/ossiq/ossiq/commit/8cb55c5fbefea7f525248609b19c90dcc75a2f8d))

* MOD: Added sorting by columns and export as CSV

Added sorting by any column (three modes: asc, desc and no sorting)
and download report data as a CSV file.

Next Steps:
 - Integrate CSV reports from Github
 - Make sure theme is good in Light mode ([`7bba605`](https://github.com/ossiq/ossiq/commit/7bba605f68fa898324793a0420e4d6300cae31c8))

* MOD: Added value filtering and initial sorting implementation

- Added filtering by all available columns as well as
  filters reset and search by substring
- Added initial implmenetation of sorting (naive)
- Hide report description by default;

Next steps:
 - Finish sorting by available columns
 - Implement CSV export
 - Make sure styling is consistent for Light and Dark modes ([`91e5d31`](https://github.com/ossiq/ossiq/commit/91e5d312f291e246a15cb5c777712271470cc1b0))

* MOD: Added basic filtering capability by range to the HTML report

Added basic filter capability (imperfect for now) with Vue and
some raw javascript. MVP implementation for Time Lag metric.

Next step:
 - Add by value filtering (Major/Minor etc.)
 - Add checkbox filtering (Production/Development) packages
 - Fix mobile (Tablet) markup and check Light Theme
 - Hide Legend by default ([`f12e06b`](https://github.com/ossiq/ossiq/commit/f12e06b7af5c78b057f5fabc52ab05bcef740f84))

* MOD: Added Releases Lag metric

Finished data-wise first iteration of the Overview command.
Added initial HTML markup and Vue app integration (via CDN)
for the HTML report.

Next Steps:
 - Implement filters for HTML report
 - Add filter for Dev/Non-dev dependencies ([`32a2571`](https://github.com/ossiq/ossiq/commit/32a257107c713607cb53acb8a319569ce2239a52))

* MOD: Refactored Project Overview records

Integrated versions diff instance into ProjectOverviewSummary
and sorted records by versions difference index first,
then by by Time Lag

Next Step:
 - Calculate difference in versions (Versions Lag)
 - Integrate Development Dependencies into HTML template ([`fe418cb`](https://github.com/ossiq/ossiq/commit/fe418cbbc3de3cc89538ed473695f8088ddc1409))

* MOD: Refactored highlight logic into filters and tags

Refactored logic into filters and tags, unified logic
to format &#34;human readable&#34; delta in days, so that
HTML and Console version produce same results.

Enhanced HTML template, added Material design icons experiment and
some boilerplate legend.

Next Steps:
 - Add lag in number of releases
 - Produce ProjectOverviewSummary with already sorted dependencies
   according to the sorting rules (Major releases first, then
   time lag threshold, then minor releases and the rest ([`3f2816e`](https://github.com/ossiq/ossiq/commit/3f2816eac03b3c7c12f00d4482a1d4c3e8f3cdf2))

* MOD: Added Jinja-rendered HTML report design

- Refactored HTML design for the Dependencies
  Lag report, added some fonts and meaningful header.
- Added Time Lag highlight (currently, red font) for
  dependencies over the specified threshold.
- Added `output_destination` setting, but not
  impelmented yet the function. The purpose would
  be to store HTML report to the specified location.
- Renamed config.py to settings.py to align with the
  classname/easier to remmeber during development to which
  file switch for the configuration.
- Moved all help messages to messages.py to cleanup
  cli.py a bit.

Next steps:
 - Finish HTML report with the project info and
   short aggregated summary on the top.
 - Add intelligent versions lag description
   to the table, for example &#34;2 patch, 2 minor, 1 major&#34;
 - Add highlight to the table rows for the lagging
   dependencies. ([`148e905`](https://github.com/ossiq/ossiq/commit/148e905c6a08cf6de5d1d1ce78b6fbb0f882c30b))

* MOD: Finished segregation by prod/dev packages and non-zero exit code

Added segregation in console table between prod/dev packages
as two separate tables as well as added --production flag to
focus only on production packages.

Additional nice feature is to exit with non-zero exit code in
case there are packages older than specified threshold, so that
overview could be build into CI/CD pipeline under a PR and
drive behaviors to keep packages updated.

Next Steps:
 - Add HTML view of the same info
 - Add JSON view of the same info ([`755d68d`](https://github.com/ossiq/ossiq/commit/755d68dd8f4712c969fa847b15e9dc5a8290b3cd))

* MOD: Added lag theshold to highlight packages outside lag

Added basic implementation of the lag highlight code, parameters
to the command and formatting.

Refactored factories to be simple function, no need to maintain
class.

Added a function to parse vague time delta (e.g. 3m ), but
there&#39;s clear idea how to convert it to exact number.

Next steps:
 - refactor vague parsing time delta function to calculate precisely;
 - control exit code depends on the lag threshold and production flag
 - write better help functions
 - renamte package to the new name, write good readme. ([`9ea75f3`](https://github.com/ossiq/ossiq/commit/9ea75f3421dd14947d0b2c383c1133c6933ccef2))

* MOD: Finished overview command with time lag

Finished overview command with versions overview
and Time Lag formatted.

Next Step:
 - Add threshould in days when to return non-zero exit code, so that
   this information could be included into CI/CD pipeline. ([`4494fe2`](https://github.com/ossiq/ossiq/commit/4494fe2ba0f65e3be2a66a2b5d2579ea9d9828be))

* MOD: Finished initial implementaiton of aggregated changes

Finished initial implementation of changes aggregation logic
in Service Layer (service/common/package_versions), stuck
a bit with Version date. By default there&#39;s no date provided
from the NPM API response related to Package Info, so
probably woudl need to requrest versions separately.

Next Steps:
 - Figure out how exactly versions works from NPM perspective.
   Seems like there&#39;s direct connection with the repository
   unlike PyPi infrastructure where published version at least
   used to be completely independent.

 - Finish versions aggregation, so that Overview command
   could be finished. ([`dc930ee`](https://github.com/ossiq/ossiq/commit/dc930ee4255a136fb1bb01e1ab10fd7c8acb6875))

* MOD: Added presentation layer and initial implementation of overview

Added presentation layer and ability to support multiple
presentation methods. At least HTML should be added later.

Also, initial implementation of UoW for the Project Overview
alongside some additional details.

Next step: Finish Project Overview command with
respective high level minimal metrics like version lag. ([`b7d9aac`](https://github.com/ossiq/ossiq/commit/b7d9aac469d457cad115025b34a1cbff704f0d22))

* MOD: Finished initial implementation of DDD-like architecture

Finished DDD-like (or clean architecture like) architeceture
with complete implementation of NPM and Github as well
as redesigned Project Unit of Work and service.

Next step: generate Project Overview service response
and show it in a nicely formatted table/complete
project overview command. ([`1b6fcbc`](https://github.com/ossiq/ossiq/commit/1b6fcbcc93c12008f3eff8476b5d9f8693109cff))

* ADD: Added UoW project and respective infrastructure

Few architectural decisions:
 - unit of work for packages doesn&#39;t make sence by itself
   without project. And UoW purpose is atomicity
   which is not needed for now at all. Keeping UoW
   for a project just for the future convenience if
   caching layer would ever needed (to prevent from
   partial caching).
 - project adapter is not needed either b/c it would
   always go hand to hand with Package Registry
   API/implementation, so it makes sense to keep them
   together. For now there&#39;s not much sophistication
   expected from the Project reader itself.
 - repository provider abstraction doesn&#39;t make
   sense to initialize at UoW level, since it&#39;s
   specific to a particular package, hence
   would need to be instanticated for each.

Next step:
 - Design full service to pull installed packages info
   and return some useful metrics about its current state. ([`ea7cdf3`](https://github.com/ossiq/ossiq/commit/ea7cdf3b35ba2b8799dd9276949e57f023acf1f4))

* ADD: Added NPM registry abstraction and extended UoW

Added NPM registry abstraction with factory similarly
to the Github repository and extended UoW to
initialize.

Next step would be to abstract out local project,
seems like the packages situation with Python
became a bit more complex with uv/PEP 621. ([`eb7b3d9`](https://github.com/ossiq/ossiq/commit/eb7b3d96473fa62cbdb28ef81d0fd49ecac79610))

* MOD: MVP of Unit Of Work with Service Layer

Attempt to follow Cosmic Python approach with
kind of Clean Architecture abstractions using
Factory to abstract Github Client (and NPM eventually)
and Unit of Work pattern to isolate clients initialization.

No tests yet, but feels like it&#39;s coming.

Next step is to abstract out NPM and repeat
same MVP as without redesign. ([`27470d6`](https://github.com/ossiq/ossiq/commit/27470d606f64f629eb5ff3e0e4a3cff063ea6455))

* MOD: Chores related to models design

Initial implementaion of the interaction (MVP) is
working but barely maintainable. Especially
potential to add PyPi. Refactored to something
similar to Service Layer architecture for now,
at least models are in the dedicated space and
API clients interaction now have own interface
to follow. ([`9d6b69e`](https://github.com/ossiq/ossiq/commit/9d6b69e70e3d9e5acb472f81943b203f247b85a2))

* MOD: Added doc how to run overview

Added documentation how to run the tool with hatch
in development mode. ([`bf874d0`](https://github.com/ossiq/ossiq/commit/bf874d027c60873d78951ea8698cb47f43c59222))

* MOD: Simplified implementation in versions difference

Simplified implementation of identifying difference
between versions and fixed some __repr__ leftovers
after attribute rename. ([`eff09c2`](https://github.com/ossiq/ossiq/commit/eff09c24167011544fb12c47af3ba603cc63a7fb))

* MOD: Finished with package and source code changes aggregation

Finished implementation of the pulling meta information about
versions as well as detecting difference (in commits) between
installed and consequtive versions for a NPM package and Github
repository.

Next stop is to create an overview of what is currently
goint on version-wise as well as code age and summary of
the newer changes. ([`a2a7d88`](https://github.com/ossiq/ossiq/commit/a2a7d88c4d8300180131664398afeb458d3bb23c))

* MOD: Added settings to the tool and some more github logic

Added settings to set github_token globally when needed
and some additional logic about pulling versions caused
mismatch between what was released and what was
published. Example is i18n-node, where
there is 0.15.0 release and the next one is 0.15.2, while
NPM contains 0.15.1. We would need to resolve divergence
somehow later. ([`93dcf4f`](https://github.com/ossiq/ossiq/commit/93dcf4f182a251ab55ddb478c946cf68dab46ea1))

* MOD: Finished source code versions and package versions loading

As per idea in the previous commit, limited loaded version
just fot the ones needed to calculate difference between
what is installed and the latest package release. Added
support for Github pagination and both Github releases
and Github tags based on Github API. ([`b3b7c6e`](https://github.com/ossiq/ossiq/commit/b3b7c6ee37d1a1ee02ed080d5553d640adb53a9f))

* MOD: Added github versions and npm versions pulling logic

Added NPM versions pulling logic and respective data structures
as well as pulling releases (completed) and tags. Current blocker
is combination between pagination and page limits. As an example,
luxon library has pretty large amount of tags and default
quantity returned is 30 tags. This is not enough to correcly
match versions registered at NPM and tags loaded from Github.

Additionally, designed structures to define Version
from this tool perspective which is combination between
data from the registry (like NPM) and low-level
data available in source code repository provider (github).

NOTE: as an idea to try is to actually load no more than
difference between what is installed and what is available,
hence likely one-two pages loaded would be more than enough. ([`0918b80`](https://github.com/ossiq/ossiq/commit/0918b809889ef3927343bd45b5594ee2561bd53a))

* MOD: Factored in public package info

Factored in public package info (currently, for NPM),
added some useful abstractions and organized code
around possibility to perform analysis both on
PyPi and NPM. Implemented NPM only for now.

Moved AST code changes analysis into code subfolder. ([`f4b501e`](https://github.com/ossiq/ossiq/commit/f4b501ea426ff4336482d6e137c715aa9e3a5095))

* ADD: Initial commit with pypi package tools

Initial commit with pypi package infrastructure
and some experiments around AST parsing. ([`15b27df`](https://github.com/ossiq/ossiq/commit/15b27df3c7491c341656b07981f48da25175e7b0))

* Initial commit ([`659ccd4`](https://github.com/ossiq/ossiq/commit/659ccd4a54c7490eb621c4c68ada331c1c487ed1))

* Initial commit ([`b1ac852`](https://github.com/ossiq/ossiq/commit/b1ac8524f4cb8e2e57b4fdc09753c952b39747db))
