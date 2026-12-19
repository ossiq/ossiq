from ossiq.domain.common import DegradeReason

HELP_TEXT = """
Dependency health and update tool for NPM and PyPI projects.

Run `ossiq` (or `ossiq status`) from your project directory for an overview.
Use `ossiq plan` to see what would change, `ossiq apply` to execute updates.
"""

HELP_LAG_THRESHOULD = """
Time delta after which a package is considered to be lagging to highlight in the report.
Supported units: y/m/w/d/h, default: d (days).
"""

ARGS_HELP_DEBUG = "Enable debug logging output (logging module). Overrides OSSIQ_DEBUG env var."

ARGS_HELP_SILENT = (
    "Show one spinner line while a scan runs, in place of the step list. "
    "`upgrade` runs this way unless you pass --show-progress. Overrides OSSIQ_SILENT env var."
)

ARGS_HELP_GITHUB_TOKEN = """Github Token to increase requests limits"""
ARGS_HELP_GITHUB_AUTH = """GitHub login: 'auto' offers a device-flow login when no token is found, 'off' never does"""
ARGS_HELP_GITHUB_CLIENT_ID = """Client ID of the GitHub OAuth app used for login (public, not a secret)"""
ARGS_HELP_CONFIG = (
    """Path to a config file with OSSIQ_* values (default: ~/.config/ossiq/config; ~/.ossiq/config is also read)"""
)
ARGS_HELP_CACHE_DESTINATION = """Directory where cache will be stored (default: ~/.config/ossiq/cache.sqlite3)"""
ARGS_HELP_CACHE_TTL = (
    "For how many hours cached responses are kept. Registry and OSV responses are kept for at most 30 minutes."
)
ARGS_HELP_OUTPUT = """Destination where to generate output"""

HELP_PRODUCTION_ONLY = """
Exclude non-production packages. Default: false
"""

HELP_STATUS_FULL = """
List every dependency in a wide table (versions, update mode, lag, maintenance state, CVEs,
EPSS, source and build levels) with notes under each row. Default: only packages that need
action, in a compact table.
"""

HELP_REGISTRY_TYPE = """
Specify which project registry type (ecosystem) to use. Default: None. Possible options: npm, pypi
"""

HELP_SCHEMA_VERSION = """
Export schema version. Default: latest. Possible options: 1.5, 1.6, 1.7, 1.8
"""

HELP_EXPORT_FULL = """
Export the full report: every transitive package, the dependency tree, provenance URLs and the raw
upstream signals. Default: the standard report - every direct dependency, the transitive packages
that need attention, and the fields needed to decide what to do.
"""

WARNING_MULTIPLE_REGISTRY_TYPES = """
`{project_path}` contains multiple registry types. Use `--registry-type` option to narrow it down
"""

# The inspected filenames come from the adapters themselves (api.inspected_manifests), so this text
# never has to be kept in step with which adapters exist.
HINT_NO_PACKAGE_MANAGER = (
    "Inspected {inspected}; found: {found}. "
    "A pyproject.toml alone needs either a lockfile (uv.lock, pylock.toml) or a non-empty "
    "[project].dependencies section - a Poetry-only manifest ([tool.poetry.dependencies]) "
    "isn't supported yet."
)

ERROR_EXIT_OUTDATED_PACKAGES = """There are libraries with outdated versions:
exiting with non-zero exit code
""".replace("\n", " ")

HELP_PACKAGE_NAME = """
Name of the package to inspect. Exact match against the package name or its alias (case-insensitive).
"""

HELP_IGNORE_PACKAGE = "Exclude package from solver recommendations (repeatable)."

HELP_ALLOW_PARTIAL = (
    "Accept a result built on incomplete data. Only --update-strategy security/deprecation refuse "
    "one: without vulnerability data their 'nothing to do' is indistinguishable from a clean project."
)

IGNORE_REASON_NON_REGISTRY = "not on npm registry (git/URL source)"
IGNORE_REASON_IGNORE_FLAG = "excluded via --ignore"
IGNORE_REASON_REGISTRY = "the registry did not return it: {cause}"

# Why a registry refused every request, named from where its credential comes from. `{prefix}` is the
# `//host/path` an `.npmrc` keys a token by, and `{source}` where the login was read from.
HINT_REGISTRY_NO_TOKEN = (
    "No `.npmrc` line sets a token for this registry. Add `{prefix}/:_authToken=<token>` to your user `.npmrc`."
)
HINT_INDEX_NO_LOGIN = (
    "No login is set for this index. Put it in the index URL (`PIP_INDEX_URL=https://__token__:<token>@host/simple`), "
    "set `UV_INDEX_<NAME>_USERNAME` and `UV_INDEX_<NAME>_PASSWORD` for a named uv index, "
    "or add the host to your `~/.netrc`."
)
HINT_REGISTRY_TOKEN_UNSET = "{source} names `{variable}`, which is not set. Set it and run again."
HINT_REGISTRY_TOKEN_REFUSED = (
    "The registry refused the login from {source}. Check that it is current and can read these packages."
)

WARNING_REGISTRY_LEFT_OUT = (
    "Not returned by the registry, so left out of this report with no update recommendation: {names}."
)
WARNING_PRIVATE_NOT_CHECKED = (
    "Private packages are not checked against public advisories, so a clean result for them means nothing: "
    "{names}. To check them, add `osv` to `registries.share-private-names-with` in `.ossiq.yaml`."
)
WARNING_REQUIREMENTS_UNREAD = (
    "The index gave no dependencies for {names}, so updates that move them, or that they constrain, "
    "were checked without them. Run with `--debug` to see why."
)
WARNING_REGISTRY_MOVED = (
    "Installed from another registry than your config asks now: {names}. "
    "The versions in your lockfile might not exist there."
)
WARNING_INSTALLED_NOT_IN_REGISTRY = (
    "The registry does not list the installed version of {names}: it may be blocked or removed there."
)

# What each failure cause means in a sentence a user can act on. `partial` alone never said
# whether three repositories had been renamed or the quota had run out - the two call for very
# different responses, and one of them is not the user's problem at all.
DEGRADE_REASON_LABELS: dict[DegradeReason, str] = {
    DegradeReason.NOT_FOUND: "not found (renamed, deleted or private)",
    DegradeReason.RATE_LIMITED: "rate limited",
    DegradeReason.UNAVAILABLE: "unreachable after retries",
    DegradeReason.UNAUTHORIZED: "refused the login (check the token)",
    DegradeReason.REJECTED: "refused (no read access, or blocked by policy)",
    DegradeReason.EMPTY_RESPONSE: "answered with no data",
    DegradeReason.ABORTED: "skipped after the run was cut short",
    DegradeReason.UNKNOWN: "failed",
}

HELP_PIN_ALL = "Write exact ==version specifiers for every updated direct dependency."

HELP_REWRITE_VERSIONS = "Include already-pinned (==x.y.z) dependencies in the plan and rewrite their pinned version."

ARGS_HELP_CUTOFF_DATE = (
    "Treat versions published after this ISO date (e.g. 2026-05-01) as invisible. "
    "Translates to 23:59:59 UTC of that date. Overrides OSSIQ_CUTOFF_DATE env var."
)
ARGS_HELP_COOLDOWN_PERIOD = (
    "Versions younger than this many days receive a freshness soft-penalty in the solver "
    "(default: 7). Overrides OSSIQ_COOLDOWN_PERIOD env var."
)
ARGS_HELP_STABILITY = (
    "Measure upstream repository stability and maintenance state (default: on). Read from changelog IQ "
    "unless --disable-ossiq-api is set; measured on this machine it costs two GitHub requests per "
    "direct-dependency repo (commit sample + README deprecation scan), so disable it with "
    "--no-stability where the API quota is tight. Overrides OSSIQ_STABILITY env var."
)
ARGS_HELP_DISABLE_OSSIQ_API = (
    "Never call changelog IQ (api.changelogiq.dev): measure maintenance on this machine from GitHub, "
    "which is slower and spends your GitHub quota, point `ossiq upgrade` at the registry's "
    "version history instead of a changelog, and skip the look-alike name check of `ossiq check` and "
    "`ossiq add`. --cutoff-date always measures maintenance on this "
    "machine. Overrides OSSIQ_DISABLE_OSSIQ_API env var."
)
ARGS_HELP_STABILITY_CACHE_TTL = (
    "For how long GitHub stability data (commits, activity, README) is cached, in hours "
    "(default: 168, i.e. 7 days). Overrides OSSIQ_STABILITY_CACHE_TTL env var."
)
ARGS_HELP_HTTP_POOL_SIZE = (
    "Connections kept open to each server OSS IQ reads, shared by its parallel requests to that server "
    "(default: 16). Overrides OSSIQ_HTTP_POOL_SIZE env var and the project's http.pool-size."
)
ARGS_HELP_STABILITY_RESPONSIVENESS = (
    "Compute the engagement-flow trend of the maintenance model from a batched GitHub GraphQL "
    "query over a 180-day window (~2-6 requests per direct-dependency repo). Applies only when "
    "maintenance is measured on this machine (--disable-ossiq-api or --cutoff-date); changelog IQ's "
    "verdict already includes it. Requires a GitHub token; defaults on when one is set, off "
    "otherwise. Overrides OSSIQ_STABILITY_RESPONSIVENESS env var."
)
ARGS_HELP_PROBE_RUNTIME = (
    "Detect the actually-installed Python/Node/npm/pnpm runtime (default: on), preferred over the "
    "project's declared engine floor when checking recommendation compatibility. Runs a few local "
    "subprocess/file probes (timeout 3s each, never blocks a scan on failure); disable with "
    "--no-probe-runtime for CI/sandboxed environments or to compare only against the declared "
    "floor. Overrides OSSIQ_PROBE_RUNTIME env var."
)

ARGS_HELP_ENGINE = (
    "The runtime version the project actually runs on, as ENGINE=VERSION (e.g. node=20.11.0 or "
    "python=3.11); repeatable. Replaces the --probe-runtime probe for that engine, and is still "
    "held to the project's declared floor (engines / requires-python)."
)

HELP_INFO_COMMAND = """
Deep-dive into a single package: drift status, dependency tree trace, policy compliance,
security advisories, and transitive dependency CVEs.
"""

ERROR_PACKAGE_NOT_FOUND = """
Package `{package_name}` not found in the project dependency tree.
"""

HELP_PLAN_COMMAND = """
Show solver-recommended package version changes without making any changes.

Use `--pin-all` to write exact ==version specifiers for updated deps.
Use `--rewrite-versions` to also include PINNED (==x.y.z) deps that are otherwise frozen.
Use `--override pkg==version` to force an exact version, bypassing the solver and cooldown.
Use `--update-strategy` to pick which tier of the update pyramid to target (default: standard).
"""

HELP_APPLY_COMMAND = """
Apply solver-recommended updates in-process with rollback on failure.

Shows the plan first and prompts for confirmation (use `--yes` for CI). A second confirmation
covers any update that widens the declared version constraint or carries a known API break.
"""

HELP_PLAN_NO_RECOMMENDATIONS = "No updates recommended — the solver found all packages are already at optimal versions."

HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER = "No packages need updates under --update-strategy {tier} — nothing to do."

HELP_UPDATE_STRATEGY = (
    "Which tier of the update pyramid to target: security, deprecation, standard (default), "
    "latest, cutting-edge. Each tier is a strict superset of the one below — see strategy/README.md."
)

HELP_STRATEGY_OVERRIDE = (
    "Run one package at a different tier than --update-strategy: pkg=tier (repeatable). "
    "E.g. --strategy-override lodash=cutting-edge."
)

ERROR_STRATEGY_OVERRIDE_IGNORE_CONFLICT = (
    "Cannot both --strategy-override and --ignore the same package(s): {packages}."
)

WARNING_STRATEGY_OVERRIDE_UNKNOWN_PACKAGE = (
    "--strategy-override {package}: package not found in the dependency tree — ignored."
)

WARNING_STRATEGY_OVERRIDE_SHADOWED_BY_OVERRIDE = (
    "--strategy-override {package}: ignored — --override forces an exact version for this package."
)

HELP_PLAN_HIGHER_TIER_FOOTER = "{count} more update{plural} available under --update-strategy {tier}."

HELP_PLAN_ACKNOWLEDGE_CONFIRM_HEADER = (
    "The following updates need explicit acknowledgement - they widen the declared version "
    "constraint (authorized by --update-strategy {tier}), or carry a known API/module-system break:"
)

HELP_OVERRIDE_PACKAGE = (
    "Force a package to an exact version, bypassing the solver and the cooldown: --override pkg==1.2.3 "
    "(repeatable). Direct deps get their specifier rewritten; transitive deps get a persistent override entry."
)

ERROR_OVERRIDE_SPEC_INVALID = (
    "Invalid --override value `{value}`. Expected format: package==version (e.g. lodash==4.17.21)."
)

ERROR_OVERRIDE_DUPLICATE = "Conflicting --override values for `{package}`: specify each package only once."

ERROR_OVERRIDE_IGNORE_CONFLICT = "Cannot both --override and --ignore the same package(s): {packages}."
ERROR_PACKAGE_HELD = "{package} is held in .ossiq.yaml: {reason}. Delete its entry under upgrade.holds to move it."

ERROR_OVERRIDE_UNKNOWN_PACKAGES = (
    "--override target(s) not found in the dependency tree: {packages}. Check the spelling, or remove the override."
)

WARNING_OVERRIDE_VERSION_UNKNOWN = (
    "--override {package}=={version}: version not found in the registry — install may fail."
)

WARNING_OVERRIDE_PAST_RELEASE_CUTOFF = (
    "--override {package}=={version}: published after the {setting} cutoff — the package manager will refuse "
    "to install it until the cutoff passes."
)

WARNING_OVERRIDE_PAST_RELEASE_CUTOFF_EXEMPTED = (
    "--override {package}=={version}: published after the {setting} cutoff — adding it to {exception_setting} "
    "so it installs."
)

WARNING_OVERRIDE_AMBIGUOUS_ALIAS = (
    "--override {package}: the project declares it under several manifest keys ({aliases}), which "
    "install as separate copies. Only one can be forced — name the key instead to pick it."
)

HELP_PLAN_FORCED_WARNING = (
    "Forced versions (--override) bypass solver compatibility checks and the cooldown period. "
    "OSS IQ has not verified these versions satisfy parent constraints — review and test before shipping."
)

HELP_PLAN_NEW_DEP_FRESH_WARNING = (
    "⚠ new dependencies younger than the {days}-day cooldown — the cooldown hold does not apply to packages "
    "entering your tree for the first time; review them before applying."
)

HELP_PLAN_NEW_DEP_HELD_BY_MANAGER = (
    "{manager} installs new dependencies under the {days}-day cooldown: it picks an older release where the "
    "version range allows one."
)

HELP_PLAN_CONVERGENCE_NOTICE = (
    "Applying this plan re-resolves the dependency tree, which can surface further updates. "
    "Re-run `ossiq plan` after `ossiq apply` to evaluate the updated tree."
)

HELP_PLAN_PASSES_NOTICE = (
    "Installs in {total} passes: an installed package's peer range would otherwise clash with the tree "
    "while it is half updated."
)

HELP_PLAN_PASS_HEADER = "Pass {number} of {total}"

HELP_PLAN_PASS_ORDER = "before {peer} {peer_version}: {requirer} {requirer_version} peer-requires {spec}"

HELP_PLAN_PASS_UNRESOLVED = (
    "⚠ {requirer} and {peer} cannot be told apart in time; they share a pass, and the install may fail."
)

HELP_APPLY_PASS = "Pass {number} of {total}"

HELP_PLAN_HELD_FOR_COOLDOWN_HEADER = (
    "Held for cooldown — newer versions exist but are younger than the {days}-day cooldown:"
)

HELP_PLAN_HELD_FOR_WIDENING_HEADER = "Requires constraint widening — a newer version exists outside the declared range:"

HELP_PLAN_HELD_BY_USER_OVERRIDES_HEADER = (
    "Held by overrides you wrote — OSS IQ never rewrites those; update or remove them to let these through:"
)

HELP_PLAN_HELD_BY_PEERS_HEADER = (
    "Held by peer dependencies — newer versions exist, but an installed package's peer range rules them out:"
)

HELP_PLAN_HELD_BY_POLICY_HEADER = (
    "Held by your supply-chain policy — newer versions exist, but the policy in .ossiq.yaml rules them out:"
)
HELP_PLAN_HELD_BY_CONFIG_HEADER = "Held by .ossiq.yaml — delete the entry under upgrade.holds to release it:"

HELP_PLAN_PEER_REPAIRS_HEADER = (
    "Repairs unresolved peers — installed only out of their requirers' reach; added where their requirers resolve them:"
)

HELP_STATUS_PEER_MISSING = "↳ missing peer {package} {spec}: nothing installed where this package looks for it"

HELP_STATUS_PEER_OUT_OF_REACH = (
    "↳ {optional}peer {package} {spec} is installed only out of reach ({versions}); this package cannot load it"
)

HELP_STATUS_POLICY_VIOLATION = "↳ policy: {reason}"

HELP_STATUS_COOLDOWN_HOLD = (
    "↳ {version} is {age_days} days old; nothing older to move to before the {days}-day cooldown"
)

HELP_PLAN_HELD_BY_PACKAGE_MANAGER_HEADER = (
    "Held by {setting} — newer versions exist, but the package manager refuses releases published after its cutoff:"
)

HELP_STATUS_PACKAGE_MANAGER_HOLD = (
    "↳ {version} was published after the {setting} cutoff ({cutoff}); nothing older to move to"
)

# An index that sends no upload times (PEP 503 HTML): waiting never lets the release through.
HELP_STATUS_PACKAGE_MANAGER_UNDATED_HOLD = (
    "↳ {version} has no upload time on its index, which {setting} refuses; nothing older to move to"
)

HELP_CUTOFF_HELD_FIX_HEADER = "CVE fixes past the {setting} cutoff{cutoff}:"

HELP_CUTOFF_HELD_FIX = "{package}  {installed} → {version}  fixes {fixes}"

HELP_CUTOFF_HELD_FIX_HINT = "To exempt only those releases in {exception_setting} and install them, run:"

HELP_UPGRADE_CUTOFF_HELD_FIX_PROMPT = (
    "{package} {installed} has {fixes}. The fix, {version}, was published after your {setting} cutoff "
    "({cutoff}), so the package manager refuses it.\nExempt only that release in {exception_setting} and install it?"
)

HELP_WARNING_COUNTS_ARE_REQUESTS = (
    "  Counts are requests, not packages — one package can lose several.\n"
    "  Run `ossiq status --full` for the Upstream Signal Coverage panel, which names them."
)

HELP_WARNING_PARTIAL_DATA_BRIEF = (
    "Some data sources did not fully respond, so results may be incomplete. Run again with --verbose for the details."
)

HELP_WARNING_MAINTENANCE_API = (
    "  Maintenance verdicts come from changelog IQ; packages it could not answer for are assessed from\n"
    "  registry data only. Run again with --disable-ossiq-api to measure them from GitHub on this machine."
)

HELP_STATUS_COVERAGE_HEADER = "Upstream Signal Coverage"

HELP_STATUS_COVERAGE_INTRO = (
    "Maintenance and activity signals are read from GitHub. "
    "{gaps} of {total} packages (including transitive) gave up less than the full signal set:"
)
HELP_STATUS_COVERAGE_INTRO_API = (
    "Maintenance and activity signals are read from changelog IQ, measured within the last 7 days. "
    "{gaps} of {total} packages (including transitive) gave up less than the full signal set:"
)

HELP_STATUS_COVERAGE_UNSUPPORTED_HOST = "Not on GitHub"
HELP_STATUS_COVERAGE_NO_REPOSITORY = "No repository declared"
HELP_STATUS_COVERAGE_REPOSITORY_UNAVAILABLE = "Repository unreachable"
HELP_STATUS_COVERAGE_ACTIVITY_UNAVAILABLE = "Commit history unreachable"
HELP_STATUS_COVERAGE_WITHHELD = "Private, not sent to GitHub"

HELP_PLAN_CVE_BYPASS_NOTE = "↳ cooldown bypassed — installed version has a known CVE or is end-of-life"

HELP_PLAN_KNOWN_BREAK_NOTE = "↳ known API/module-system break — every newer release carries it, so none was held back"

HELP_ADD_COMMAND = """
Inspect a package's health metrics and warnings before adding it to your project.

Fetches metadata, CVE data, download counts, and maintainer info, then runs
the package health rules. Blocks on critical warnings unless --force is passed,
such as a package its registry deprecated, archived or quarantined.
Use --version to pin an exact version.
"""

HELP_ADD_PACKAGE_NAME = (
    "Package to inspect and add, as `name` or `name@range` (a range picks the newest release inside it)."
)

HELP_CHECK_SPEC = "Package to judge, as `name` or `name@range`, e.g. `left-pad`, `@scope/pkg@^2`, `requests@>=2,<3`."

HELP_CHECK_FORMAT = "Output format: console (human) or agent (compact JSON verdict)."

HELP_ADD_YES = "Install without asking, once the package passes the checks. Required with --format agent."

HELP_ADD_FORMAT = "Output format: console (human) or agent (one JSON object: the verdict and the installed version)."

HELP_ADD_VERSION = "Pin to a specific version (e.g. 1.2.3). Default: latest recommended."

HELP_ADD_FORCE = "Proceed even if critical health warnings are present."

HELP_APPLY_RERUN_HINT = (
    "Updates are resolved in one round; applying them re-resolves the dependency tree and can surface "
    "further recommendations. Re-run `ossiq plan` to check whether a follow-up round is needed."
)

HELP_UPDATE_CONTEXT_COMMAND = """
Diff a package's installed (or prospective) version against an arbitrary target version.

Reports module-system/API breaking changes, engine (Node/Python) compatibility against the
detected or declared runtime, and any candidates rejected along the way — for a specific version
an agent is considering, which need not be OSS IQ's own recommendation. Use before applying an
update to a version other than `recommended_version`.
"""

HELP_UPDATE_CONTEXT_TO = "Target version to evaluate against. Default: OSS IQ's recommended_version."

HELP_HOOK_AGENT = "Which agent's answer to print."
HELP_UPGRADE_TO = (
    "Move one package to this version, such as vite@^7, with the packages that must move with it. Not with --package."
)
ERROR_UPGRADE_TO_PACKAGE = "--to and --package cannot be combined."
ERROR_TARGET_NOT_INSTALLED = "{name} is not installed. A new package goes through `ossiq add`."
ERROR_TARGET_REFUSED = "{needed_by}: no release of {package} can be used. {why}."
ERROR_TARGET_DOWNGRADE = (
    "{package}: the newest usable release in the range is {version}, older than the installed {installed}."
)
ERROR_TARGET_PEER = "{package} {version} peer-requires {peer} {spec}"
ERROR_TARGET_PEER_CONFLICT = "{need}, but the plan already moves {peer} to {version}."
ERROR_TARGET_REQUIRER = "{requirer} peer-requires {package} {spec}"
ERROR_TARGET_REQUIRES = "{requirer} requires {package} {spec}"
ERROR_TARGET_CAPPED = "{need}, and no newer release of {requirer} accepts {package} {version}."
ERROR_TARGET_RESOLVER = "The package manager refused the step that moves {packages}. {error}"
ERROR_TARGET_MAJOR = (
    "Reaching the target would move {package} across a major version ({current} → {target}). Only "
    "--update-strategy latest or cutting-edge allows that for a package other than {root}."
)
HELP_TARGET_ALREADY_THERE = "{spec}: already at the newest usable release in that range."
HELP_UPGRADE_APP = "Upgrade packages one step at a time: preview, apply, test, then keep, roll back or skip each step."
HELP_UPGRADE_PACKAGE = "Queue only this direct package (and what has to move with it)."
HELP_UPGRADE_ACK_LEGEND = "⚠ widens a declared range or carries a known break"
HELP_UPGRADE_OVERRIDES_STEP = "remove overrides OSS IQ wrote that no installed copy needs ({count})"
HELP_STATUS_UNNEEDED_OVERRIDES = (
    "Overrides written by OSS IQ and no longer needed: {count}; `ossiq upgrade` removes them first"
)
HELP_UPGRADE_LIMIT = "Queue only the first N steps."
HELP_UPGRADE_TEST_COMMAND = (
    "Shell command that checks the project, e.g. 'npm test'. It runs once before the first step and "
    "after every applied step; a failing run before any upgrade stops the session from starting."
)
HELP_UPGRADE_FORMAT = (
    "Output format: console (human) or agent (JSON on stdout; exit status 3 means the step needs attention)"
)
HELP_UPGRADE_CHANGELOG_WEB = (
    "Open the changelog on changelogiq.dev in your browser instead of printing it "
    "(the registry's release history with --disable-ossiq-api)."
)
HELP_UPGRADE_INTERACTIVE = "Keep going as a menu: pick the next action with a key until the session ends or you quit."

HELP_UPGRADE_SHOW_PROGRESS = (
    "Show the step list while the project is scanned, in place of one spinner line. Beats --silent."
)
HELP_UPGRADE_SKIP_REASON = "Why the step is skipped; kept in the session."
HELP_UPGRADE_SKIP_HOLD = "Also keep the step's package out of later runs, in .ossiq.yaml. Needs --reason."
ERROR_UPGRADE_HOLD_NEEDS_REASON = "--hold needs a --reason: it is what later runs show for the held package."
ERROR_UPGRADE_HOLD_NOTHING = "This step only adds or removes what another package needs, so there is nothing to hold."
