"""Minimal stdio MCP server exposing OSS IQ decisions to AI agents.

Hand-rolled JSON-RPC 2.0 over stdin/stdout (newline-delimited messages, per the
MCP stdio transport) so no extra dependency is needed for two read-only tools.
Each tool reuses the existing scan/prospective services and returns the compact
decision from ``service.agent``.

ponytail: stdlib JSON-RPC instead of the official `mcp` SDK — respects the repo's
no-new-deps rule; swap in `mcp.server` if the SDK is ever vendored.
"""

import importlib.metadata
import json
import sys
from collections.abc import Callable
from typing import Any

from ossiq.domain.exceptions import ApplicationError
from ossiq.service.agent.install import build_add_decide, build_check_decide
from ossiq.service.agent.schema import AgentDecision
from ossiq.service.agent.updates import build_update_decide
from ossiq.service.completeness import check_security_data_complete
from ossiq.service.package.installed import build_installed_detail, is_installed, matches
from ossiq.service.package.prospective import check_detail, fetch_prospective_detail
from ossiq.service.project.runtime_context import settings_with_stated_runtime
from ossiq.service.project.scan import scan
from ossiq.service.update_context import build_update_context_payload
from ossiq.settings import Settings
from ossiq.sources import project_sources
from ossiq.strategy.overrides import StrategyPlan, parse_strategy
from ossiq.strategy.pyramid import PYRAMID

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "ossiq", "version": importlib.metadata.version("ossiq")}

RUNTIME_SCHEMA: dict[str, Any] = {
    "description": (
        "The runtime the project actually runs on, keyed by its registry: "
        '{"node": "22.12.0"} for npm, {"python": "3.11"} for PyPI. Take it from the same shell '
        "that runs the project's own tests (e.g. `node -v` next to `npm test`); never guess. "
        'Pass "unknown" if you cannot tell - recommendations then assume no runtime beyond the '
        "project's declared floor."
    ),
    "oneOf": [
        {"type": "object", "additionalProperties": {"type": "string"}, "minProperties": 1},
        {"type": "string", "enum": ["unknown"]},
    ],
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "ossiq_check",
        "description": (
            "The install gate: judge ONE package before adding it. Returns `verdict` (allow / warn / "
            "block), `status` (maintained / winding_down / abandoned / deprecated / quarantined / "
            "not_found / malware / unknown), a one-line `reason` and the warning ids. On `block`, do not install "
            "the package: tell the user why and ask. Reads the registry, advisories and the project's "
            "`.ossiq.yaml` for that package alone, so it is fast: it never scans the project. Takes "
            "`name@range` too, e.g. `react@^18` or `@scope/pkg@^2`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Package to judge, optionally with a range"},
                "project_path": {"type": "string", "description": "Path to the project (default '.')"},
                "registry_type": {"type": "string", "enum": ["npm", "pypi"], "description": "Force the registry"},
            },
            "required": ["package"],
        },
    },
    {
        "name": "ossiq_evaluate_dependency",
        "description": (
            "Evaluate the health of ONE package, installed in the project or not. Returns a `next_action` "
            "(install / install with caution / do not install), the recommended version, CVEs, and "
            "supply-chain warnings. To judge a package before adding it, use `ossiq_check` instead: it is "
            "faster."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Package name to evaluate"},
                "version": {"type": "string", "description": "Specific version the agent intends to add (optional)"},
                "project_path": {"type": "string", "description": "Path to the project (default '.')"},
                "registry_type": {"type": "string", "enum": ["npm", "pypi"], "description": "Force the registry"},
                "runtime": RUNTIME_SCHEMA,
            },
            "required": ["package", "runtime"],
        },
    },
    {
        "name": "ossiq_evaluate_updates",
        "description": (
            "Evaluate UPDATING a project's existing direct dependencies. Returns a per-package "
            "`next_action` (Update Immediately / Check Release Notes / Check for the Fix / Consider "
            "alternative / Find alternative / Constrained. Check newer version / Withheld by "
            "strategy / Held) with recommended "
            "versions, CVEs, and transitive impact, plus (npm) the peers a package cannot load "
            "(`unresolved_peers`) and the repairs an upgrade would make (`peer_repairs`). "
            "An entry with `held` is a package the team keeps where it is in `.ossiq.yaml`, and why: report it "
            "and its CVEs, but do not move it unless the user asks. "
            "Use before bumping dependency versions. It changes nothing: to apply the updates, run "
            "`ossiq upgrade plan`, then `ossiq upgrade start` (the ossiq-upgrade skill), never the package "
            "manager directly."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_path": {"type": "string", "description": "Path to the project (default '.')"},
                "production": {"type": "boolean", "description": "Restrict to production dependencies"},
                "update_strategy": {
                    "type": "string",
                    "enum": [tier.value for tier in PYRAMID],
                    "description": (
                        "Which tier of the update pyramid to target (default: standard). "
                        "security/deprecation propose the smallest diff that resolves a CVE or "
                        "end-of-life marker; standard stays inside the declared range; latest/"
                        "cutting-edge may widen it. See strategy/README.md."
                    ),
                },
                "strategy_overrides": {
                    "type": "object",
                    "additionalProperties": {"type": "string", "enum": [tier.value for tier in PYRAMID]},
                    "description": 'Per-package tier overrides, e.g. {"lodash": "cutting-edge"}',
                },
                "allow_partial": {
                    "type": "boolean",
                    "description": (
                        "Accept a result built on incomplete data. Only security/deprecation refuse "
                        "one: without vulnerability data their empty result is indistinguishable "
                        "from a clean project. Check data_completeness in the payload either way."
                    ),
                },
                "runtime": RUNTIME_SCHEMA,
            },
            "required": ["project_path", "runtime"],
        },
    },
    {
        "name": "ossiq_update_context",
        "description": (
            "Diff an installed (or not-yet-installed) package's version against an arbitrary target "
            "(default: OSS IQ's own recommendation) — module-system/API breaking changes, engine "
            "(Node/Python) compatibility, and structural rejections along the way. `comparison.verdict` "
            "judges the target against OSS IQ's recommendation (recommended / suboptimal / breaking / "
            "vulnerable / policy_violation / deprecated / beyond_recommendation) and `better_available` names "
            "the version to take instead. `cves` lists the target's known CVEs, or is null when they could not be "
            "checked. A target that breaks the supply-chain policy needs the user's decision, "
            "whatever the verdict; `policy_refusals` lists the releases the policy refuses on the way. Use before "
            "applying an update to a specific version, especially one that isn't the recommended one. It changes "
            "nothing: to move an installed package, run "
            "`ossiq upgrade start --to <package>@<range>` (the ossiq-upgrade skill)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Package name to evaluate"},
                "project_path": {"type": "string", "description": "Path to the project (default '.')"},
                "target_version": {
                    "type": "string",
                    "description": "Version to evaluate against (default: OSS IQ's recommended_version)",
                },
                "registry_type": {"type": "string", "enum": ["npm", "pypi"], "description": "Force the registry"},
                "runtime": RUNTIME_SCHEMA,
            },
            "required": ["package", "runtime"],
        },
    },
]


def check_package(settings: Settings, args: dict[str, Any]) -> AgentDecision:
    """The install gate's verdict for one package, as `ossiq check` gives it, without scanning the project."""
    detail = check_detail(settings, args["package"], args.get("project_path", "."), args.get("registry_type"))
    return build_check_decide(detail)


def evaluate_dependency(settings: Settings, args: dict[str, Any]) -> AgentDecision:
    """Build an add-decision for a single package (installed or prospective)."""
    settings = settings_with_stated_runtime(settings, args.get("runtime"))
    package_name = args["package"]
    sources = project_sources.build_project_sources(
        settings,
        args.get("project_path", "."),
        production=False,
        allow_prerelease=False,
        allow_prerelease_packages=(),
        registry_type=args.get("registry_type"),
    )
    requested_version = args.get("version")
    # A package the lockfile does not install needs no scan: the prospective path never reads one.
    with sources:
        installed = is_installed(sources.packages_manager.project_info(), package_name)
    if installed:
        scan_result = scan(sources)
        all_records = scan_result.production_packages + scan_result.optional_packages + scan_result.transitive_packages
        matched = [record for record in all_records if matches(record, package_name)]
        if matched:
            detail = build_installed_detail(
                matched, scan_result, package_name, sources, sources.settings, requested_version=requested_version
            )
            return build_add_decide(detail, requested_version=requested_version)
    detail = fetch_prospective_detail(package_name, sources, sources.settings, requested_version=requested_version)
    return build_add_decide(detail, requested_version=requested_version)


def evaluate_updates(settings: Settings, args: dict[str, Any]) -> AgentDecision:
    """Build an update-decision for a project's direct dependencies."""
    settings = settings_with_stated_runtime(settings, args.get("runtime"))
    default_tier = parse_strategy(args.get("update_strategy", "standard"))
    overrides = {str(name): parse_strategy(str(tier)) for name, tier in (args.get("strategy_overrides") or {}).items()}
    strategy = StrategyPlan(default=default_tier, overrides=overrides)

    sources = project_sources.build_project_sources(
        settings,
        args.get("project_path", "."),
        production=bool(args.get("production", False)),
        allow_prerelease=False,
        allow_prerelease_packages=(),
        registry_type=None,
        strategy=strategy,
    )
    scan_result = scan(sources)
    # Same rule as the CLI, from the same service function: a security-tier answer built on
    # missing vulnerability data is indistinguishable from a clean one, and an agent has even less
    # chance than a human of noticing. The handler below renders it as a titled error, where the
    # CLI renders an exit code.
    check_security_data_complete(
        scan_result.data_completeness,
        default_tier,
        allow_partial=bool(args.get("allow_partial", False)),
    )
    return build_update_decide(scan_result, update_strategy=default_tier.value)


def evaluate_update_context(settings: Settings, args: dict[str, Any]) -> dict[str, Any]:
    """Build an update-context diff for a single package against an arbitrary target version."""
    settings = settings_with_stated_runtime(settings, args.get("runtime"))
    return build_update_context_payload(
        settings,
        project_path=args.get("project_path", "."),
        package_name=args["package"],
        target_version=args.get("target_version"),
        registry_type=args.get("registry_type"),
    )


TOOL_HANDLERS: dict[str, Callable[[Settings, dict[str, Any]], AgentDecision]] = {
    "ossiq_check": check_package,
    "ossiq_evaluate_dependency": evaluate_dependency,
    "ossiq_evaluate_updates": evaluate_updates,
    "ossiq_update_context": evaluate_update_context,
}


def handle_tools_call(settings: Settings, params: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a tools/call request to the matching handler."""
    name = params.get("name", "")
    handler = TOOL_HANDLERS.get(name)
    if handler is None:
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}

    try:
        decision = handler(settings, params.get("arguments") or {})
    except ApplicationError as error:
        return {"content": [{"type": "text", "text": error.render()}], "isError": True}
    except Exception as error:  # noqa: BLE001 — surface any failure to the agent, keep the loop alive
        return {"content": [{"type": "text", "text": f"{type(error).__name__}: {error}"}], "isError": True}

    return {"content": [{"type": "text", "text": json.dumps(decision)}]}


def handle_request(settings: Settings, message: dict[str, Any]) -> dict[str, Any] | None:
    """Route a single JSON-RPC request; return a response, or None for notifications."""
    method = message.get("method", "")
    message_id = message.get("id")

    # Notifications carry no id and expect no response.
    if message_id is None:
        return None

    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": message.get("params", {}).get("protocolVersion", PROTOCOL_VERSION),
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        result = handle_tools_call(settings, message.get("params", {}))
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": message_id, "error": {"code": -32601, "message": f"Unknown method: {method}"}}

    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def serve(settings: Settings) -> None:
    """Run the stdio JSON-RPC loop until stdin closes."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle_request(settings, message)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
