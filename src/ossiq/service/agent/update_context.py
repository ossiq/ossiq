"""The version diff between an installed package and a target."""

from collections.abc import Mapping
from functools import cmp_to_key
from typing import Any

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.packages_manager import PackageManagerCli
from ossiq.domain.runtime import ENGINE_CONTEXT_KEY_BY_REGISTRY, EngineContext
from ossiq.domain.version import PackageVersion
from ossiq.risk.triage import is_exploitable
from ossiq.service.agent.summaries import cve_summary
from ossiq.service.package.models import PackageDetailResult
from ossiq.service.project.breaking_changes import (
    compute_latest_compatible_major,
    esm_interop_note,
    module_system_label,
)
from ossiq.service.project.ladder import installable_releases
from ossiq.solver.version_matchers import cve_affects_version, engine_compatibility
from ossiq.strategy.compare import compare_target


def policy_refusals(
    blocks: Mapping[str, tuple[str, ...]],
    releases: list[PackageVersion],
    registry: AbstractPackageRegistryApi,
    installed: str,
    target: str,
) -> list[dict[str, Any]]:
    """The stable releases after *installed*, up to *target*, that the supply-chain policy refuses.

    Grouped by reason, because one rule can refuse every release of a package and an agent reads the whole payload.

    Returns:
        One entry per reason, with its versions from oldest to newest.
    """
    stable = [pv for pv in releases if pv.version in blocks and not pv.is_prerelease]
    refused = [
        pv.version
        for pv in installable_releases(stable, registry, newer_than=installed)
        if registry.compare_versions(pv.version, target) <= 0
    ]
    by_reason: dict[str, list[str]] = {}
    for version in sorted(refused, key=cmp_to_key(registry.compare_versions)):
        by_reason.setdefault("; ".join(blocks[version]), []).append(version)
    return [{"reason": reason, "versions": versions} for reason, versions in by_reason.items()]


def build_update_context(
    detail: PackageDetailResult,
    target_version: str | None,
    releases: list[PackageVersion],
    registry: AbstractPackageRegistryApi,
    engine_context: EngineContext,
    project_declares_esm: bool,
    package_manager: PackageManagerCli | None = None,
    package_manager_version: str | None = None,
) -> dict[str, Any]:
    """Diff installed_version -> target_version for a single package, and judge the target.

    Reuses the same pure helpers (module_system_label, engine_compatibility) that the
    recommendation pipeline uses for `recommended_version`, against an arbitrary target an agent is
    evaluating that may not be OSS IQ's own recommendation (e.g. "what changes if I go to 6.0.0").
    `comparison` holds that target up against the recommendation (`strategy.compare`): a diff with
    no break and no rejection used to read as approval, even for a deprecated, older release.
    """
    record = detail.records[0] if (not detail.is_prospective and detail.records) else None
    package_name = record.package_name if record else (detail.prospective_name or "")
    installed_version = record.installed_version if record else None
    recommended = record.recommended_version if record else None

    to_version = target_version or recommended
    if to_version is None:
        return {"package": package_name, "error": "no recommendation available; pass target_version explicitly"}

    registry_enum = registry.package_registry
    module_system, breaking_change = module_system_label(
        package_name,
        installed_version or "0.0.0",
        to_version,
        releases,
        registry_enum,
        project_declares_esm,
    )
    target_release = next((pv for pv in releases if pv.version == to_version), None)
    engine_requirement = target_release.runtime_requirements if target_release else None

    latest_compatible_major = (
        record.compatibility.latest_compatible_major
        if record is not None
        else compute_latest_compatible_major(
            package_name, releases, "0.0.0", registry, registry_enum, node_version=engine_context.versions.get("node")
        )
    )

    rejected = record.rejected_candidates if record else []
    rejected_up_to_target = [rc for rc in rejected if registry.compare_versions(rc.version, to_version) <= 0]

    engine_key = ENGINE_CONTEXT_KEY_BY_REGISTRY.get(registry_enum)
    context_version = engine_context.versions.get(engine_key) if engine_key else None

    known = record.known_advisories if record else detail.prospective_cves
    cves = sorted((cve for cve in known if cve_affects_version(cve, to_version)), key=lambda cve: cve.id)
    unchecked = f"the CVEs of {to_version} were not fully checked: OSV did not answer, or the package's name is private"
    comparison = compare_target(
        to_version,
        recommended,
        is_deprecated=bool(target_release and target_release.is_deprecated),
        is_yanked=bool(target_release and target_release.is_yanked),
        has_qualifying_cve=any(map(is_exploitable, cves)),
        policy_violations=detail.policy_blocks.get(to_version, ()),
        breaking_change=breaking_change,
        compare=registry.compare_versions,
    )
    refusals = (
        policy_refusals(detail.policy_blocks, releases, registry, record.installed_version, to_version)
        if record
        else []
    )
    note = (
        (record.compatibility.module_system_note if record else None)
        or esm_interop_note(engine_context.versions.get("node"))
        if breaking_change and registry_enum == ProjectPackagesRegistry.NPM
        else None
    )

    return {
        "package": package_name,
        "registry": registry_enum.value.lower(),
        "from_version": installed_version,
        "to_version": to_version,
        "module_system": {
            "from": record.compatibility.module_system.value if record and record.compatibility.module_system else None,
            "to": module_system.value if module_system else None,
            "project_declares_esm": project_declares_esm,
        },
        "comparison": {
            "verdict": comparison.verdict.value,
            "reasons": [*comparison.reasons, *([] if detail.advisories_checked else [unchecked])],
            "recommended_version": recommended,
            "better_available": comparison.better_available,
        },
        # Null, not empty, when nobody could look: an empty list reads as a clean release.
        "cves": [cve_summary(cve) for cve in cves] if cves or detail.advisories_checked else None,
        "breaking_change": breaking_change,
        **({"module_system_note": note} if note else {}),
        **({"held": record.held_reason} if record and record.held_reason else {}),
        "latest_compatible_major": latest_compatible_major,
        "engine": {
            "requirement": engine_requirement,
            "context_version": context_version,
            "context_source": engine_context.source.value,
            "compatible": engine_compatibility(engine_requirement, engine_context.versions),
        },
        "package_manager": package_manager,
        "package_manager_version": package_manager_version,
        "rejected_candidates": [{"version": rc.version, "reason": rc.reason} for rc in rejected_up_to_target],
        **({"policy_refusals": refusals} if refusals else {}),
    }
