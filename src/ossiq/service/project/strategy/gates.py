"""Gates: per-release checks that hold a release out of a record's candidate ladder."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from ossiq.domain.common import EngineContext, ModuleSystem
from ossiq.domain.project import ConstraintSource
from ossiq.service.common.package_versions import PackageVersion
from ossiq.service.project.breaking_changes import (
    crosses_module_system,
    module_break_reason,
    node_supports_require_esm,
)
from ossiq.service.project.models import ScanRecord
from ossiq.solver.ports import RegistryReader
from ossiq.solver.version_matchers import engine_mismatch_reason, version_satisfies_constraint
from ossiq.strategy.pyramid import MODULE_BREAK_TIERS, UpdateStrategy

# A gate returns a rejection reason for a release, or None to admit it.
StructuralGate = Callable[[PackageVersion], str | None]


@dataclass(frozen=True)
class Gates:
    """The gates that apply to one record, by how far a caller may waive them."""

    structural: tuple[StructuralGate, ...] = ()
    """Advisory: waived when they would reject every release."""

    binding: tuple[StructuralGate, ...] = ()
    """Enforced by the installer whatever OSS IQ says, so never waived."""

    strict: tuple[StructuralGate, ...] = ()
    """Waived only by the caller, when a CVE or end-of-life motive justifies it."""


def module_system_gate(
    installed_module_system: ModuleSystem | None,
    project_declares_esm: bool,
    releases: list[PackageVersion],
    registry: RegistryReader,
) -> StructuralGate:
    """Reject a release that code on the installed module system can no longer load.
    It asks `crosses_module_system`, the predicate behind `latest_preserving_module_system`, so the ladder fact and
    the gate cannot disagree. It never fires for a `"type": "module"` project.
    """

    def gate(pv: PackageVersion) -> str | None:
        if not crosses_module_system(installed_module_system, pv.module_system, project_declares_esm):
            return None
        return module_break_reason(pv, releases, registry.package_registry)

    return gate


def engine_mismatch_gate(engine_context: EngineContext) -> StructuralGate:
    """Reject a release whose declared runtime requirements conflict with *engine_context*.
    It never rejects when either side carries no versions, the same rule the solver's own engine check applies.
    """

    def gate(pv: PackageVersion) -> str | None:
        return engine_mismatch_reason(pv.runtime_requirements, engine_context.versions)

    return gate


def installer_cap_gate(constraint: ConstraintSource, registry: RegistryReader) -> StructuralGate:
    """Reject a release outside the range the package manager's own constraints cap the package at.
    uv applies `[tool.uv] constraint-dependencies` to every lock, so a pick past the cap is one `apply` can only fail
    on, whatever the tier and the motive.
    """
    cap = constraint.constraint_range

    def gate(pv: PackageVersion) -> str | None:
        if cap is None or version_satisfies_constraint(pv.version, cap, registry.package_registry):
            return None
        return f"outside {cap}, the cap {constraint.source_file or 'the project'} puts on it"

    return gate


def gates_for(
    record: ScanRecord,
    strategy: UpdateStrategy,
    releases: list[PackageVersion],
    registry: RegistryReader,
    engine_context: EngineContext,
    project_declares_esm: bool,
) -> Gates:
    """Sort the gates that apply to *record* into structural, binding and strict.
    The engine gate binds where the package manager refuses a mismatch (pip, uv) and stays advisory where it only
    warns (npm). The module-system gate is strict unless the tier may cross to ESM and the runtime can `require()` it.
    """
    engine = engine_mismatch_gate(engine_context)
    engine_binds = registry.refuses_engine_mismatch
    binding: tuple[StructuralGate, ...] = (engine,) if engine_binds else ()
    if record.constraint_info.constraint_range:
        binding += (installer_cap_gate(record.constraint_info, registry),)
    # A crossing stays flagged as a breaking change: require() returns the namespace, so a default-export-only
    # package still breaks.
    may_cross = strategy in MODULE_BREAK_TIERS and node_supports_require_esm(engine_context.versions.get("node"))
    strict: tuple[StructuralGate, ...] = (
        ()
        if may_cross
        else (module_system_gate(record.compatibility.module_system, project_declares_esm, releases, registry),)
    )
    return Gates(structural=() if engine_binds else (engine,), binding=binding, strict=strict)


def rejections_by_version(releases: Sequence[PackageVersion], gates: Sequence[StructuralGate]) -> dict[str, str]:
    """Map each release a gate rejects to the first reason that did."""
    found: dict[str, str] = {}
    for pv in releases:
        reason = next((r for gate in gates if (r := gate(pv)) is not None), None)
        if reason is not None:
            found[pv.version] = reason
    return found


def gate_reasons(
    releases: Sequence[PackageVersion],
    structural: Sequence[StructuralGate],
    binding: Sequence[StructuralGate],
    strict: Sequence[StructuralGate],
) -> tuple[dict[str, str], bool]:
    """Map each release a gate rejects to its reason, and report whether a strict gate rejected any.
    Strict and binding gates always reject. Structural gates are advisory: if they would reject every release a
    strict gate left, none of their rejections count, so a pick still exists. Binding gates run last and overwrite,
    because the installer refuses those releases however attractive they are.

    Returns:
        The reasons by version, and whether any came from a strict gate.
    """
    strict_reasons = rejections_by_version(releases, strict)
    waivable = [pv for pv in releases if pv.version not in strict_reasons]
    reasons = rejections_by_version(waivable, structural)
    if reasons and len(reasons) == len(waivable):
        reasons = {}
    reasons.update(strict_reasons)
    reasons.update(rejections_by_version(releases, binding))
    return reasons, bool(strict_reasons)
