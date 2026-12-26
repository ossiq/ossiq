"""Which advisories a plan leaves in place."""

import dataclasses
from collections.abc import Collection, Iterable

from ossiq.domain.update_plan import OpenCve, OpenReason, UpdateEntry, UpdatePlan
from ossiq.risk.triage import is_exploitable
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.solver.version_matchers import cve_affects_version, version_satisfies_constraint


def open_cves(records: Iterable[ScanRecord], entries: Iterable[UpdateEntry]) -> list[OpenCve]:
    """The advisories affecting the version each package has once *entries* are applied.

    Args:
        records: Every scanned package, direct and transitive.
        entries: The plan's moves.

    Returns:
        One row per advisory and package version, by package name.
    """
    targets = {(e.package_name, e.current_version): e.recommended_version for e in entries}
    rows: dict[tuple[str, str, str], OpenCve] = {}
    seen: set[tuple[str, str, str]] = set()
    for record in records:
        name = record.package_name
        version = targets.get((name, record.installed_version), record.installed_version)
        for cve in sorted(record.known_advisories, key=lambda c: c.id):
            ids = tuple(dict.fromkeys((cve.id, *cve.cve_ids)))
            # PyPI lists one vulnerability under both its GHSA and its PYSEC id.
            if any((name, version, i) in seen for i in ids) or not cve_affects_version(cve, version):
                continue
            seen.update((name, version, i) for i in ids)
            # A fix on an older line is none the package can take.
            fixes = tuple(
                fix
                for fix in cve.fix_versions
                if version_satisfies_constraint(fix, f">{version}", cve.package_registry)
            )
            if not is_exploitable(cve):
                reason = OpenReason.BELOW_THRESHOLD
            else:
                reason = OpenReason.HELD if fixes else OpenReason.NO_FIX
            rows[(name, version, cve.id)] = OpenCve(name, version, ids, cve.severity, cve.epss, fixes, reason)
    return [rows[key] for key in sorted(rows)]


def open_cves_after(plan: UpdatePlan, scan: ScanResult, move_keys: Collection[str]) -> UpdatePlan:
    """The plan with `open_cves` judged as if only the moves in *move_keys* are applied."""
    records = scan.production_packages + scan.optional_packages + scan.transitive_packages
    entries = [entry for entry in plan.all_entries if entry.move_key in move_keys]
    return dataclasses.replace(plan, open_cves=open_cves(records, entries))
