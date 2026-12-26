"""
CVE fixes the package manager's release cutoff refuses: the one case where waiting is not the only move.
"""

import shlex
from collections.abc import Iterable
from datetime import datetime

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.common import CutoffHeldFix
from ossiq.domain.cve import CVE
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.provenance import VersionBlocks
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.risk.triage import is_exploitable
from ossiq.service.project.models import ScanRecord
from ossiq.solver.universe import filter_eligible_versions
from ossiq.solver.version_matchers import cve_affects_version
from ossiq.strategy.pyramid import DEFAULT_STRATEGY
from ossiq.timeutil import parse_iso_datetime


def distinct_ids(cves: Iterable[CVE]) -> tuple[str, ...]:
    """One ID per advisory, sorted so output is stable: OSV lists a PYSEC and its GHSA alias as two entries."""
    seen: set[str] = set()
    ids: list[str] = []
    for cve in sorted(cves, key=lambda cve: cve.id):
        if cve.id in seen:
            continue
        ids.append(cve.id)
        seen.update({cve.id, *cve.cve_ids})
    return tuple(ids)


def exemption_command(project_path: str, fixes: Iterable[CutoffHeldFix], update_strategy: str | None = None) -> str:
    """The `ossiq upgrade start` line that exempts each fix from the release cutoff.

    `--override` is the consent: on uv and pnpm it writes a per-release exception and installs the fix,
    and on npm it exempts the package for that one install.
    The tier rides along unless it is the default, so a `security` run is not answered with a command
    that also takes every drift update.
    """
    path = "" if project_path in ("", ".") else f" {shlex.quote(project_path)}"
    if update_strategy and update_strategy != DEFAULT_STRATEGY:
        path += f" --update-strategy {update_strategy}"
    pins = dict.fromkeys(f"{fix.package_name}=={fix.version}" for fix in fixes)
    overrides = "".join(f" --override {pin}" for pin in pins)
    return f"ossiq upgrade start{path}{overrides}"


def annotate_cutoff_held_fixes(
    records: Iterable[ScanRecord],
    registry: AbstractPackageRegistryApi,
    cutoff: ReleaseCutoff | None,
    *,
    prereleases: Prereleases,
    now: datetime | None,
    version_blocks: VersionBlocks | None = None,
) -> None:
    """Set `cutoff_held_fix` on each record whose CVEs only a cutoff-refused release clears.

    The single writer of the field. Only qualifying CVEs count (EPSS at the noise floor or above,
    or unscored), the same ones that make EXPLOITABLE_CVE, so a suppressed CVE never asks the user to
    lift a cutoff. A package manager without a per-release exception (pip, or an npm
    that does not know `min-release-age-exclude`) gets nothing to offer.

    Args:
        records: Direct and transitive records whose picks are final.
        registry: The registry the scan read; its cache is warm, so this fetches nothing new.
        cutoff: The package manager's release cutoff; None when it has none.
        prereleases: Which packages' pre-releases count as fixes.
        now: The scan's reference time; releases after it do not exist yet.
        version_blocks: Releases a supply-chain policy rules out; none is offered.
    """
    if cutoff is None or cutoff.exception_setting is None:
        return
    for record in records:
        cves = [cve for cve in record.cve if is_exploitable(cve)]
        if not cves:
            continue
        # shortcut: only the newest CANDIDATE_CAP releases are searched, so a package with more
        # releases than that since the fix names a later fix than the nearest one.
        newer = [
            pv
            for pv in filter_eligible_versions(
                list(registry.package_versions(record.package_name)),
                record.installed_version,
                prereleases,
                registry,
                now,
                package_name=record.package_name,
                blocked=(version_blocks or {}).get(record.package_name, {}),
            )
            if registry.compare_versions(pv.version, record.installed_version) > 0
        ]
        barred = [cve for cve in record.known_advisories if is_exploitable(cve)]
        clear = [pv for pv in newer if not any(cve_affects_version(cve, pv.version) for cve in barred)]
        if not clear or any(
            cutoff.admits(record.package_name, parse_iso_datetime(pv.published_date_iso), pv.version) for pv in clear
        ):
            continue
        fix = clear[-1]  # newest-first, so the last one is the nearest fix
        published_at = parse_iso_datetime(fix.published_date_iso)
        # An undated release is refused too (uv, pip), but the only exception for one lifts the cutoff for
        # every release of the package, so nothing is offered: the hold row says why it waits.
        if published_at is None:
            continue
        record.cutoff_held_fix = CutoffHeldFix(
            package_name=record.package_name,
            installed_version=record.installed_version,
            version=fix.version,
            published_at=published_at,
            enforced_by=cutoff.source,
            exception_setting=cutoff.exception_setting,
            cutoff=cutoff.cutoff_for(record.package_name),
            fixes=distinct_ids(cves),
        )
