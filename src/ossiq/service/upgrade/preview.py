"""Gather what a pending step's preview shows, from a scan that is already done."""

from __future__ import annotations

from collections.abc import Callable

from ossiq.adapters.api_npm import NPM_REGISTRY_FRONT
from ossiq.adapters.api_pypi import PYPI_REGISTRY_FRONT
from ossiq.clients.client_changelogiq import API_URL, fetch_range_changelog
from ossiq.clients.common import make_session
from ossiq.domain.changelog import ChangelogStatus, RangeChangelog
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.service.package import build_installed_detail, matches
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.service.update_context import update_context_from_scan
from ossiq.service.upgrade.models import StepPackage, UpgradeStep
from ossiq.service.upgrade.view import PackagePreview, StepPreview
from ossiq.sources.project_sources import ProjectSources

ChangelogFetcher = Callable[[str, StepPackage], RangeChangelog]
"""Looks up a package's changelog from its ecosystem and the move: installed to target."""


def build_preview(
    sources: ProjectSources, scan: ScanResult, step: UpgradeStep, fetch_changelog: ChangelogFetcher | None = None
) -> StepPreview:
    """Describe each package of *step* the way `info`, `status --full` and `update-context` would.

    Args:
        sources: The live sources the scan ran on.
        scan: The scan the step was planned from.
        step: The step to describe.
        fetch_changelog: Looks up the changelog of each package in `step.changelog_packages`; None leaves them out.

    Returns:
        One preview per package, in the step's order.
    """
    records = scan.production_packages + scan.optional_packages + scan.transitive_packages
    ecosystem = scan.packages_registry.lower()
    subjects = step.changelog_packages
    previews = []
    for package in step.packages:
        matched = [r for r in records if matches(r, package.name)]
        detail = context = changelog = None
        if package.is_direct:
            if matched:
                detail = build_installed_detail(
                    matched, scan, package.name, sources, sources.settings, requested_version=package.target
                )
                context = update_context_from_scan(sources, scan, package.name, package.target)
        if fetch_changelog and package in subjects and not changelog_withheld(sources.private_names, package):
            changelog = fetch_changelog(ecosystem, package)
        previews.append(
            PackagePreview(
                package=package,
                record=installed_record(matched, package.current),
                detail=detail,
                update_context=context,
                changelog=changelog,
            )
        )
    return StepPreview(packages=tuple(previews), engine_context=scan.engine_context)


def changelog_withheld(private: PrivateNames, package: StepPackage) -> bool:
    """Say whether *package*'s name must stay off changelog IQ and the registry's web page.

    The scan's own verdict (`StepPackage.is_private`) counts as well as the config's, because a package an
    extra index served is known to be private only from the scan.
    """
    shared = EgressService.CHANGELOG_IQ in private.shared_with
    return private.holds_back(EgressService.CHANGELOG_IQ, package.registry_name) or (package.is_private and not shared)


def installed_record(matched: list[ScanRecord], version: str) -> ScanRecord | None:
    """The record of the copy at *version*; the first match when no copy has it."""
    for record in matched:
        if record.installed_version == version:
            return record
    return matched[0] if matched else None


def changelog_fetcher(
    pool_size: int, on_wait: Callable[[str], None] | None = None, base_url: str = API_URL
) -> ChangelogFetcher:
    """A fetcher that asks changelog IQ for installed → target, waiting while it generates the answer.

    Args:
        pool_size: Connections to keep open to changelog IQ; `Settings.http_pool_size`.
        on_wait: Receives the API's progress text each time it asks to be asked again.
        base_url: The changelog IQ API root.
    """
    session = make_session(pool_size)
    return lambda ecosystem, package: fetch_range_changelog(
        session, ecosystem, package.registry_name, package.current, package.target, base_url=base_url, on_wait=on_wait
    )


def release_history_url(ecosystem: str, registry_name: str) -> str:
    """The registry's own page of a package's releases: where to read the changes without changelog IQ.

    One rule for every package, so it needs no repository lookup. The registry page links on to the
    repository and, where the maintainers keep one, to their changelog.
    """
    if ecosystem == "pypi":
        return f"{PYPI_REGISTRY_FRONT}/project/{registry_name}/#history"
    return f"{NPM_REGISTRY_FRONT}/package/{registry_name}?activeTab=versions"


def release_history_fetcher() -> ChangelogFetcher:
    """A fetcher for --disable-ossiq-api: no request, only a pointer to the registry's release history."""
    return lambda ecosystem, package: RangeChangelog(
        status=ChangelogStatus.OFF,
        source_url="",
        web_url=release_history_url(ecosystem, package.registry_name),
        detail="changelog IQ is switched off with --disable-ossiq-api",
    )
