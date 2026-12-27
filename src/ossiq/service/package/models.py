"""Data models of the single-package deep-dive (info/add commands)."""

from collections.abc import Mapping
from dataclasses import dataclass, field

from ossiq.domain.common import ProjectPackagesRegistry, RegistryStatus
from ossiq.domain.cve import CVE
from ossiq.domain.package import Package
from ossiq.domain.update_plan import RecommendationReason
from ossiq.domain.version import PackageVersion
from ossiq.service.project.models import ScanRecord


@dataclass
class TransitiveCVEGroup:
    name: str
    version: str
    cves: list[CVE]


@dataclass(frozen=True)
class PackageWarning:
    """A warning produced by the package rule evaluator."""

    rule_id: str
    message: str
    severity: str  # "warning" | "critical"


@dataclass
class PackageInsight:
    """Health metrics computed for the info/add command flow."""

    versions_count: int
    maintainers_count: int | None
    downloads_recent: int | None
    latest_version: str | None
    latest_version_age_days: int | None
    recommended_version: str | None
    recommended_version_age_days: int | None
    cooldown_days_remaining: int | None
    # The registry's verdict on the whole package, kept here so the rules stay pure over the insight.
    registry: ProjectPackagesRegistry | None = None
    registry_status: RegistryStatus | None = None
    deprecation_message: str | None = None
    # The release the caller asked for, when it asked for one that exists.
    requested_release: PackageVersion | None = None
    # Why the release being judged (the one asked for, else the recommendation) breaks the supply-chain
    # policy in .ossiq.yaml; empty when it passes or no policy is set.
    policy_violations: tuple[str, ...] = ()
    policy_checked_version: str | None = None
    # changelog IQ's maintenance state (a `MaintenanceState` value) for the package's upstream repository.
    maintenance_state: str | None = None
    # The popular package this name is easily mistaken for.
    lookalike_of: str | None = None
    # Ids of the malicious-package advisories affecting the release being judged, and that release.
    malware: tuple[str, ...] = ()
    malware_version: str | None = None


@dataclass
class PackageDetailResult:
    """Result passed to the info/add renderer."""

    records: list[ScanRecord]
    transitive_cve_groups: list[TransitiveCVEGroup]
    project_name: str
    packages_registry: str
    insight: PackageInsight | None = None
    warnings: list[PackageWarning] = field(default_factory=list)
    is_prospective: bool = False
    prospective_name: str | None = None
    prospective_cves: list[CVE] = field(default_factory=list)
    prospective_package: Package | None = None
    prospective_reason: RecommendationReason | None = None
    policy_blocks: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    """Every release the supply-chain policy refuses, each with its reasons."""
    advisories_checked: bool = True
    """False when OSV did not answer in full or the package's name is private, so finding no CVE means nothing."""
