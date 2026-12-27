"""The warning rules a package is judged by, and the gate that turns signals into blocks."""

from dataclasses import replace

from ossiq.domain.common import END_OF_LIFE_STATUSES, ProjectPackagesRegistry, RegistryStatus
from ossiq.domain.gate import GateConfig
from ossiq.domain.package import Package
from ossiq.domain.policy import Policy, PolicyRule
from ossiq.domain.version import PackageVersion
from ossiq.messages import WARNING_ADVISORIES_NOT_CHECKED, WARNING_PRIVATE_NOT_CHECKED
from ossiq.risk.maintenance import MaintenanceState
from ossiq.service.package.models import PackageInsight, PackageWarning
from ossiq.service.project.records import calculate_version_age_days
from ossiq.settings import Settings

RULE_SINGLE_VERSION = "SINGLE_VERSION"
RULE_SINGLE_MAINTAINER = "SINGLE_MAINTAINER"
RULE_COOLDOWN_PERIOD = "COOLDOWN_PERIOD"
RULE_PACKAGE_DEPRECATED = "PACKAGE_DEPRECATED"
RULE_PACKAGE_QUARANTINED = "PACKAGE_QUARANTINED"
RULE_VERSION_DEPRECATED = "VERSION_DEPRECATED"
RULE_POLICY_VIOLATION = "POLICY_VIOLATION"
RULE_PRIVATE_NOT_CHECKED = "PRIVATE_NOT_CHECKED"
RULE_NOT_FOUND = "NOT_FOUND"
RULE_LOOKALIKE = "LOOKALIKE"
RULE_MAINTENANCE_DEPRECATED = "MAINTENANCE_DEPRECATED"
RULE_MAINTENANCE_ABANDONED = "MAINTENANCE_ABANDONED"
RULE_MAINTENANCE_WINDING_DOWN = "MAINTENANCE_WINDING_DOWN"
RULE_GATE_DENIED = "GATE_DENIED"
RULE_MALWARE = "MALWARE"
RULE_ADVISORIES_NOT_CHECKED = "ADVISORIES_NOT_CHECKED"

# The names `gate.block` and `gate.warn` use in `.ossiq.yaml`, and the rule each one moves.
GATE_SIGNALS: dict[str, str] = {
    "deprecated": RULE_MAINTENANCE_DEPRECATED,
    "abandoned": RULE_MAINTENANCE_ABANDONED,
    "winding-down": RULE_MAINTENANCE_WINDING_DOWN,
    "lookalike": RULE_LOOKALIKE,
    "single-version": RULE_SINGLE_VERSION,
    "single-maintainer": RULE_SINGLE_MAINTAINER,
    "cooldown": RULE_COOLDOWN_PERIOD,
}

# What `gate.allow` leaves standing: malware, a quarantine, and the two rules `policy.exceptions` already waives.
ALLOW_KEEPS = frozenset({RULE_MALWARE, RULE_PACKAGE_QUARANTINED, RULE_POLICY_VIOLATION, RULE_COOLDOWN_PERIOD})

# changelog IQ's verdict is a probability, so only `deprecated` stops an add: a quiet but stable library
# can read as abandoned.
MAINTENANCE_RULES: dict[str, tuple[str, str, str]] = {
    MaintenanceState.DEPRECATED: (RULE_MAINTENANCE_DEPRECATED, "critical", "its upstream project is deprecated"),
    MaintenanceState.ABANDONED: (RULE_MAINTENANCE_ABANDONED, "warning", "its upstream project looks abandoned"),
    MaintenanceState.WINDING_DOWN: (RULE_MAINTENANCE_WINDING_DOWN, "warning", "its upstream activity is winding down"),
}

REGISTRY_LABELS: dict[ProjectPackagesRegistry, str] = {
    ProjectPackagesRegistry.NPM: "npm",
    ProjectPackagesRegistry.PYPI: "PyPI",
}


def registry_status_note(
    status: RegistryStatus | None,
    registry: ProjectPackagesRegistry | None,
    message: str | None,
) -> str | None:
    """One phrase for a registry's verdict on a package, shared by every surface that states it.

    Args:
        status: The registry's verdict, or None when it gave none.
        registry: Which registry said it; named in the phrase.
        message: The maintainer's note (npm) or the index's reason (PEP 792), quoted when present.

    Returns:
        E.g. `deprecated on npm: "use String.prototype.padStart()"` or `archived on PyPI`. None for
        an active package or no verdict, where there is nothing to state.
    """
    if status is None or status == RegistryStatus.ACTIVE:
        return None
    where = f" on {REGISTRY_LABELS[registry]}" if registry in REGISTRY_LABELS else ""
    note = f"{status.value}{where}"
    return f'{note}: "{message}"' if message else note


def build_package_insight(
    package: Package,
    versions: list[PackageVersion],
    settings: Settings,
    recommended_version: str | None = None,
    recommended_version_age_days: int | None = None,
    requested_version: str | None = None,
    policy_violations: tuple[str, ...] = (),
    policy: Policy | None = None,
    maintenance_state: str | None = None,
    lookalike_of: str | None = None,
    malware: tuple[str, ...] = (),
    malware_version: str | None = None,
) -> PackageInsight:
    """Compute health metrics from a package's metadata and full version list.

    `requested_version` is the release the user named (`add pkg --version X`); it is looked up so
    the rules can judge that release rather than only the package. `policy_violations` are the
    supply-chain rules the judged release (that one, else the recommendation) breaks.
    """
    non_prerelease = [v for v in versions if not v.is_prerelease]
    versions_count = len(non_prerelease)

    latest_version_age_days = (
        calculate_version_age_days(versions, package.latest_version) if package.latest_version else None
    )

    cooldown_days_remaining = None
    waived = policy is not None and policy.waives(PolicyRule.COOLDOWN, package.name, package.latest_version or "")
    if not waived and latest_version_age_days is not None and latest_version_age_days < settings.cooldown_period:
        cooldown_days_remaining = settings.cooldown_period - latest_version_age_days

    return PackageInsight(
        versions_count=versions_count,
        maintainers_count=package.maintainers_count,
        downloads_recent=package.downloads_recent,
        latest_version=package.latest_version,
        latest_version_age_days=latest_version_age_days,
        recommended_version=recommended_version,
        recommended_version_age_days=recommended_version_age_days,
        cooldown_days_remaining=cooldown_days_remaining,
        registry=package.registry,
        registry_status=package.registry_status,
        deprecation_message=package.deprecation_message,
        requested_release=next((v for v in versions if v.version == requested_version), None)
        if requested_version
        else None,
        policy_violations=policy_violations,
        policy_checked_version=requested_version or recommended_version,
        maintenance_state=maintenance_state,
        lookalike_of=lookalike_of,
        malware=malware,
        malware_version=malware_version,
    )


def apply_gate(warnings: list[PackageWarning], gate: GateConfig, name: str) -> list[PackageWarning]:
    """Apply the project's `gate:` settings to the rules' own verdicts."""
    if gate.allows(name):
        warnings = [warning for warning in warnings if warning.rule_id in ALLOW_KEEPS]
    severities = {GATE_SIGNALS[signal]: "critical" for signal in gate.block}
    severities |= {GATE_SIGNALS[signal]: "warning" for signal in gate.warn}
    warnings = [replace(warning, severity=severities.get(warning.rule_id, warning.severity)) for warning in warnings]
    # After `allow`, so a name that both lists match stays blocked.
    if gate.denies(name):
        message = f"'{name}' is denied by gate.deny in .ossiq.yaml"
        warnings.insert(0, PackageWarning(rule_id=RULE_GATE_DENIED, message=message, severity="critical"))
    return warnings


def evaluate_package_rules(
    insight: PackageInsight, settings: Settings, *, name: str = "", gate: GateConfig | None = None
) -> list[PackageWarning]:
    """Evaluate package health rules and return a list of warnings.

    Args:
        insight: What is known about the package.
        settings: Carries the cooldown period.
        name: The package, matched against `gate.allow` and `gate.deny`.
        gate: The project's `gate:` settings; None keeps every rule's own severity.
    """
    warnings: list[PackageWarning] = []

    if insight.malware:
        message = f"Version {insight.malware_version} is malicious ({', '.join(insight.malware)}) — do not install it"
        warnings.append(PackageWarning(rule_id=RULE_MALWARE, message=message, severity="critical"))

    # A registry retiring a package is an explicit signal to look elsewhere, so these are critical
    # (they stop `add` unless forced) and come first. The note names which registry said it and why.
    note = registry_status_note(insight.registry_status, insight.registry, insight.deprecation_message)
    package_retired = False
    if note and insight.registry_status in END_OF_LIFE_STATUSES:
        package_retired = True
        warnings.append(
            PackageWarning(
                rule_id=RULE_PACKAGE_DEPRECATED,
                message=f"{note[:1].upper()}{note[1:]} — look for an alternative",
                severity="critical",
            )
        )
    elif note and insight.registry_status == RegistryStatus.QUARANTINED:
        warnings.append(
            PackageWarning(
                rule_id=RULE_PACKAGE_QUARANTINED,
                message=f"{note[:1].upper()}{note[1:]} — the registry flags it as unsafe, do not install it",
                severity="critical",
            )
        )

    # Redundant once the whole package is retired: every release of it is then covered already.
    release = insight.requested_release
    if release is not None and release.is_deprecated and not package_retired:
        where = f" on {REGISTRY_LABELS[insight.registry]}" if insight.registry in REGISTRY_LABELS else ""
        reason = f': "{release.deprecation_message}"' if release.deprecation_message else ""
        use_instead = (
            f" — use {insight.recommended_version} instead"
            if insight.recommended_version and insight.recommended_version != release.version
            else ""
        )
        warnings.append(
            PackageWarning(
                rule_id=RULE_VERSION_DEPRECATED,
                message=f"Version {release.version} is deprecated{where}{reason}{use_instead}",
                severity="critical",
            )
        )

    # The user's own rule, so it stops an add like the registry's verdicts do. One warning however many
    # rules the release breaks, so the rule id appears once in the agent's `warnings` list.
    if insight.policy_violations and not insight.malware:
        warnings.append(
            PackageWarning(
                rule_id=RULE_POLICY_VIOLATION,
                message=(
                    f"Version {insight.policy_checked_version} breaks your supply-chain policy: "
                    f"{'; '.join(insight.policy_violations)}"
                ),
                severity="critical",
            )
        )

    # A retired package is already stopped above; its upstream verdict would only repeat that.
    maintenance_rule = MAINTENANCE_RULES.get(insight.maintenance_state or "")
    if maintenance_rule and not package_retired:
        rule_id, severity, reason = maintenance_rule
        warnings.append(
            PackageWarning(rule_id=rule_id, message=f"Maintenance: {reason} (changelog IQ)", severity=severity)
        )

    if insight.lookalike_of:
        warnings.append(
            PackageWarning(
                rule_id=RULE_LOOKALIKE,
                message=f"Name is close to the popular package '{insight.lookalike_of}' — check it is the one you mean",
                severity="warning",
            )
        )

    if insight.versions_count == 1:
        warnings.append(
            PackageWarning(
                rule_id=RULE_SINGLE_VERSION,
                message="Only one version published — possible typosquatting risk",
                severity="critical",
            )
        )

    if insight.maintainers_count is not None and insight.maintainers_count == 1:
        warnings.append(
            PackageWarning(
                rule_id=RULE_SINGLE_MAINTAINER,
                message="Single maintainer — bus factor risk (package depends on one person)",
                severity="warning",
            )
        )

    if insight.cooldown_days_remaining and insight.cooldown_days_remaining > 0:
        remaining = insight.cooldown_days_remaining
        msg = f"Latest version is new — {remaining} days until {settings.cooldown_period}-day cooldown expires"
        warnings.append(PackageWarning(rule_id=RULE_COOLDOWN_PERIOD, message=msg, severity="warning"))

    return apply_gate(warnings, gate, name) if gate else warnings


def unchecked_advisories(name: str, *, held_back: bool, answered: bool) -> list[PackageWarning]:
    """Warn that finding no CVE means nothing, because OSV was not asked about the package or did not answer.

    Kept out of `evaluate_package_rules` so that `gate.allow` cannot hide it.

    Args:
        name: The package.
        held_back: Whether its name is private, so it was not sent to OSV.
        answered: Whether OSV answered in full.

    Returns:
        One warning, or none when the advisories were checked.
    """
    if held_back:
        rule_id, message = RULE_PRIVATE_NOT_CHECKED, WARNING_PRIVATE_NOT_CHECKED.format(names=name)
    elif not answered:
        rule_id, message = RULE_ADVISORIES_NOT_CHECKED, WARNING_ADVISORIES_NOT_CHECKED
    else:
        return []
    return [PackageWarning(rule_id=rule_id, message=message, severity="warning")]
