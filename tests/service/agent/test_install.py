"""Tests for the `add` and `check` agent decisions."""

import dataclasses

import pytest

from ossiq.domain.common import ProjectPackagesRegistry, RegistryStatus
from ossiq.domain.cve import CVE
from ossiq.domain.package import Package
from ossiq.domain.version import (
    PackageVersion,
)
from ossiq.service.agent.install import build_add_decide, build_check_decide
from ossiq.service.package.models import PackageDetailResult, PackageInsight, PackageWarning
from ossiq.service.package.rules import (
    RULE_LOOKALIKE,
    RULE_MAINTENANCE_ABANDONED,
    RULE_NOT_FOUND,
    RULE_PACKAGE_DEPRECATED,
    RULE_SINGLE_MAINTAINER,
    RULE_SINGLE_VERSION,
    RULE_VERSION_DEPRECATED,
    build_package_insight,
    evaluate_package_rules,
)
from ossiq.service.project.models import ScanRecord
from ossiq.settings import Settings
from tests.service.agent.helpers import make_cve, make_record


def make_insight(latest: str = "2.0.0", recommended: str | None = "2.0.0", maintainers: int = 5) -> PackageInsight:
    return PackageInsight(
        versions_count=10,
        maintainers_count=maintainers,
        downloads_recent=1000,
        latest_version=latest,
        latest_version_age_days=400,
        recommended_version=recommended,
        recommended_version_age_days=400,
        cooldown_days_remaining=None,
    )


def make_detail(insight: PackageInsight, warnings: list[PackageWarning], cves: list[CVE]) -> PackageDetailResult:
    return PackageDetailResult(
        records=[],
        transitive_cve_groups=[],
        project_name="proj",
        packages_registry="PYPI",
        insight=insight,
        warnings=warnings,
        is_prospective=True,
        prospective_name="somepkg",
        prospective_cves=cves,
    )


# --- add decision --------------------------------------------------------------


def test_add_install_when_clean_and_at_latest():
    detail = make_detail(make_insight(latest="2.0.0", recommended="2.0.0"), warnings=[], cves=[])
    decision = build_add_decide(detail)
    assert decision["next_action"] == "install"
    assert decision["recommended_version"] == "2.0.0"
    assert decision["operation"] == "add"
    assert decision["registry"] == "pypi"
    # The skills ship apart from the CLI, so the version leads: a reader checks it before the rest.
    assert list(decision)[0] == "schema_version" and decision["schema_version"] == 1


def test_add_caution_on_single_maintainer():
    warning = PackageWarning(RULE_SINGLE_MAINTAINER, "Single maintainer — bus factor risk", "warning")
    detail = make_detail(make_insight(maintainers=1), warnings=[warning], cves=[])
    decision = build_add_decide(detail, requested_version="2.0.0")
    assert decision["next_action"] == "install with caution"
    assert RULE_SINGLE_MAINTAINER in decision["warnings"]
    assert decision["requested_version"] == "2.0.0"


def test_add_do_not_install_on_critical_warning():
    warning = PackageWarning(RULE_SINGLE_VERSION, "Only one version — typosquat risk", "critical")
    detail = make_detail(make_insight(), warnings=[warning], cves=[])
    assert build_add_decide(detail)["next_action"] == "do not install"


def test_add_caution_when_cve_present():
    detail = make_detail(make_insight(), warnings=[], cves=[make_cve()])
    decision = build_add_decide(detail)
    assert decision["next_action"] == "install with caution"
    assert decision["cves"][0]["id"] == "CVE-2023-0001"


# --- check decision ------------------------------------------------------------


def check_of(
    warnings: list[PackageWarning],
    cves: list[CVE] | None = None,
    *,
    maintenance_state: str | None = None,
    registry_status: RegistryStatus | None = None,
) -> dict:
    insight = dataclasses.replace(make_insight(), maintenance_state=maintenance_state, registry_status=registry_status)
    return build_check_decide(make_detail(insight, warnings, cves or []))


def test_check_allows_a_clean_package_and_names_the_version_to_install():
    decision = check_of([], maintenance_state="maintained")

    assert list(decision)[0] == "schema_version"
    assert (decision["operation"], decision["verdict"], decision["status"]) == ("check", "allow", "maintained")
    assert (decision["package"], decision["version"], decision["reason"], decision["warnings"]) == (
        "somepkg",
        "2.0.0",
        None,
        [],
    )


def test_check_warns_on_a_warning_and_gives_it_as_the_reason():
    warning = PackageWarning(RULE_MAINTENANCE_ABANDONED, "Maintenance: its upstream project looks abandoned", "warning")

    decision = check_of([warning], maintenance_state="abandoned")

    assert (decision["verdict"], decision["status"]) == ("warn", "abandoned")
    assert decision["reason"] == warning.message
    assert decision["warnings"] == [RULE_MAINTENANCE_ABANDONED]


def test_check_warns_on_a_cve_alone_and_still_has_a_reason():
    decision = check_of([], [make_cve()])

    assert decision["verdict"] == "warn"
    assert "CVE-2023-0001" in decision["reason"]


def test_check_blocks_on_a_critical_warning_and_gives_the_critical_one_as_the_reason():
    caution = PackageWarning(RULE_LOOKALIKE, "Name is close to 'react'", "warning")
    critical = PackageWarning(RULE_SINGLE_VERSION, "Only one version — typosquat risk", "critical")

    decision = check_of([caution, critical])

    assert (decision["verdict"], decision["reason"]) == ("block", critical.message)


def test_check_reports_the_registrys_retirement_before_the_maintenance_verdict():
    warning = PackageWarning(RULE_PACKAGE_DEPRECATED, "Deprecated on npm", "critical")

    decision = check_of([warning], maintenance_state="maintained", registry_status=RegistryStatus.DEPRECATED)

    assert (decision["verdict"], decision["status"]) == ("block", "deprecated")


def test_check_has_status_unknown_when_nobody_judged_the_maintenance():
    assert check_of([])["status"] == "unknown"


def test_check_blocks_a_missing_name_with_no_version():
    detail = PackageDetailResult(
        records=[],
        transitive_cve_groups=[],
        project_name="",
        packages_registry="npm",
        warnings=[PackageWarning(RULE_NOT_FOUND, "Not found on npm", "critical")],
        is_prospective=True,
        prospective_name="no-such-pkg",
    )

    decision = build_check_decide(detail, "add")

    assert (decision["operation"], decision["package"], decision["version"]) == ("add", "no-such-pkg", None)
    assert (decision["verdict"], decision["status"], decision["reason"]) == ("block", "not_found", "Not found on npm")


def make_installed_detail(record: ScanRecord, insight: PackageInsight | None) -> PackageDetailResult:
    return PackageDetailResult(
        records=[record],
        transitive_cve_groups=[],
        project_name="proj",
        packages_registry="PYPI",
        insight=insight,
        warnings=[],
        is_prospective=False,
    )


@pytest.mark.parametrize(
    "record_kwargs,is_prospective,expected",
    [
        (
            {"name": "pydantic", "installed": "1.10.13", "latest_in_range": "1.10.13", "latest_in_major": "1.10.26"},
            False,
            {"latest_in_range": "1.10.13", "latest_in_major": "1.10.26"},
        ),
        (
            {"name": "pydantic", "installed": "1.10.13", "latest_compatible_major": "1.10.26"},
            False,
            {"latest_compatible_major": "1.10.26"},
        ),
        (None, True, {"latest_in_range": None, "latest_in_major": None}),
        (None, True, {"latest_compatible_major": None}),
    ],
    ids=[
        "installed_package_includes_ladder",
        "installed_package_includes_latest_compatible_major",
        "prospective_package_ladder_is_null",
        "prospective_package_latest_compatible_major_is_null",
    ],
)
def test_add_decide_ladder_and_latest_compatible_major(
    record_kwargs: dict | None, is_prospective: bool, expected: dict
):
    if is_prospective:
        detail = make_detail(make_insight(), warnings=[], cves=[])
    else:
        assert record_kwargs is not None
        record = make_record(**record_kwargs)
        detail = make_installed_detail(record, make_insight(latest="2.13.5", recommended="1.10.26"))
    decision = build_add_decide(detail)
    for key, value in expected.items():
        assert decision[key] == value


# --- the registry retired the package ----------------------------------------


def registry_package(status: RegistryStatus | None, *, message: str | None = None) -> Package:
    return Package(
        registry=ProjectPackagesRegistry.NPM,
        name="left-pad",
        latest_version="1.3.0",
        next_version=None,
        repo_url=None,
        registry_status=status,
        deprecation_message=message,
    )


def registry_release(version: str) -> PackageVersion:
    return PackageVersion(
        version=version,
        license=None,
        package_url=f"https://www.npmjs.com/package/left-pad/v/{version}",
        declared_dependencies={},
    )


def test_add_do_not_install_when_the_registry_deprecated_the_package():
    # The reported bug: left-pad, deprecated on npm in every release, came back as `install`.
    package = registry_package(RegistryStatus.DEPRECATED, message="use String.prototype.padStart()")
    insight = build_package_insight(
        package, [registry_release("1.2.0"), registry_release("1.3.0")], Settings(), recommended_version="1.3.0"
    )
    detail = make_detail(insight, evaluate_package_rules(insight, Settings()), cves=[])

    decision = build_add_decide(detail)

    assert decision["next_action"] == "do not install"
    assert decision["warnings"] == [RULE_PACKAGE_DEPRECATED]
    assert any("use String.prototype.padStart()" in reason for reason in decision["reasons"])


def test_add_do_not_install_when_the_registry_quarantined_the_package():
    insight = build_package_insight(
        registry_package(RegistryStatus.QUARANTINED), [registry_release("1.2.0"), registry_release("1.3.0")], Settings()
    )
    detail = make_detail(insight, evaluate_package_rules(insight, Settings()), cves=[])

    assert build_add_decide(detail)["next_action"] == "do not install"


def test_add_still_installs_an_active_package():
    insight = build_package_insight(
        registry_package(RegistryStatus.ACTIVE),
        [registry_release("1.2.0"), registry_release("1.3.0")],
        Settings(),
        recommended_version="1.3.0",
    )
    insight.maintainers_count = 5
    detail = make_detail(insight, evaluate_package_rules(insight, Settings()), cves=[])

    assert build_add_decide(detail)["next_action"] == "install"


def test_add_do_not_install_a_deprecated_release_asked_for_by_name():
    releases = [
        registry_release("1.2.0"),
        dataclasses.replace(registry_release("1.3.0"), is_deprecated=True, deprecation_message="update to 2"),
    ]
    insight = build_package_insight(
        registry_package(RegistryStatus.ACTIVE),
        releases,
        Settings(),
        recommended_version="1.2.0",
        requested_version="1.3.0",
    )
    insight.maintainers_count = 5
    detail = make_detail(insight, evaluate_package_rules(insight, Settings()), cves=[])

    decision = build_add_decide(detail, requested_version="1.3.0")

    assert decision["next_action"] == "do not install"
    assert decision["warnings"] == [RULE_VERSION_DEPRECATED]
