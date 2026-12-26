"""Tests for the package warning rules and the gate settings."""

import pytest

from ossiq.domain.common import ProjectPackagesRegistry, RegistryStatus
from ossiq.domain.exceptions import PackageNotOnRegistry
from ossiq.domain.gate import GateConfig
from ossiq.domain.package import Package
from ossiq.domain.version import PackageVersion
from ossiq.service.package.models import PackageWarning
from ossiq.service.package.prospective import fetch_prospective_detail
from ossiq.service.package.rules import (
    RULE_GATE_DENIED,
    RULE_LOOKALIKE,
    RULE_MAINTENANCE_ABANDONED,
    RULE_MAINTENANCE_DEPRECATED,
    RULE_MAINTENANCE_WINDING_DOWN,
    RULE_NOT_FOUND,
    RULE_PACKAGE_DEPRECATED,
    RULE_PACKAGE_QUARANTINED,
    RULE_VERSION_DEPRECATED,
    build_package_insight,
    evaluate_package_rules,
    registry_status_note,
)
from ossiq.settings import Settings
from tests.service.package.helpers import LEFT_PAD_NOTE, make_package, prospective_sources, pv


def rules_for(
    package: Package,
    versions: list[PackageVersion],
    *,
    requested: str | None = None,
    recommended: str | None = None,
) -> dict[str, PackageWarning]:
    insight = build_package_insight(
        package, versions, Settings(), recommended_version=recommended, requested_version=requested
    )
    return {warning.rule_id: warning for warning in evaluate_package_rules(insight, Settings())}


class TestRetiredPackageRules:
    def test_a_deprecated_npm_package_is_a_critical_warning_quoting_the_maintainer(self) -> None:
        warnings = rules_for(make_package(RegistryStatus.DEPRECATED, message=LEFT_PAD_NOTE), [pv("1.0.0"), pv("2.0.0")])

        warning = warnings[RULE_PACKAGE_DEPRECATED]
        assert warning.severity == "critical"
        assert warning.message == f'Deprecated on npm: "{LEFT_PAD_NOTE}" — look for an alternative'

    def test_an_archived_pypi_package_names_pypi_and_has_no_quote_to_make(self) -> None:
        package = make_package(RegistryStatus.ARCHIVED, registry=ProjectPackagesRegistry.PYPI)

        warning = rules_for(package, [pv("1.0.0"), pv("2.0.0")])[RULE_PACKAGE_DEPRECATED]

        assert warning.severity == "critical"
        assert warning.message == "Archived on PyPI — look for an alternative"

    def test_a_quarantined_package_is_critical_and_not_called_deprecated(self) -> None:
        package = make_package(RegistryStatus.QUARANTINED, registry=ProjectPackagesRegistry.PYPI)

        warnings = rules_for(package, [pv("1.0.0"), pv("2.0.0")])

        assert RULE_PACKAGE_DEPRECATED not in warnings
        assert warnings[RULE_PACKAGE_QUARANTINED].severity == "critical"
        assert "Quarantined on PyPI" in warnings[RULE_PACKAGE_QUARANTINED].message

    @pytest.mark.parametrize("status", [RegistryStatus.ACTIVE, None])
    def test_an_active_or_unjudged_package_raises_none_of_them(self, status: RegistryStatus | None) -> None:
        warnings = rules_for(make_package(status), [pv("1.0.0"), pv("2.0.0")])

        assert not {RULE_PACKAGE_DEPRECATED, RULE_PACKAGE_QUARANTINED, RULE_VERSION_DEPRECATED} & warnings.keys()

    def test_the_registrys_own_words_are_carried_verbatim_for_the_renderer_to_escape(self) -> None:
        warning = rules_for(make_package(RegistryStatus.DEPRECATED, message="see [docs] now"), [pv("1.0.0")])[
            RULE_PACKAGE_DEPRECATED
        ]

        assert '"see [docs] now"' in warning.message


class TestRequestedReleaseRule:
    VERSIONS = [pv("1.0.0"), pv("2.0.0", is_deprecated=True, deprecation_message="update to 3"), pv("3.0.0")]

    def test_a_deprecated_release_asked_for_by_name_is_critical_and_points_at_the_recommendation(self) -> None:
        warnings = rules_for(
            make_package(RegistryStatus.ACTIVE, latest="3.0.0"), self.VERSIONS, requested="2.0.0", recommended="3.0.0"
        )

        warning = warnings[RULE_VERSION_DEPRECATED]
        assert warning.severity == "critical"
        assert warning.message == 'Version 2.0.0 is deprecated on npm: "update to 3" — use 3.0.0 instead'

    def test_no_pointer_when_the_recommendation_is_the_release_itself(self) -> None:
        warning = rules_for(make_package(RegistryStatus.ACTIVE), self.VERSIONS, requested="2.0.0", recommended="2.0.0")[
            RULE_VERSION_DEPRECATED
        ]

        assert "instead" not in warning.message

    def test_a_release_that_is_not_deprecated_raises_nothing(self) -> None:
        warnings = rules_for(make_package(RegistryStatus.ACTIVE), self.VERSIONS, requested="3.0.0", recommended="3.0.0")

        assert RULE_VERSION_DEPRECATED not in warnings

    def test_a_release_that_does_not_exist_raises_nothing(self) -> None:
        warnings = rules_for(make_package(RegistryStatus.ACTIVE), self.VERSIONS, requested="9.9.9", recommended="3.0.0")

        assert RULE_VERSION_DEPRECATED not in warnings

    def test_without_a_request_the_releases_are_not_judged(self) -> None:
        warnings = rules_for(make_package(RegistryStatus.ACTIVE), self.VERSIONS, recommended="3.0.0")

        assert RULE_VERSION_DEPRECATED not in warnings

    def test_it_is_redundant_once_the_whole_package_is_retired(self) -> None:
        warnings = rules_for(
            make_package(RegistryStatus.DEPRECATED, message=LEFT_PAD_NOTE),
            [pv("2.0.0", is_deprecated=True)],
            requested="2.0.0",
            recommended="2.0.0",
        )

        assert RULE_PACKAGE_DEPRECATED in warnings
        assert RULE_VERSION_DEPRECATED not in warnings


class TestRegistryStatusNote:
    @pytest.mark.parametrize("status", [None, RegistryStatus.ACTIVE])
    def test_nothing_to_state_for_an_active_or_unjudged_package(self, status: RegistryStatus | None) -> None:
        assert registry_status_note(status, ProjectPackagesRegistry.NPM, "ignored") is None

    def test_names_the_registry_and_quotes_the_message(self) -> None:
        note = registry_status_note(RegistryStatus.DEPRECATED, ProjectPackagesRegistry.NPM, LEFT_PAD_NOTE)

        assert note == f'deprecated on npm: "{LEFT_PAD_NOTE}"'

    def test_omits_the_quote_when_there_is_no_message(self) -> None:
        assert registry_status_note(RegistryStatus.ARCHIVED, ProjectPackagesRegistry.PYPI, None) == "archived on PyPI"

    def test_omits_the_registry_when_the_caller_does_not_know_it(self) -> None:
        assert registry_status_note(RegistryStatus.DEPRECATED, None, "moved") == 'deprecated: "moved"'


class TestMaintenanceAndLookalikeRules:
    @staticmethod
    def rules(**insight_kwargs) -> dict[str, PackageWarning]:
        package = make_package(insight_kwargs.pop("status", RegistryStatus.ACTIVE))
        insight = build_package_insight(package, [pv("1.0.0"), pv("2.0.0")], Settings(), **insight_kwargs)
        return {warning.rule_id: warning for warning in evaluate_package_rules(insight, Settings())}

    @pytest.mark.parametrize(
        ("state", "rule", "severity"),
        [
            ("deprecated", RULE_MAINTENANCE_DEPRECATED, "critical"),
            ("abandoned", RULE_MAINTENANCE_ABANDONED, "warning"),
            ("winding_down", RULE_MAINTENANCE_WINDING_DOWN, "warning"),
        ],
    )
    def test_only_a_deprecated_verdict_blocks(self, state, rule, severity) -> None:
        assert self.rules(maintenance_state=state)[rule].severity == severity

    def test_a_maintained_or_unmeasured_package_raises_no_maintenance_rule(self) -> None:
        for state in ("maintained", None):
            assert not {r for r in self.rules(maintenance_state=state) if r.startswith("MAINTENANCE_")}

    def test_a_retired_package_is_not_blamed_twice(self) -> None:
        rules = self.rules(maintenance_state="deprecated", status=RegistryStatus.DEPRECATED)

        assert RULE_PACKAGE_DEPRECATED in rules
        assert RULE_MAINTENANCE_DEPRECATED not in rules

    def test_a_lookalike_warns_and_names_the_package_it_resembles(self) -> None:
        warning = self.rules(lookalike_of="react")[RULE_LOOKALIKE]

        assert warning.severity == "warning"
        assert "'react'" in warning.message


class TestGateSettings:
    """`gate:` in `.ossiq.yaml` moves a rule's severity or drops it; a missing name is out of its reach."""

    @staticmethod
    def rules(gate: GateConfig, *, status=RegistryStatus.ACTIVE, **insight_kwargs) -> dict[str, str]:
        insight = build_package_insight(make_package(status), [pv("1.0.0"), pv("2.0.0")], Settings(), **insight_kwargs)
        warnings = evaluate_package_rules(insight, Settings(), name="pkg", gate=gate)
        return {warning.rule_id: warning.severity for warning in warnings}

    def test_block_and_warn_move_a_rule_both_ways(self) -> None:
        gate = GateConfig(block=frozenset({"lookalike"}), warn=frozenset({"deprecated"}))

        rules = self.rules(gate, lookalike_of="react", maintenance_state="deprecated")

        assert rules == {RULE_LOOKALIKE: "critical", RULE_MAINTENANCE_DEPRECATED: "warning"}

    def test_allow_lifts_health_signals_and_a_registry_deprecation(self) -> None:
        gate = GateConfig(allow=("p*",))

        assert self.rules(gate, status=RegistryStatus.DEPRECATED, lookalike_of="react") == {}

    def test_allow_never_lifts_a_quarantine(self) -> None:
        rules = self.rules(GateConfig(allow=("pkg",)), status=RegistryStatus.QUARANTINED)

        assert rules == {RULE_PACKAGE_QUARANTINED: "critical"}

    def test_deny_blocks_even_a_name_that_allow_matches(self) -> None:
        assert self.rules(GateConfig(allow=("pkg",), deny=("PKG",))) == {RULE_GATE_DENIED: "critical"}

    def test_a_name_no_glob_matches_is_judged_as_before(self) -> None:
        gate = GateConfig(allow=("other",), deny=("@scope/*",))

        assert self.rules(gate, lookalike_of="react") == {RULE_LOOKALIKE: "warning"}

    def test_a_name_the_registry_does_not_have_stays_blocked_when_allowed(self) -> None:
        sources = prospective_sources(make_package(None), [pv("1.0.0")])
        sources.gate = GateConfig(allow=("*",))
        sources.packages_registry.packages_info_batch.side_effect = PackageNotOnRegistry("pkg")

        detail = fetch_prospective_detail("pkg", sources, Settings())

        assert [warning.rule_id for warning in detail.warnings] == [RULE_NOT_FOUND]
