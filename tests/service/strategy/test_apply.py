"""Tests for writing a strategy's pick onto scan records."""

import dataclasses
from unittest.mock import MagicMock, patch

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, AffectedRange, Severity
from ossiq.domain.holds import RejectionDetail
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.project import ConstraintSource, IncomingEdge, InstalledCopy
from ossiq.domain.runtime import ModuleSystem
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.strategy.apply import apply_update_strategy
from ossiq.service.project.strategy.candidates import build_candidates
from ossiq.service.update.entries import entry_from_record
from ossiq.service.update.holds import is_held_for_widening
from ossiq.service.update_impact.simulate import DirectUpdateImpact, simulate_single
from ossiq.strategy.overrides import StrategyPlan
from ossiq.strategy.pyramid import UpdateStrategy
from tests.service.strategy.helpers import (
    CONSTRAINT_SOURCE,
    NOW,
    STANDARD_PLAN,
    UUID_ADVISORY,
    UUID_RELEASES,
    make_npm_registry,
    make_record,
    make_registry,
    pv,
    recommend_for_cjs_project,
)


class TestApplyUpdateStrategy:
    def test_only_given_records_are_touched(self) -> None:
        registry = make_registry({"a": [pv("1.1.0")], "b": [pv("2.1.0")]})
        record_a = make_record("a", "1.0.0")
        record_b = make_record("b", "2.0.0")

        apply_update_strategy(
            [record_a],
            registry,
            STANDARD_PLAN,
            versions_since={("a", "1.0.0"): list(registry.package_versions("a"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
        )

        assert record_a.recommended_version == "1.1.0"
        assert record_b.strategy_selection is None
        assert record_b.recommended_version is None

    def test_no_target_clears_any_prior_recommendation(self) -> None:
        registry = make_registry({"pkg": []})
        record = make_record("pkg", "1.0.0")
        record.recommended_version = "1.0.0"  # something stale from an earlier phase

        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={("pkg", "1.0.0"): []},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
        )

        assert record.recommended_version is None
        assert record.strategy_selection is not None

    def test_resimulates_impacts_when_target_changes(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")
        impact = DirectUpdateImpact(
            package_name="pkg",
            recommended_version="1.1.0",
            transitive_impacts=[],
            is_actionable=True,
        )

        with patch("ossiq.service.project.strategy.apply.simulate_single", return_value=impact) as mocked:
            apply_update_strategy(
                [record],
                registry,
                STANDARD_PLAN,
                versions_since={("pkg", "1.0.0"): list(registry.package_versions("pkg"))},
                transitive_by_name={},
                installed_names=set(),
                prereleases=Prereleases(),
                now=NOW,
            )

        assert mocked.called
        assert record.recommended_version == "1.1.0"
        assert record.update_transitive_impacts == []

    def test_clears_transitive_impacts_when_resimulation_not_actionable(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")
        record.update_transitive_impacts = [
            TransitiveImpact(
                package_name="stale-dep",
                current_version="1.0.0",
                projected_version="1.0.0",
                new_constraint=">=1.0.0",
                driven_by="pkg",
                has_conflict=False,
                conflict=None,
            )
        ]
        impact = DirectUpdateImpact(
            package_name="pkg",
            recommended_version="1.1.0",
            transitive_impacts=[],
            is_actionable=False,
        )

        with patch("ossiq.service.project.strategy.apply.simulate_single", return_value=impact):
            apply_update_strategy(
                [record],
                registry,
                STANDARD_PLAN,
                versions_since={("pkg", "1.0.0"): list(registry.package_versions("pkg"))},
                transitive_by_name={},
                installed_names=set(),
                prereleases=Prereleases(),
                now=NOW,
            )

        assert record.update_transitive_impacts == []

    def test_fresh_minimal_diff_pick_carries_accurate_age(self) -> None:
        """A minimal-diff (security) pick's age must be accurate so is_held_for_cooldown
        downstream can still hold it — a fresh pick is not exempt just because it fixes a CVE
        unless the record itself carries the CVE."""
        from ossiq.domain.common import CveDatabase
        from ossiq.domain.cve import CVE, Severity

        registry = make_registry({"pkg": [pv("1.1.0", published="2024-05-30T00:00:00Z")]})
        record = make_record("pkg", "1.0.0")
        record.cve = [
            CVE(
                id="CVE-1",
                cve_ids=("CVE-1",),
                source=CveDatabase.OSV,
                package_name="pkg",
                package_registry=ProjectPackagesRegistry.PYPI,
                summary="bad",
                severity=Severity.HIGH,
                affected_versions=("1.0.0",),
                affected_ranges=(),
                published=None,
                link="https://example.test",
                epss=0.5,
            )
        ]
        plan = StrategyPlan(default=UpdateStrategy.SECURITY)

        apply_update_strategy(
            [record],
            registry,
            plan,
            versions_since={("pkg", "1.0.0"): list(registry.package_versions("pkg"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
        )

        assert record.recommended_version == "1.1.0"
        assert record.recommended_version_reason is not None
        assert record.recommended_version_reason.age_days == 2  # published 2 days before NOW


class TestApplyUpdateStrategyRejectedCandidates:
    """apply_update_strategy is the single writer of rejected_candidates for direct records."""

    def test_written_even_when_no_target_is_selected(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")

        def validator(_pkg: str, ver: str) -> DirectUpdateImpact:
            return DirectUpdateImpact(
                package_name="pkg",
                recommended_version=ver,
                transitive_impacts=[],
                is_actionable=False,
            )

        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={("pkg", "1.0.0"): list(registry.package_versions("pkg"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
            validator=validator,
        )

        assert record.recommended_version is None
        assert len(record.rejected_candidates) == 1
        assert record.rejected_candidates[0].version == "1.1.0"

    def test_written_alongside_a_lower_recommendation(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0"), pv("2.0.0")]})
        record = make_record("pkg", "1.0.0")

        def validator(_pkg: str, ver: str) -> DirectUpdateImpact:
            accepted = ver == "1.1.0"
            return DirectUpdateImpact(
                package_name="pkg",
                recommended_version=ver,
                transitive_impacts=[],
                is_actionable=accepted,
            )

        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={("pkg", "1.0.0"): list(registry.package_versions("pkg"))},
            transitive_by_name={},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
            validator=validator,
        )

        assert record.recommended_version == "1.1.0"
        assert len(record.rejected_candidates) == 1
        assert record.rejected_candidates[0].version == "2.0.0"


class TestNestedCopiesAreNotRejected:
    """npm nests a further copy for an ordinary dependency, so only an override can reject a candidate."""

    @staticmethod
    def update(
        registry: MagicMock, record: ScanRecord, dependency: ScanRecord, requires: dict[tuple[str, str], dict[str, str]]
    ) -> None:
        registry.package_version_requires.side_effect = lambda name, version: requires.get((name, version), {})

        def validator(pkg: str, ver: str) -> DirectUpdateImpact:
            return simulate_single(
                pkg, ver, {dependency.package_name: dependency}, registry, now=NOW, installed_version="1.0.0"
            )

        apply_update_strategy(
            [record],
            registry,
            STANDARD_PLAN,
            versions_since={(record.package_name, "1.0.0"): list(registry.package_versions(record.package_name))},
            transitive_by_name={dependency.package_name: dependency},
            installed_names=set(),
            prereleases=Prereleases(),
            now=NOW,
            validator=validator,
        )

    def test_a_candidate_needing_a_range_another_copy_satisfies_is_recommended(self) -> None:
        registry = make_npm_registry({"pkg": [pv("1.0.0"), pv("1.0.1")], "dep": [pv("10.2.5"), pv("9.0.9")]})
        record = make_record("pkg", "1.0.0", version_constraint="~1.0.0")
        dep = make_record("dep", "9.0.9")
        dep.installed_copies = [
            InstalledCopy("9.0.9", (IncomingEdge("other", "1.0.0", "^9.0.1"),), CONSTRAINT_SOURCE),
            InstalledCopy("10.2.5", (IncomingEdge("pkg", "1.0.0", "^10.2.4"),), CONSTRAINT_SOURCE),
        ]

        self.update(registry, record, dep, {("pkg", "1.0.1"): {"dep": "^10.2.4"}})

        assert record.recommended_version == "1.0.1"
        assert record.rejected_candidates == []

    def test_a_candidate_needing_a_version_no_copy_has_is_recommended_with_a_new_copy(self) -> None:
        registry = make_npm_registry({"pkg": [pv("1.0.0"), pv("1.0.1")], "dep": [pv("11.0.0"), pv("10.2.5")]})
        record = make_record("pkg", "1.0.0", version_constraint="~1.0.0")
        dep = make_record("dep", "10.2.5")

        self.update(registry, record, dep, {("pkg", "1.0.1"): {"dep": "^11.0.0"}})

        assert record.recommended_version == "1.0.1"
        assert record.rejected_candidates == []
        assert [(i.package_name, i.kind) for i in record.update_transitive_impacts] == [("dep", ImpactKind.NEW_COPY)]

    def test_an_override_the_user_wrote_still_rejects_and_is_named(self) -> None:
        registry = make_npm_registry({"pkg": [pv("1.0.0"), pv("1.0.1")], "dep": [pv("2.0.0"), pv("1.0.0")]})
        record = make_record("pkg", "1.0.0", version_constraint="~1.0.0")
        forced = ConstraintSource(
            type=ConstraintType.OVERRIDE, source_file="package.json", override_value="1.0.0", is_ossiq_authored=False
        )
        dep = make_record("dep", "1.0.0")
        dep.constraint_info = forced
        dep.installed_copies = [InstalledCopy("1.0.0", (), forced)]

        self.update(registry, record, dep, {("pkg", "1.0.1"): {"dep": "2.0.0"}})

        assert record.recommended_version is None
        assert [rc.version for rc in record.rejected_candidates] == ["1.0.1"]
        assert record.rejected_candidates[0].reason == "dep is held by an override in package.json"
        assert record.rejected_candidates[0].detail == RejectionDetail("forced to 1.0.0, wanted", ("2.0.0",))


# npm advisories as OSV actually publishes them: ranges only, `affected_versions` empty. The
# fixtures above enumerate versions, which no npm record does - and is why D7 went unnoticed.
QS_RELEASES = [pv(v, module_system=ModuleSystem.CJS) for v in ("6.10.1", "6.10.2", "6.10.3", "6.11.0")]
QS_ADVISORY = CVE(
    id="GHSA-hrpp-h998-j3pp",
    cve_ids=("CVE-2022-24999",),
    source=CveDatabase.OSV,
    package_name="qs",
    package_registry=ProjectPackagesRegistry.NPM,
    summary="qs vulnerable to Prototype Pollution",
    severity=Severity.HIGH,
    affected_versions=(),
    published=None,
    link="https://osv.dev/GHSA-hrpp-h998-j3pp",
    epss=0.1506,
    affected_ranges=(AffectedRange(introduced="6.10.0", fixed="6.10.3"), AffectedRange(fixed="6.2.4")),
)
UUID_RANGE_ADVISORY = dataclasses.replace(
    UUID_ADVISORY,
    affected_versions=(),
    epss=0.5,
    affected_ranges=(
        AffectedRange(fixed="11.1.1"),
        AffectedRange(introduced="12.0.0", fixed="12.0.1"),
        AffectedRange(introduced="13.0.0", fixed="13.0.1"),
    ),
)


class TestNpmAdvisoryRangesD7:
    """D7 reproduction: an npm advisory without enumerated versions read every release as clean."""

    def test_candidate_inside_an_advisory_range_carries_the_cve(self) -> None:
        registry = make_npm_registry({"qs": QS_RELEASES})
        record = make_record("qs", "6.10.1")
        record.cve = [QS_ADVISORY]

        candidates = build_candidates(record, QS_RELEASES, registry, now=NOW).candidates
        by_version = {c.version: c.has_cve for c in candidates}

        assert by_version == {"6.10.2": True, "6.10.3": False, "6.11.0": False}

    def test_security_tier_steps_over_a_release_still_inside_the_range(self) -> None:
        record = recommend_for_cjs_project(
            "qs", QS_RELEASES, "6.10.1", node_version=None, strategy=UpdateStrategy.SECURITY, cves=[QS_ADVISORY]
        )

        assert record.recommended_version == "6.10.3"

    def test_security_tier_moves_uuid_to_the_first_release_outside_every_range(self) -> None:
        record = recommend_for_cjs_project(
            "uuid",
            UUID_RELEASES,
            "8.3.2",
            node_version=None,
            strategy=UpdateStrategy.SECURITY,
            cves=[UUID_RANGE_ADVISORY],
        )

        assert record.recommended_version == "11.1.1"

    def test_that_fix_past_the_declared_range_is_written_not_held_for_widening(self) -> None:
        """uuid is pinned to 8.3.2, so 11.1.1 widens the range: the CVE motive is the authorization."""
        record = recommend_for_cjs_project(
            "uuid",
            UUID_RELEASES,
            "8.3.2",
            node_version=None,
            strategy=UpdateStrategy.SECURITY,
            cves=[UUID_RANGE_ADVISORY],
        )

        assert record.strategy_selection is not None
        assert record.strategy_selection.widening_authorized is True
        entry = entry_from_record(record, is_direct=True)
        assert entry.widens_constraint is True
        assert not is_held_for_widening(entry, UpdateStrategy.SECURITY)
