"""Tests for the candidate ladder a strategy picks from."""

from packaging.version import Version

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.holds import RejectionDetail
from ossiq.domain.project import ConstraintSource
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.update_plan import TransitiveImpact
from ossiq.domain.version import PackageVersion
from ossiq.service.project.ladder import compute_version_ladder
from ossiq.service.project.strategy.candidates import build_candidates
from ossiq.service.update_impact.simulate import DirectUpdateImpact
from tests.service.strategy.helpers import NOW, make_record, make_registry, pv


class TestBuildCandidates:
    def test_rungs_agree_with_compute_version_ladder(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0"), pv("1.9.0"), pv("2.0.0")]})
        record = make_record("pkg", "1.0.0", version_constraint="<2.0.0")
        releases = list(registry.package_versions("pkg"))

        ladder = compute_version_ladder(releases, "1.0.0", "<2.0.0", registry, now=NOW)
        candidates = build_candidates(record, releases, registry, now=NOW).candidates

        in_range = [c for c in candidates if c.rung == RecommendationRung.IN_RANGE]
        assert max(in_range, key=lambda c: Version(c.version)).version == ladder.latest_in_range

        same_major = [c for c in candidates if c.rung in (RecommendationRung.IN_RANGE, RecommendationRung.IN_MAJOR)]
        assert max(same_major, key=lambda c: Version(c.version)).version == ladder.latest_in_major

    def test_rung_classified_against_the_declaration_not_the_lww_constraint(self) -> None:
        # version_constraint is a last-writer-wins accumulator across every parent that declares a
        # spec, so it can be some transitive parent's range rather than the root manifest's own.
        # The rung decides whether `ossiq apply` may write, so it has to follow the declaration -
        # otherwise the gate and the constraint shown to the user are different strings.
        registry = make_registry({"pkg": [pv("1.5.0"), pv("2.0.0")]})
        record = make_record("pkg", "1.0.0", version_constraint="<3.0.0", version_constraint_declared="<2.0.0")

        candidates = build_candidates(record, list(registry.package_versions("pkg")), registry, now=NOW).candidates
        rung_by_version = {c.version: c.rung for c in candidates}

        assert rung_by_version["1.5.0"] == RecommendationRung.IN_RANGE
        assert rung_by_version["2.0.0"] == RecommendationRung.LATEST

    def test_rung_falls_back_to_the_lww_constraint_when_nothing_is_declared(self) -> None:
        # Transitive-only records carry no declaration of their own; passing None through to the
        # matcher would admit every candidate as IN_RANGE and wipe out the widening hold.
        registry = make_registry({"pkg": [pv("1.5.0"), pv("2.0.0")]})
        record = make_record("pkg", "1.0.0", version_constraint="<2.0.0", version_constraint_declared=None)

        candidates = build_candidates(record, list(registry.package_versions("pkg")), registry, now=NOW).candidates
        rung_by_version = {c.version: c.rung for c in candidates}

        assert rung_by_version["1.5.0"] == RecommendationRung.IN_RANGE
        assert rung_by_version["2.0.0"] == RecommendationRung.LATEST

    def test_installed_version_itself_excluded(self) -> None:
        registry = make_registry({"pkg": [pv("1.0.0"), pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")
        candidates = build_candidates(record, list(registry.package_versions("pkg")), registry, now=NOW).candidates
        assert "1.0.0" not in {c.version for c in candidates}

    def test_qualifying_cve_flags_affected_candidate(self) -> None:
        from ossiq.domain.common import CveDatabase
        from ossiq.domain.cve import CVE, Severity

        registry = make_registry({"pkg": [pv("1.1.0"), pv("1.2.0")]})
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
                affected_versions=("1.1.0",),
                affected_ranges=(),
                published=None,
                link="https://example.test",
                epss=0.5,
            )
        ]
        candidates = build_candidates(record, list(registry.package_versions("pkg")), registry, now=NOW).candidates
        by_version = {c.version: c for c in candidates}
        assert by_version["1.1.0"].has_cve is True
        assert by_version["1.2.0"].has_cve is False


def advisory(advisory_id: str, *versions: str, epss: float | None = 0.5) -> CVE:
    return CVE(
        id=advisory_id,
        cve_ids=(),
        source=CveDatabase.OSV,
        package_name="pkg",
        package_registry=ProjectPackagesRegistry.PYPI,
        summary="bad",
        severity=Severity.HIGH,
        affected_versions=versions,
        affected_ranges=(),
        published=None,
        link="https://example.test",
        epss=epss,
    )


class TestBuildCandidatesAgainstPackageAdvisories:
    """A target is judged by every advisory of the package, not only the installed version's."""

    def build(self, installed: list[CVE], others: list[CVE]):
        registry = make_registry({"pkg": [pv("1.1.0"), pv("1.2.0")]})
        record = make_record("pkg", "1.0.0")
        record.cve = installed
        record.package_advisories = others
        return build_candidates(record, list(registry.package_versions("pkg")), registry, now=NOW)

    def test_a_release_with_a_new_exploitable_cve_is_not_clear(self) -> None:
        built = self.build([advisory("OLD", "1.0.0")], [advisory("NEW", "1.1.0")])

        assert {c.version: c.has_cve for c in built.candidates} == {"1.1.0": True, "1.2.0": False}

    def test_a_clean_package_is_not_moved_onto_a_cve(self) -> None:
        built = self.build([], [advisory("NEW", "1.2.0")])

        assert [c.version for c in built.candidates] == ["1.1.0"]
        assert [r.version for r in built.rejected] == ["1.2.0"]

    def test_a_malicious_release_is_rejected_whatever_its_score(self) -> None:
        built = self.build([advisory("OLD", "1.0.0")], [advisory("MAL-1", "1.2.0", epss=0.0)])

        assert [c.version for c in built.candidates] == ["1.1.0"]
        assert "malicious" in built.rejected[0].reason

    def test_a_low_score_advisory_only_marks_the_release(self) -> None:
        built = self.build([advisory("OLD", "1.0.0")], [advisory("LOW", "1.1.0", epss=0.001)])

        assert {c.version: (c.has_cve, c.adds_advisory) for c in built.candidates} == {
            "1.1.0": (False, True),
            "1.2.0": (False, False),
        }


class TestBuildCandidatesRejections:
    """A release that clears the structural pre-filter but fails validator is recorded as a
    RejectedCandidate instead of silently disappearing (item #6)."""

    def test_rejected_candidate_ossiq_authored_override_reason(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")
        blocking_record = make_record("blocked-dep", "2.0.0")
        blocking_record.constraint_info = ConstraintSource(
            type=ConstraintType.OVERRIDE, source_file="package.json", is_ossiq_authored=True
        )
        impact = DirectUpdateImpact(
            package_name="pkg",
            recommended_version="1.1.0",
            transitive_impacts=[
                TransitiveImpact(
                    package_name="blocked-dep",
                    current_version="2.0.0",
                    projected_version=None,
                    new_constraint=">=3.0.0",
                    driven_by="pkg",
                    has_conflict=True,
                    conflict=RejectionDetail("no version satisfies", (">=3.0.0", "==2.0.0")),
                )
            ],
            is_actionable=False,
        )

        built = build_candidates(
            record,
            list(registry.package_versions("pkg")),
            registry,
            now=NOW,
            validator=lambda _pkg, _ver: impact,
            transitive_by_name={"blocked-dep": blocking_record},
        )

        assert built.candidates == ()
        assert len(built.rejected) == 1
        assert built.rejected[0].version == "1.1.0"
        assert built.rejected[0].reason == "blocked-dep is held by an OSS IQ-authored override"
        assert built.rejected[0].detail == RejectionDetail("no version satisfies", (">=3.0.0", "==2.0.0"))
        # The one-line form every non-tabular surface still prints, unchanged by the split.
        assert built.rejected[0].full_reason == (
            "blocked-dep is held by an OSS IQ-authored override (no version satisfies: >=3.0.0, ==2.0.0)"
        )

    def test_rejected_candidate_user_authored_override_reason(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")
        blocking_record = make_record("blocked-dep", "2.0.0")
        blocking_record.constraint_info = ConstraintSource(
            type=ConstraintType.OVERRIDE, source_file="pyproject.toml", is_ossiq_authored=False
        )
        impact = DirectUpdateImpact(
            package_name="pkg",
            recommended_version="1.1.0",
            transitive_impacts=[
                TransitiveImpact(
                    package_name="blocked-dep",
                    current_version="2.0.0",
                    projected_version=None,
                    new_constraint=">=3.0.0",
                    driven_by="pkg",
                    has_conflict=True,
                    conflict=None,
                )
            ],
            is_actionable=False,
        )

        built = build_candidates(
            record,
            list(registry.package_versions("pkg")),
            registry,
            now=NOW,
            validator=lambda _pkg, _ver: impact,
            transitive_by_name={"blocked-dep": blocking_record},
        )

        assert built.rejected[0].reason == "blocked-dep is held by an override in pyproject.toml"

    def test_rejected_candidate_generic_reason_without_override(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0")]})
        record = make_record("pkg", "1.0.0")
        blocking_record = make_record("blocked-dep", "2.0.0")  # DECLARED, not OVERRIDE
        impact = DirectUpdateImpact(
            package_name="pkg",
            recommended_version="1.1.0",
            transitive_impacts=[
                TransitiveImpact(
                    package_name="blocked-dep",
                    current_version="2.0.0",
                    projected_version=None,
                    new_constraint=">=3.0.0",
                    driven_by="pkg",
                    has_conflict=True,
                    conflict=None,
                )
            ],
            is_actionable=False,
        )

        built = build_candidates(
            record,
            list(registry.package_versions("pkg")),
            registry,
            now=NOW,
            validator=lambda _pkg, _ver: impact,
            transitive_by_name={"blocked-dep": blocking_record},
        )

        assert built.rejected[0].reason == "blocked-dep requires >=3.0.0"

    def test_rejected_candidates_capped_one_per_rung_keeps_newest(self) -> None:
        """Multiple rejected releases at the same rung collapse to the newest; rejections at
        different rungs each surface."""
        registry = make_registry({"pkg": [pv("1.1.0"), pv("1.2.0"), pv("3.0.0")]})
        record = make_record("pkg", "1.0.0", version_constraint="<2.0.0")

        def validator(_pkg: str, ver: str) -> DirectUpdateImpact:
            return DirectUpdateImpact(
                package_name="pkg",
                recommended_version=ver,
                transitive_impacts=[],
                is_actionable=False,
            )

        built = build_candidates(
            record,
            list(registry.package_versions("pkg")),
            registry,
            now=NOW,
            validator=validator,
            transitive_by_name={},
        )

        assert built.candidates == ()
        # 1.1.0/1.2.0 both satisfy <2.0.0 (IN_RANGE) - only the newest (1.2.0) survives; 3.0.0 is
        # its own rung (LATEST) and always surfaces.
        assert [r.version for r in built.rejected] == ["1.2.0", "3.0.0"]


class TestBuildCandidatesStructuralGates:
    def test_gate_rejects_flagged_release_when_a_clean_alternative_exists(self) -> None:
        registry = make_registry({"pkg": [pv("1.1.0"), pv("2.0.0")]})
        record = make_record("pkg", "1.0.0")

        def gate(candidate: PackageVersion) -> str | None:
            return "known break" if candidate.version == "2.0.0" else None

        built = build_candidates(
            record, list(registry.package_versions("pkg")), registry, now=NOW, structural_gates=(gate,)
        )

        assert [c.version for c in built.candidates] == ["1.1.0"]
        assert len(built.rejected) == 1
        assert built.rejected[0].version == "2.0.0"
        assert built.rejected[0].reason == "known break"

    def test_gate_never_rejects_every_installable_release(self) -> None:
        """A structural gate must never blank the whole ladder - see build_candidates's docstring
        and the "recommend the newest anyway" rule for a fully-flagged package."""
        registry = make_registry({"pkg": [pv("2.0.0")]})
        record = make_record("pkg", "1.0.0")

        def gate(_candidate: PackageVersion) -> str | None:
            return "known break"

        built = build_candidates(
            record, list(registry.package_versions("pkg")), registry, now=NOW, structural_gates=(gate,)
        )

        assert [c.version for c in built.candidates] == ["2.0.0"]
        assert built.rejected == ()
