"""CVE fixes the package manager's release cutoff refuses: found once, offered as one exemption each."""

import dataclasses
from datetime import UTC, datetime

from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.cve import CVE, AffectedRange, CveDatabase, Severity
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.service.project.cutoff_fixes import annotate_cutoff_held_fixes, distinct_ids, exemption_command
from tests.service.test_strategy_apply import make_record, make_registry, pv

CUTOFF = ReleaseCutoff(
    "uv exclude-newer",
    default=datetime(2026, 9, 18, tzinfo=UTC),
    exception_setting="[tool.uv] exclude-newer-package",
)
NOW = datetime(2026, 11, 25, tzinfo=UTC)
RELEASES = [
    pv("2026.7.22", published="2026-07-22T00:00:00Z"),
    pv("2026.8.1", published="2026-08-01T00:00:00Z"),  # before the cutoff, still affected
    pv("2026.10.18", published="2026-10-18T16:21:00Z"),  # the fix, after the cutoff
    pv("2026.11.20", published="2026-11-20T00:00:00Z"),
]


def advisory(cve_id: str = "GHSA-6q48-6c7w-9gw2", epss: float | None = None, fixed: str = "2026.10.18", **kw) -> CVE:
    return CVE(
        id=cve_id,
        cve_ids=kw.get("aliases", ()),
        source=CveDatabase.OSV,
        package_name="certifi",
        package_registry=ProjectPackagesRegistry.PYPI,
        summary="",
        severity=Severity.MEDIUM,
        affected_versions=(),
        affected_ranges=(AffectedRange(introduced="2019.3.9", fixed=fixed),),
        published=None,
        link="",
        epss=epss,
    )


def annotate(*cves: CVE, releases=RELEASES, cutoff: ReleaseCutoff | None = CUTOFF, blocked=None, others=()):
    record = make_record("certifi", "2026.7.22")
    record.cve = list(cves)
    record.package_advisories = list(others)
    annotate_cutoff_held_fixes(
        [record],
        make_registry({"certifi": releases}),
        cutoff,
        prereleases=Prereleases(),
        now=NOW,
        version_blocks={"certifi": blocked} if blocked else None,
    )
    return record.cutoff_held_fix


class TestAnnotateCutoffHeldFixes:
    def test_names_the_nearest_release_that_clears_the_cve(self) -> None:
        fix = annotate(advisory())

        assert fix is not None
        assert (fix.package_name, fix.installed_version, fix.version) == ("certifi", "2026.7.22", "2026.10.18")
        assert (fix.enforced_by, fix.exception_setting) == ("uv exclude-newer", "[tool.uv] exclude-newer-package")
        assert fix.cutoff == CUTOFF.default
        assert fix.published_at == datetime(2026, 10, 18, 16, 21, tzinfo=UTC)
        assert fix.fixes == ("GHSA-6q48-6c7w-9gw2",)

    def test_an_unscored_cve_counts_since_absent_evidence_is_not_absent_risk(self) -> None:
        assert annotate(advisory(epss=None)) is not None

    def test_a_suppressed_cve_never_asks_to_lift_a_cutoff(self) -> None:
        assert annotate(advisory(epss=0.001)) is None

    def test_malware_counts_whatever_its_score(self) -> None:
        assert annotate(advisory("MAL-1", epss=0.0)) is not None

    def test_a_malicious_release_is_never_offered_as_the_fix(self) -> None:
        malware = dataclasses.replace(
            advisory("MAL-2", epss=0.0), affected_versions=("2026.10.18",), affected_ranges=()
        )

        fix = annotate(advisory(), others=[malware])

        assert fix is not None and fix.version == "2026.11.20"

    def test_a_fix_the_cutoff_admits_needs_no_exemption(self) -> None:
        assert annotate(advisory(fixed="2026.8.1")) is None

    def test_no_release_clears_it_so_there_is_nothing_to_offer(self) -> None:
        assert annotate(advisory(fixed="2027.1.1")) is None

    def test_an_undated_fix_is_not_offered_since_the_only_exemption_lifts_the_whole_cutoff(self) -> None:
        refusing = ReleaseCutoff(
            "uv exclude-newer",
            default=CUTOFF.default,
            exception_setting=CUTOFF.exception_setting,
            admits_undated=False,
        )
        releases = [pv("2026.7.22", published="2026-07-22T00:00:00Z"), pv("2026.10.18", published=None)]

        assert annotate(advisory(), releases=releases, cutoff=refusing) is None

    def test_a_per_package_entry_that_already_admits_it_leaves_nothing_held(self) -> None:
        lifted = ReleaseCutoff(
            "uv exclude-newer",
            default=CUTOFF.default,
            per_package={"certifi": None},
            exception_setting=CUTOFF.exception_setting,
        )
        assert annotate(advisory(), cutoff=lifted) is None

    def test_a_cutoff_without_an_exception_setting_offers_nothing(self) -> None:
        # pip's `uploaded-prior-to`, or an npm that does not know `min-release-age-exclude`.
        pip = ReleaseCutoff("pip uploaded-prior-to", default=CUTOFF.default)
        assert annotate(advisory(), cutoff=pip) is None

    def test_no_cutoff_holds_nothing(self) -> None:
        assert annotate(advisory(), cutoff=None) is None

    def test_a_policy_blocked_release_is_never_offered(self) -> None:
        fix = annotate(advisory(), blocked={"2026.10.18": ("no provenance",)})

        assert fix is not None and fix.version == "2026.11.20"

    def test_a_package_without_a_cve_is_left_alone(self) -> None:
        assert annotate() is None


def test_aliases_of_one_advisory_are_named_once_in_a_stable_order() -> None:
    pysec = advisory("PYSEC-2026-4320", aliases=("GHSA-6q48-6c7w-9gw2",))
    ghsa = advisory("GHSA-6q48-6c7w-9gw2", aliases=("PYSEC-2026-4320",))

    assert distinct_ids([pysec, ghsa]) == distinct_ids([ghsa, pysec]) == ("GHSA-6q48-6c7w-9gw2",)


class TestExemptionCommand:
    def fix(self):
        return annotate(advisory())

    def test_the_current_project_needs_no_path(self) -> None:
        assert exemption_command(".", [self.fix()]) == "ossiq upgrade start --override certifi==2026.10.18"

    def test_another_project_is_named_and_quoted(self) -> None:
        command = exemption_command("my project", [self.fix()])
        assert command == "ossiq upgrade start 'my project' --override certifi==2026.10.18"

    def test_a_non_default_tier_rides_along(self) -> None:
        command = exemption_command(".", [self.fix()], "security")
        assert command == "ossiq upgrade start --update-strategy security --override certifi==2026.10.18"

    def test_the_default_tier_is_left_implicit(self) -> None:
        assert "--update-strategy" not in exemption_command(".", [self.fix()], "standard")

    def test_a_package_listed_twice_is_exempted_once(self) -> None:
        fix = self.fix()
        assert exemption_command(".", [fix, fix]).count("--override") == 1
