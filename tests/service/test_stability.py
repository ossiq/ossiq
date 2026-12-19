"""Tests for ossiq.service.project.stability."""

import json
from dataclasses import asdict
from datetime import UTC, datetime, timedelta

import pytest

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.project import ConstraintSource
from ossiq.domain.repository import Repository
from ossiq.domain.version import VERSION_LATEST, VersionsDifference
from ossiq.risk.maintenance import (
    NO_DEPRECATION,
    DeprecationEvidence,
    DeprecationSignal,
    MaintenanceAssessment,
    MaintenanceState,
)
from ossiq.risk.stability import EngagementBucket, EngagementSeries
from ossiq.risk.triage import ACTION_EVICT, ACTION_REFACTOR, ACTION_RETAIN
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.stability import (
    RemoteMaintenance,
    RepositoryStability,
    populate_stability,
    remote_maintenance,
)

NOW = datetime(2026, 11, 30, tzinfo=UTC)


def make_cve(epss: float | None) -> CVE:
    return CVE(
        id="CVE-2026-0001",
        cve_ids=("CVE-2026-0001",),
        source=CveDatabase.OSV,
        package_name="example",
        package_registry=ProjectPackagesRegistry.PYPI,
        summary="example vulnerability",
        severity=Severity.HIGH,
        affected_versions=("1.0.0",),
        affected_ranges=(),
        published=None,
        link="https://example.test/advisory",
        epss=epss,
    )


def make_record(
    package_name: str,
    *,
    cve: list[CVE] | None = None,
    repository: Repository | None = None,
    deprecation: DeprecationEvidence | None = None,
) -> ScanRecord:
    return ScanRecord(
        package_name=package_name,
        dependency_name=package_name,
        is_optional_dependency=False,
        installed_version="1.0.0",
        latest_version="1.0.0",
        versions_diff_index=VersionsDifference("1.0.0", "1.0.0", VERSION_LATEST, "ignored"),
        time_lag_days=0,
        releases_lag=0,
        cve=cve or [],
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml"),
        repository=repository,
        deprecation=deprecation,
    )


def verdict(state: MaintenanceState = MaintenanceState.MAINTAINED, p_not_maintained: float = 0.05) -> RemoteMaintenance:
    assessment = MaintenanceAssessment(
        posterior={state: 1.0}, state=state, p_not_maintained=p_not_maintained, observations={}
    )
    return RemoteMaintenance(RepositoryStability(commits_sampled=25), NO_DEPRECATION, assessment)


DEAD = verdict(MaintenanceState.ABANDONED, 0.9)


class TestPopulateStability:
    def test_a_verdict_is_taken_as_measured(self) -> None:
        records = [make_record("alpha"), make_record("beta")]
        answered = verdict()

        project = populate_stability(records, NOW, remote={"alpha": answered, "beta": answered})

        assert all(record.stability is answered.stability for record in records)
        assert all(record.maintenance is answered.maintenance for record in records)
        assert all(record.triage is not None and record.triage.action == ACTION_RETAIN for record in records)
        assert (project.scored_packages, project.unmaintained_packages) == (2, 0)

    def test_without_a_verdict_a_record_stays_unknown_never_unstable(self) -> None:
        # Even an archived repository is not judged here: changelog IQ is the only source of a verdict.
        deprecation = DeprecationEvidence(frozenset({DeprecationSignal.ARCHIVED}), None)
        record = make_record("alpha", deprecation=deprecation)

        project = populate_stability([record], NOW, remote={})

        assert (record.stability, record.maintenance) == (None, None)
        assert record.triage is not None and record.triage.action == ACTION_RETAIN
        assert (project.scored_packages, project.unknown_packages) == (0, 1)

    def test_days_since_push_come_from_the_repository_facts(self) -> None:
        pushed = (NOW - timedelta(days=12)).isoformat()
        record = make_record("alpha", repository=Repository("github", "a", "o", None, None, pushed_at=pushed))

        populate_stability([record], NOW)

        assert record.days_since_push == 12

    def test_cve_data_unavailable_forwards_into_every_records_triage(self) -> None:
        """N1: the report's own scenario, at the populate_stability level - a degraded
        vulnerabilities fetch for the whole scan must reach every record's triage() call, not
        just be known somewhere upstream and never actually used.
        """
        records = [make_record("alpha"), make_record("beta")]
        populate_stability(records, NOW, cve_data_unavailable=True)

        for record in records:
            assert record.triage is not None
            assert record.triage.cve_data_unavailable is True
            assert "could not be retrieved" in record.triage.reason

    def test_cve_data_unavailable_defaults_to_false(self) -> None:
        record = make_record("alpha")
        populate_stability([record], NOW)
        assert record.triage is not None
        assert record.triage.cve_data_unavailable is False

    def test_counts_unmaintained_and_deprecated_packages(self) -> None:
        records = [make_record("dead"), make_record("retired")]
        remote = {"dead": DEAD, "retired": verdict(MaintenanceState.DEPRECATED, 1.0)}

        project = populate_stability(records, NOW, remote=remote)

        assert (project.unmaintained_packages, project.deprecated_packages) == (2, 1)
        assert all(record.triage is not None and record.triage.action == ACTION_REFACTOR for record in records)

    def test_duplicate_package_names_count_once(self) -> None:
        records = [make_record("alpha"), make_record("alpha")]
        project = populate_stability(records, NOW, remote={"alpha": verdict()})
        assert project.scored_packages == 1

    def test_exploit_on_a_dead_repository_evicts(self) -> None:
        record = make_record("alpha", cve=[make_cve(0.42)])
        populate_stability([record], NOW, remote={"alpha": DEAD})
        assert record.triage is not None
        assert record.triage.action == ACTION_EVICT

    def test_the_servers_own_unknown_leaves_the_record_unassessed(self) -> None:
        record = make_record("pkg")

        project = populate_stability([record], NOW, remote={"pkg": RemoteMaintenance(None, NO_DEPRECATION, None)})

        assert (record.stability, record.maintenance) == (None, None)
        assert project.unknown_packages == 1


# What api.changelogiq.dev answered for `requests` (trimmed): observations leave out what is unknown, and
# the answer carries fields this client never reads.
SERVER_ANSWER = {
    "ecosystem": "pypi",
    "package": "requests",
    "repo_url": "https://github.com/psf/requests",
    "downloads_last_month": 1474493787,
    "measured_at": "2026-11-29T12:55:48.452027+00:00",
    "model_version": "0.1.15",
    "maintenance": {
        "posterior": {"maintained": 0.4014, "winding_down": 0.4944, "abandoned": 0.0487, "deprecated": 0.0556},
        "state": "winding_down",
        "p_not_maintained": 0.1042,
        "observations": {"has_stopped": True, "push_age": "fresh"},
    },
    "stability": {
        "gap_cv": 2.358,
        "median_gap_days": 0.481,
        "silence_days": 96.5,
        "silence_p": 0.0,
        "commits_sampled": 71,
        "span_days": 195.0,
        "flow_trend": "declining",
        "engagement": {
            "buckets": [{"index": 0, "issues_opened": 2, "issues_closed": 3, "prs_opened": 43, "prs_closed": 42}],
            "flow_trend": "declining",
        },
    },
    "deprecation": {"signals": [], "successor": None},
}


def answer(**changes: object) -> dict:
    return {**json.loads(json.dumps(SERVER_ANSWER)), **changes}


class TestRemoteMaintenance:
    def test_the_servers_answer_becomes_the_scans_dataclasses(self) -> None:
        verdict = remote_maintenance(SERVER_ANSWER)

        assert verdict is not None
        assert verdict.maintenance is not None
        assert verdict.maintenance.state == "winding_down"
        assert verdict.maintenance.observations == {"has_stopped": True, "push_age": "fresh"}
        assert verdict.stability == RepositoryStability(
            gap_cv=2.358,
            median_gap_days=0.481,
            silence_days=96.5,
            silence_p=0.0,
            commits_sampled=71,
            span_days=195.0,
            flow_trend="declining",
            engagement=EngagementSeries([EngagementBucket(0, 2, 3, 43, 42)], "declining"),
        )
        assert verdict.deprecation == DeprecationEvidence(frozenset(), None)

    def test_what_the_server_serialises_is_rebuilt_exactly(self) -> None:
        stability = RepositoryStability(
            gap_cv=1.2,
            median_gap_days=1.0,
            silence_days=4.0,
            silence_p=0.3,
            commits_sampled=25,
            span_days=24.0,
            flow_trend="declining",
            engagement=EngagementSeries(
                [EngagementBucket(0, 1, 2, 3, 4), EngagementBucket(1, 5, 6, 7, 8)], "declining"
            ),
        )
        deprecation = DeprecationEvidence(
            frozenset({DeprecationSignal.README_MARKED, DeprecationSignal.TOPIC_TAGGED}), "newpkg"
        )
        assessment = MaintenanceAssessment(
            posterior={"maintained": 0.1, "winding_down": 0.2, "abandoned": 0.3, "deprecated": 0.4},
            state=MaintenanceState.DEPRECATED,
            p_not_maintained=0.7,
            observations={"deprecation_strength": "strong", "has_stopped": False},
        )
        # The server's payload: asdict for stability and maintenance, a sorted list for the frozenset.
        sent = json.dumps(
            {
                "stability": asdict(stability),
                "maintenance": asdict(assessment),
                "deprecation": {"signals": sorted(deprecation.signals), "successor": deprecation.successor},
            }
        )

        assert remote_maintenance(json.loads(sent)) == RemoteMaintenance(stability, deprecation, assessment)

    def test_a_package_the_server_could_not_measure_keeps_its_nulls(self) -> None:
        verdict = remote_maintenance(answer(stability=None, maintenance=None))

        assert verdict == RemoteMaintenance(None, DeprecationEvidence(frozenset(), None), None)

    def test_unknown_keys_are_ignored_so_a_newer_server_still_reads(self) -> None:
        payload = answer(future_field={"a": 1})
        payload["maintenance"]["confidence"] = 0.9
        payload["stability"]["new_metric"] = 3
        payload["deprecation"]["note"] = "x"

        assert remote_maintenance(payload) == remote_maintenance(SERVER_ANSWER)

    @pytest.mark.parametrize(
        "damage",
        [
            lambda p: p["maintenance"].update(state="thriving"),
            lambda p: p["maintenance"]["posterior"].update(thriving=0.5),
            lambda p: p["maintenance"].update(p_not_maintained=1.5),
            lambda p: p["maintenance"]["posterior"].update(maintained="high"),
            lambda p: p["maintenance"]["posterior"].update(maintained=True),
            lambda p: p["maintenance"].pop("posterior"),
            lambda p: p["stability"].update(commits_sampled="many"),
            lambda p: p["stability"].update(gap_cv=True),
            lambda p: p["stability"]["engagement"]["buckets"][0].pop("prs_closed"),
            lambda p: p["deprecation"].update(signals=["haunted"]),
            lambda p: p["deprecation"].update(signals=5),
            lambda p: p["deprecation"].update(successor=7),
            lambda p: p.pop("deprecation"),
            lambda p: p.update(stability=[1, 2]),
        ],
    )
    def test_anything_malformed_leaves_the_package_unmeasured(self, damage) -> None:
        payload = answer()
        damage(payload)

        assert remote_maintenance(payload) is None
