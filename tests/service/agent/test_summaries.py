"""Tests for the summaries an agent decision is assembled from."""

import dataclasses
from datetime import UTC, datetime

from ossiq.domain.diagnostics import (
    DataCompleteness,
    DataSourceStatus,
    DegradeReason,
    FetchDiagnostics,
    RateLimitBudget,
    ScanStep,
    SignalCoverage,
)
from ossiq.domain.holds import CutoffHeldFix
from ossiq.domain.project import UnresolvedPeer
from ossiq.domain.update_plan import ImpactKind, PeerRepair, TransitiveImpact
from ossiq.domain.version import (
    VERSION_DIFF_MAJOR,
    VERSION_DIFF_MINOR,
)
from ossiq.risk.maintenance import MaintenanceAssessment, MaintenanceState
from ossiq.risk.triage import ACTION_REFACTOR, ACTION_RETAIN, TriageResult
from ossiq.service.agent.updates import build_update_decide
from tests.service.agent.helpers import make_cve, make_record, make_scan, uuid_range_advisory

# --- B8: machine-readable formats must carry data-source degradation inline ----


def test_update_decide_carries_ok_completeness_by_default():
    decision = build_update_decide(make_scan([make_record()]))
    assert decision["data_completeness"] == {"overall": "ok", "sources": [], "api_budgets": []}


def test_update_decide_surfaces_degraded_sources_inline():
    """B8 point 2: an agent/script consuming this JSON never sees the console warning
    (show_scan_progress is bypassed entirely for agent/MCP callers) - the only way it can know
    a data source was degraded is if the document says so itself.
    """
    completeness = DataCompleteness(
        by_step={ScanStep.VULNERABILITIES: DataSourceStatus.UNREACHABLE, ScanStep.REPOSITORIES: DataSourceStatus.OK}
    )
    decision = build_update_decide(make_scan([make_record()], data_completeness=completeness))
    assert decision["data_completeness"]["overall"] == "unreachable"
    assert {"step": "vulnerabilities", "status": "unreachable"} in decision["data_completeness"]["sources"]
    assert {"step": "repositories", "status": "ok"} in decision["data_completeness"]["sources"]


def test_update_decide_names_the_cause_and_the_quota_behind_a_degraded_source():
    """An agent that reads "3 repositories not found" retries nothing; one that reads a bare
    `partial` may re-run the whole scan straight into an exhausted quota."""
    completeness = DataCompleteness(
        by_step={ScanStep.REPOSITORIES: DataSourceStatus.PARTIAL},
        diagnostics={
            ScanStep.REPOSITORIES: FetchDiagnostics(
                failures=((DegradeReason.NOT_FOUND, 3),),
                budgets=(RateLimitBudget(resource="core", limit=5000, remaining=120, needed=400),),
            )
        },
    )
    decision = build_update_decide(make_scan([make_record()], data_completeness=completeness))

    assert decision["data_completeness"]["sources"] == [
        {"step": "repositories", "status": "partial", "failures": [{"reason": "not_found", "count": 3}]}
    ]
    assert decision["data_completeness"]["api_budgets"] == [
        {"resource": "core", "limit": 5000, "remaining": 120, "reset_at": None, "needed": 400}
    ]


# --- N1: agent format must surface cve_data_unavailable, not just fix the wording -------------


def test_triage_summary_surfaces_cve_data_unavailable_to_the_agent():
    """The point of N1 is not just an honest reason string - a consuming agent needs a field it
    can branch on without parsing prose. build_update_entry feeds both --format agent and MCP.
    """
    triage = TriageResult(
        action=ACTION_RETAIN,
        reason="CVE data could not be retrieved for this scan; exploit signal unknown, not confirmed clean.",
        max_epss=None,
        suppressed_cves=0,
        cve_data_unavailable=True,
    )
    record = make_record(installed="1.0.0", latest="1.1.0", diff_index=VERSION_DIFF_MINOR, triage=triage)
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]

    assert entry["dependency_health"]["cve_data_unavailable"] is True
    assert "could not be retrieved" in entry["dependency_health"]["reason"]


def test_triage_summary_omits_cve_data_unavailable_when_false():
    """Matches the sparse-field convention already used for suppressed_cves/deprecation_signals -
    a confirmed-clean scan should not carry a redundant `cve_data_unavailable: false` on every
    single entry.
    """
    triage = TriageResult(
        action=ACTION_RETAIN, reason="No significant exploit or stability signal.", max_epss=None, suppressed_cves=0
    )
    record = make_record(installed="1.0.0", latest="1.1.0", diff_index=VERSION_DIFF_MINOR, triage=triage)
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]

    assert "cve_data_unavailable" not in entry["dependency_health"]


# --- maintenance verdicts at low signal coverage must say so -----------------------------------


def make_maintenance(state: str, p_not_maintained: float, observations: dict | None = None) -> MaintenanceAssessment:
    # Keyed by .value, matching MaintenanceAssessment.posterior's dict[str, float]:
    # StrEnum members are strs at runtime, but dict is invariant in its key type.
    posterior: dict[str, float] = {s.value: 0.0 for s in MaintenanceState}
    posterior[state] = 1.0
    return MaintenanceAssessment(posterior, state, p_not_maintained, observations or {})


def test_maintenance_verdict_surfaces_degraded_signal_coverage():
    """The reported scenario: a strong verdict (abandoned) issued from partial data. An agent
    reading this one record over MCP had no way to know the underlying signals were incomplete -
    the SignalCoverage field already existed and was already correct, just never exposed here.
    """
    maintenance = make_maintenance(MaintenanceState.ABANDONED, 0.9, {"push_age": "stale"})
    triage = TriageResult(action=ACTION_REFACTOR, reason="stale", max_epss=None, suppressed_cves=0)
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        maintenance=maintenance,
        triage=triage,
        signal_coverage=SignalCoverage.ACTIVITY_UNAVAILABLE,
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]

    assert entry["dependency_health"]["maintenance_state"] == "abandoned"
    assert entry["dependency_health"]["maintenance_signal_coverage"] == "activity_unavailable"


def test_maintenance_verdict_omits_coverage_field_when_full():
    """Matches the sparse-field convention already used elsewhere in this summary - a fully
    covered assessment should not carry a redundant 'coverage: full' on every single entry.
    """
    maintenance = make_maintenance(MaintenanceState.MAINTAINED, 0.05)
    triage = TriageResult(action=ACTION_RETAIN, reason="fine", max_epss=None, suppressed_cves=0)
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        maintenance=maintenance,
        triage=triage,
        signal_coverage=SignalCoverage.FULL,
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]

    assert "maintenance_signal_coverage" not in entry["dependency_health"]


def test_maintenance_verdict_surfaces_coverage_gap_even_for_a_healthy_state():
    """The honesty principle applies uniformly, not only to alarming verdicts - a 'maintained'
    state assessed from partial data deserves the same transparency as an 'abandoned' one.
    """
    maintenance = make_maintenance(MaintenanceState.MAINTAINED, 0.05)
    triage = TriageResult(action=ACTION_RETAIN, reason="fine", max_epss=None, suppressed_cves=0)
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        maintenance=maintenance,
        triage=triage,
        signal_coverage=SignalCoverage.REPOSITORY_UNAVAILABLE,
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]

    assert entry["dependency_health"]["maintenance_signal_coverage"] == "repository_unavailable"


def test_cve_summary_carries_the_epss_score_behind_suppression():
    advisory = dataclasses.replace(make_cve("8.3.2"), epss=0.00012)
    record = make_record(installed="8.3.2", latest="11.1.1", diff_index=VERSION_DIFF_MAJOR, cves=[advisory])

    (cve,) = build_update_decide(make_scan([record]))["updates"][0]["cves"]

    assert cve["epss"] == 0.0001


def test_cve_summary_names_the_fixed_releases():
    record = make_record(
        name="uuid", installed="8.3.2", latest="14.0.2", diff_index=VERSION_DIFF_MAJOR, cves=[uuid_range_advisory()]
    )

    (cve,) = build_update_decide(make_scan([record]))["updates"][0]["cves"]

    assert cve["fixed_in"] == ["11.1.1", "12.0.1", "13.0.1"]


def test_unresolved_peers_ride_on_the_entry():
    peer = UnresolvedPeer("@vue/server-renderer", "3.x", optional=True, installed_elsewhere=("3.5.43",))

    entry = build_update_decide(make_scan([make_record(unresolved_peers=[peer])]))["updates"][0]

    assert entry["unresolved_peers"] == [
        {"package": "@vue/server-renderer", "spec": "3.x", "optional": True, "installed_elsewhere": ["3.5.43"]}
    ]


def test_a_package_with_nothing_else_due_still_carries_its_unresolved_peer():
    """The not-actionable entry used to be the whole answer: no action needed, and no sign of the peer."""
    record = make_record(unresolved_peers=[UnresolvedPeer("host", "^1")])

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "no action needed"
    assert entry["unresolved_peers"] == [
        {"package": "host", "spec": "^1", "optional": False, "installed_elsewhere": []}
    ]


def test_an_entry_without_unresolved_peers_has_no_such_key():
    entry = build_update_decide(make_scan([make_record()]))["updates"][0]

    assert "unresolved_peers" not in entry


def test_peer_repairs_ride_on_the_decision_with_their_family_moves():
    family_move = TransitiveImpact(
        package_name="@vue/shared",
        current_version="3.5.42",
        projected_version="3.5.43",
        new_constraint="3.5.43",
        driven_by="@vue/server-renderer",
        has_conflict=False,
        kind=ImpactKind.OVERRIDE_BUMP,
    )
    repair = PeerRepair(
        package="@vue/server-renderer",
        spec="~3.5.43",
        is_dev=True,
        requirers=("quiet",),
        family_moves=(family_move,),
    )
    scan = dataclasses.replace(make_scan([make_record()]), peer_repairs=[repair])

    decision = build_update_decide(scan)

    assert decision["peer_repairs"] == [
        {
            "package": "@vue/server-renderer",
            "suggested_constraint": "~3.5.43",
            "is_dev_dependency": True,
            "requirers": ["quiet"],
            "family_moves": [
                {
                    "package": "@vue/shared",
                    "from": "3.5.42",
                    "to": "3.5.43",
                    "conflict": False,
                    "kind": "override_bump",
                }
            ],
        }
    ]


def test_a_decision_without_repairs_has_no_peer_repairs_key():
    assert "peer_repairs" not in build_update_decide(make_scan([make_record()]))


def held_fix(name: str) -> CutoffHeldFix:
    return CutoffHeldFix(
        package_name=name,
        installed_version="1.0.0",
        version="1.0.1",
        published_at=datetime(2026, 10, 18, 16, 21, tzinfo=UTC),
        enforced_by="uv exclude-newer",
        exception_setting="[tool.uv] exclude-newer-package",
        cutoff=datetime(2026, 9, 18, tzinfo=UTC),
        fixes=("GHSA-6q48-6c7w-9gw2",),
    )


class TestHeldCveFixes:
    """An agent never sees the console block, so the held fix and its command ride in the document."""

    def test_direct_and_transitive_fixes_are_listed_with_the_tiered_command(self):
        direct = make_record("requests", cves=[make_cve()])
        direct.cutoff_held_fix = held_fix("requests")
        transitive = make_record("certifi", cves=[make_cve()])
        transitive.cutoff_held_fix = held_fix("certifi")
        scan = dataclasses.replace(make_scan([direct]), transitive_packages=[transitive])

        decision = build_update_decide(scan, update_strategy="security")

        assert [fix["package"] for fix in decision["held_cve_fixes"]] == ["requests", "certifi"]
        assert decision["held_cve_fixes"][1]["command"] == (
            "ossiq upgrade start --update-strategy security --override certifi==1.0.1"
        )
        assert decision["held_cve_fixes"][1]["exception_setting"] == "[tool.uv] exclude-newer-package"

    def test_the_held_package_reads_check_for_the_fix(self):
        record = make_record("requests", diff_index=VERSION_DIFF_MINOR, cves=[make_cve()])
        record.cutoff_held_fix = held_fix("requests")

        (entry,) = build_update_decide(make_scan([record]))["updates"]

        assert entry["next_action"] == "Check for the Fix"

    def test_absent_when_nothing_is_held(self):
        assert "held_cve_fixes" not in build_update_decide(make_scan([make_record()]))
