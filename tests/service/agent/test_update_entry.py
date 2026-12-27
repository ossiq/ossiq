"""Tests for the fields of an agent update entry."""

from ossiq.domain.common import RegistryStatus
from ossiq.domain.holds import RejectedCandidate
from ossiq.domain.provenance import ProvenanceFacts, TrustTier
from ossiq.domain.runtime import EngineContext, EngineContextSource, ModuleSystem
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.update_plan import ConfigHold
from ossiq.domain.version import (
    VERSION_DIFF_MAJOR,
    VERSION_DIFF_MINOR,
)
from ossiq.risk.maintenance import MaintenanceAssessment, MaintenanceState
from ossiq.service.agent.updates import NO_ACTION, build_update_decide
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.strategy.targeting import StrategySelection
from tests.service.agent.helpers import make_cve, make_record, make_scan


def abandoned_assessment() -> MaintenanceAssessment:
    return MaintenanceAssessment(
        posterior={s.value: 0.0 for s in MaintenanceState},
        state=MaintenanceState.ABANDONED.value,
        p_not_maintained=1.0,
        observations={},
    )


def test_update_no_action_when_nothing_actionable():
    """B7: a genuinely fine package still gets an entry - explicit 'no action needed', not an
    omission. An agent can't tell "fine" from "not analysed" when a package is simply missing.
    """
    decision = build_update_decide(make_scan([make_record()]))
    assert decision["next_action"] == "no action needed"
    assert len(decision["updates"]) == 1
    entry = decision["updates"][0]
    assert entry["next_action"] == "no action needed"
    assert entry["to"] == entry["from"]
    assert entry["reasons"] == []
    assert entry["cves"] == []
    assert "verdict" not in decision
    assert list(decision)[0] == "schema_version" and decision["schema_version"] == 1


def test_update_no_action_entry_still_carries_the_full_version_picture():
    """B7: even a no-action entry carries latest_version/latest_in_range/latest_in_major - an
    agent shouldn't have to guess whether a package was actually checked.
    """
    record = make_record(installed="1.0.0", latest="1.0.0")
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    assert entry["latest_version"] == "1.0.0"
    assert entry["latest_in_range"] == record.compatibility.latest_in_range
    assert entry["latest_in_major"] == record.compatibility.latest_in_major


def test_update_no_action_entry_still_carries_module_system_fields():
    """module_system/recommended_module_system/breaking_change/latest_compatible_major are part
    of the "full version picture" B7 guarantees, present even when nothing is actionable."""
    record = make_record(
        installed="1.0.0",
        latest="1.0.0",
        latest_compatible_major="1.0.0",
        module_system=ModuleSystem.CJS,
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    assert entry["latest_compatible_major"] == "1.0.0"
    assert entry["module_system"] == "cjs"
    assert entry["recommended_module_system"] is None
    assert entry["breaking_change"] is None


def test_update_entry_emits_breaking_change_and_recommended_module_system():
    record = make_record(
        installed="4.1.2",
        latest="5.0.0",
        diff_index=VERSION_DIFF_MAJOR,
        recommended="5.0.0",
        latest_compatible_major="4.1.2",
        module_system=ModuleSystem.CJS,
        recommended_module_system=ModuleSystem.ESM_ONLY,
        breaking_change="ESM-only from 5.0.0",
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    assert entry["module_system"] == "cjs"
    assert entry["recommended_module_system"] == "esm-only"
    assert entry["breaking_change"] == "ESM-only from 5.0.0"
    assert "ESM-only from 5.0.0" in entry["reasons"]


def test_update_entry_emits_engine_fields():
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        recommended="1.1.0",
        engine_requirement={"node": ">=22.0.0"},
        engine_compatible=False,
    )
    scan = make_scan([record], engine_context=EngineContext({"node": "20.11.0"}, EngineContextSource.DETECTED))
    decision = build_update_decide(scan)
    entry = decision["updates"][0]
    assert entry["engine_requirement"] == {"node": ">=22.0.0"}
    assert entry["engine_compatible"] is False
    # Provenance is stated once for the scan, not repeated per entry - it used to be, and reported
    # "detected" on actionable entries and "none" on the rest of the same scan.
    assert "engine_context_source" not in entry
    assert decision["runtime_context"] == {
        "engine_versions": {"node": "20.11.0"},
        "engine_context_source": "detected",
        "package_manager": None,
        "package_manager_version": None,
        "project_declares_esm": False,
    }
    # engine_mismatch_reason's sentence, not a raw dict repr: the same string the console prints
    # and the structural gate wrote into rejected_candidates.
    assert "requires node >=22.0.0, checked against 20.11.0 (detected)" in entry["reasons"]


def test_update_entry_omits_engine_reason_without_an_engine_context():
    """No engine_context means no evidence either way — nothing to name, so no reason line."""
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        recommended="1.1.0",
        engine_requirement={"node": ">=22.0.0"},
        engine_compatible=False,
    )
    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert not any("requires node" in reason for reason in entry["reasons"])


def test_update_no_action_entry_still_carries_engine_fields_default_none():
    record = make_record(installed="1.0.0", latest="1.0.0")
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    assert entry["engine_requirement"] is None
    assert entry["engine_compatible"] is None
    assert decision["runtime_context"]["engine_context_source"] == "none"


def test_update_release_notes_for_major_bump():
    record = make_record(installed="1.0.0", latest="2.0.0", diff_index=VERSION_DIFF_MAJOR, recommended="2.0.0")
    decision = build_update_decide(make_scan([record]))
    assert decision["next_action"] == "Check Release Notes"
    assert decision["updates"][0]["next_action"] == "Check Release Notes"
    assert decision["updates"][0]["to"] == "2.0.0"
    assert "verdict" not in decision["updates"][0]


def test_update_reasons_include_rejected_candidate_line():
    record = make_record(
        installed="1.0.0",
        cves=[make_cve()],
        recommended="1.0.0",
        rejected_candidates=[RejectedCandidate(version="1.2.0", reason="dep-x requires >=2.0.0")],
    )
    decision = build_update_decide(make_scan([record]))
    assert "1.2.0 rejected: dep-x requires >=2.0.0" in decision["updates"][0]["reasons"]


def test_update_find_alternative_on_yanked():
    record = make_record(is_installed_yanked=True)
    decision = build_update_decide(make_scan([record]))
    assert decision["next_action"] == "Find alternative"


def test_update_abandoned_at_latest_becomes_an_entry():
    record = make_record(maintenance=abandoned_assessment())
    decision = build_update_decide(make_scan([record]))
    assert decision["updates"][0]["next_action"] == "Find alternative"
    assert "refactor_candidates" not in decision


# --- version ladder fields ------------------------------------------------------


def test_update_entry_exposes_ladder_fields():
    record = make_record(
        installed="1.0.0",
        latest="2.0.0",
        diff_index=VERSION_DIFF_MAJOR,
        recommended="2.0.0",
        latest_in_range="1.0.0",
        latest_in_major="1.5.0",
        recommended_from_rung=RecommendationRung.SOLVER,
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    assert entry["latest_in_range"] == "1.0.0"
    assert entry["latest_in_major"] == "1.5.0"


def test_aliased_entry_carries_its_manifest_key():
    """Two npm aliases of one package produce two entries sharing "package" — the manifest key is
    the only thing that tells a consumer which declaration each one answers for."""
    record = make_record(name="uuid", installed="13.0.0", latest="14.0.2", recommended="14.0.2")
    record.dependency_name = "uuid-v11"

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["package"] == "uuid"
    assert entry["dependency_name"] == "uuid-v11"


def test_unaliased_entry_omits_the_manifest_key():
    record = make_record(name="requests", installed="2.28.0", latest="2.32.0", recommended="2.32.0")
    record.dependency_name = "requests"

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert "dependency_name" not in entry


# --- B7: agent format must never omit a direct dependency ---------------------


def test_all_direct_dependencies_appear_even_when_only_one_has_a_cve():
    """The defect report's own scenario: 6 pinned direct dependencies, all outdated, only one
    (pydantic) carries a CVE. The old behaviour listed only pydantic - an agent reading the
    response would have no way to tell the other 5 were checked and found to need attention too.
    """
    records = [
        make_record(
            name="pydantic",
            installed="1.10.13",
            latest="2.13.5",
            diff_index=VERSION_DIFF_MAJOR,
            cves=[make_cve()],
            recommended="1.10.13",
        ),
        make_record(name="requests", installed="2.28.1", latest="2.34.2", diff_index=VERSION_DIFF_MINOR),
        make_record(name="click", installed="8.1.3", latest="8.1.7", diff_index=VERSION_DIFF_MINOR),
        make_record(name="jinja2", installed="3.1.2", latest="3.1.4", diff_index=VERSION_DIFF_MINOR),
        make_record(name="httpx", installed="0.24.0", latest="0.27.0", diff_index=VERSION_DIFF_MINOR),
        make_record(name="pyyaml", installed="6.0", latest="6.0.2", diff_index=VERSION_DIFF_MINOR),
    ]
    decision = build_update_decide(make_scan(records))
    listed = {entry["package"] for entry in decision["updates"]}
    assert listed == {"pydantic", "requests", "click", "jinja2", "httpx", "pyyaml"}


def test_a_package_up_to_date_and_unaffected_gets_an_explicit_entry_not_an_omission():
    fine = make_record(name="click", installed="8.1.7", latest="8.1.7")
    outdated = make_record(name="pydantic", installed="1.10.13", latest="2.13.5", diff_index=VERSION_DIFF_MAJOR)
    decision = build_update_decide(make_scan([fine, outdated]))

    assert len(decision["updates"]) == 2
    entries_by_name = {e["package"]: e for e in decision["updates"]}
    assert entries_by_name["click"]["next_action"] == "no action needed"
    assert entries_by_name["click"]["to"] == entries_by_name["click"]["from"] == "8.1.7"


def test_one_scan_reports_one_engine_context_source_for_every_entry():
    """Regression: the provenance used to be copied onto every ScanRecord, and one real scan
    reported "detected" on actionable entries and "none" on the non-actionable ones. With it on
    ScanResult only, there is exactly one value and nothing to disagree with.
    """
    actionable = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        recommended="1.1.0",
    )
    at_latest = make_record(installed="1.0.0", latest="1.0.0")
    scan = make_scan(
        [actionable, at_latest],
        engine_context=EngineContext({"node": "20.11.0"}, EngineContextSource.DETECTED),
    )

    decision = build_update_decide(scan)

    assert [e["next_action"] for e in decision["updates"]] == ["Update Immediately", "no action needed"]
    assert not any("engine_context_source" in entry for entry in decision["updates"])
    assert decision["runtime_context"]["engine_context_source"] == "detected"


def test_update_entry_omits_the_break_flag_for_a_clean_pick():
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        recommended="1.1.0",
        recommended_from_rung=RecommendationRung.IN_RANGE,
    )
    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert "carries_known_break" not in entry


def test_withheld_package_does_not_blame_the_declared_range():
    """The agent payload used to carry a reason contradicting its own strategy_withheld_reason:
    `declared range <2.0.0 caps this below 1.9.1` next to `no motive admitted at security`, in the
    same entry, when <2.0.0 admits 1.9.1 perfectly well."""
    record = make_record(
        name="scikit-learn",
        installed="1.8.0",
        latest="1.9.1",
        diff_index=VERSION_DIFF_MINOR,
        version_constraint="<2.0.0",
        version_constraint_declared="<2.0.0",
        latest_in_range="1.9.1",
    )
    record.strategy_selection = StrategySelection(
        strategy=UpdateStrategy.SECURITY,
        target_version=None,
        rung=None,
        motives=frozenset(),
        requires_widening=False,
        withheld_reason="no motive admitted at security; available under --update-strategy standard",
        available_at=UpdateStrategy.STANDARD,
        escalation=None,
    )

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "Withheld by strategy"
    assert entry["strategy_withheld_reason"].startswith("no motive admitted at security")
    assert not any("caps this below" in reason for reason in entry["reasons"])


def test_a_genuinely_capping_range_is_still_reported():
    record = make_record(
        name="fuse.js",
        installed="7.3.0",
        latest="7.5.0",
        diff_index=VERSION_DIFF_MINOR,
        version_constraint="~7.3.0",
        version_constraint_declared="~7.3.0",
        latest_in_range="7.3.0",
    )

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert any("declared range ~7.3.0 caps this below 7.5.0" == reason for reason in entry["reasons"])


def test_a_policy_violation_rides_on_the_entry_and_headlines_review_provenance():
    record = make_record()
    record.provenance = ProvenanceFacts(build_tier=TrustTier.NONE, violations=("trust downgrade: no provenance",))

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["policy_violations"] == ["trust downgrade: no provenance"]
    assert entry["next_action"] == "Review provenance"
    assert "installed version breaks your supply-chain policy: trust downgrade: no provenance" in entry["reasons"]


def test_a_package_held_back_by_policy_is_not_reported_as_needing_no_action():
    record = make_record()
    record.rejected_candidates = [
        RejectedCandidate("1.1.0", "no provenance, below the required provenance", held_by_policy=True)
    ]

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] != "no action needed"
    assert "1.1.0 rejected: no provenance, below the required provenance" in entry["reasons"]


def test_a_package_held_in_the_config_says_so_and_keeps_its_cves():
    """Without `held`, an agent reads `to` as a move to make, against what the team committed."""
    record = make_record("Typing.Extensions", latest="2.0.0", cves=[make_cve()], recommended="2.0.0")
    other = make_record("other", latest="2.0.0", recommended="2.0.0")
    record.held_reason = "breaks our mypy plugin"
    holds = [ConfigHold("typing-extensions", "breaks our mypy plugin"), ConfigHold("only-transitive", "not yet")]

    decision = build_update_decide(make_scan([record, other], holds=holds))

    held, free = decision["updates"]
    assert held["held"] == "breaks our mypy plugin"
    assert held["to"] == "2.0.0"
    assert [cve["id"] for cve in held["cves"]] == ["CVE-2023-0001"]
    assert "held" not in free
    assert decision["holds"] == [
        {"package": "typing-extensions", "reason": "breaks our mypy plugin"},
        {"package": "only-transitive", "reason": "not yet"},
    ]


def test_a_project_that_holds_nothing_has_no_hold_keys():
    decision = build_update_decide(make_scan([make_record()]))

    assert "holds" not in decision
    assert "held" not in decision["updates"][0]


def test_an_entry_without_a_violation_has_no_policy_key():
    record = make_record()
    record.provenance = ProvenanceFacts(build_tier=TrustTier.PROVENANCE)

    assert "policy_violations" not in build_update_decide(make_scan([record]))["updates"][0]


def test_update_find_alternative_when_the_registry_retired_a_package_that_is_behind():
    # Behind latest with an in-range fix, which would otherwise read "Update Immediately": a bump
    # inside a package its registry has retired fixes nothing.
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        recommended="1.1.0",
        registry_status=RegistryStatus.DEPRECATED,
        deprecation_message="use got instead",
        is_installed_deprecated=True,
    )

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "Find alternative"
    assert 'package is deprecated: "use got instead"' in entry["reasons"]
    assert "installed version is deprecated" not in " ".join(entry["reasons"])


def test_update_names_an_archived_package_as_archived():
    record = make_record(registry_status=RegistryStatus.ARCHIVED, is_installed_deprecated=True)

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "Find alternative"
    assert "package is archived" in entry["reasons"]


def test_update_a_quarantined_package_at_latest_is_still_an_entry():
    record = make_record(registry_status=RegistryStatus.QUARANTINED)

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "Find alternative"
    assert "package is quarantined" in entry["reasons"]


def test_update_keeps_the_drift_label_for_a_deprecated_release_of_a_live_package():
    # uuid@3 shape: the old release says "update to the latest" and the package itself is fine, so
    # updating is the fix, not leaving.
    record = make_record(
        installed="3.0.0",
        latest="3.1.0",
        diff_index=VERSION_DIFF_MINOR,
        recommended="3.1.0",
        registry_status=RegistryStatus.ACTIVE,
        deprecation_message="update to the latest",
        is_installed_deprecated=True,
    )

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "Update Immediately"
    assert 'installed version is deprecated: "update to the latest"' in entry["reasons"]


def test_update_an_active_package_with_no_verdict_to_state_says_nothing_about_one():
    record = make_record(registry_status=RegistryStatus.ACTIVE)

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == NO_ACTION
    assert entry["reasons"] == []
