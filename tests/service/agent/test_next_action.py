"""Tests for the next action and widening flags of an agent update entry."""

import dataclasses

from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.version import (
    VERSION_DIFF_MAJOR,
    VERSION_DIFF_MINOR,
)
from ossiq.risk.triage import ACTION_RETAIN, TriageResult
from ossiq.service.agent.updates import build_update_decide
from ossiq.service.project.models import ScanRecord
from ossiq.strategy.motive import UpdateMotive
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.strategy.targeting import StrategySelection
from tests.service.agent.helpers import make_cve, make_record, make_scan, uuid_range_advisory


def test_update_check_for_the_fix_when_cve_has_no_fix():
    record = make_record(installed="1.0.0", cves=[make_cve()], recommended="1.0.0")
    decision = build_update_decide(make_scan([record]))
    assert decision["next_action"] == "Check for the Fix"
    assert decision["updates"][0]["next_action"] == "Check for the Fix"


def test_out_of_range_recommendation_flags_constraint_widening():
    record = make_record(
        installed="1.10.13",
        latest="2.13.5",
        diff_index=VERSION_DIFF_MAJOR,
        recommended="1.10.26",
        latest_in_range="1.10.13",
        latest_in_major="1.10.26",
        recommended_from_rung=RecommendationRung.IN_MAJOR,
        version_constraint="==1.10.13",
        version_constraint_declared="==1.10.13",
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    assert entry["requires_constraint_widening"] is True
    assert any("declared range ==1.10.13 must be widened" in reason for reason in entry["reasons"])


def test_widening_reason_omits_the_constraint_when_nothing_is_declared():
    # A transitive-only dep has no declaration of its own, and interpolating it produced
    # "declared range None must be widened" in user-facing agent output.
    record = make_record(
        installed="1.10.13",
        latest="2.13.5",
        diff_index=VERSION_DIFF_MAJOR,
        recommended="1.10.26",
        latest_in_range="1.10.13",
        latest_in_major="1.10.26",
        recommended_from_rung=RecommendationRung.IN_MAJOR,
        version_constraint=None,
        version_constraint_declared=None,
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    assert entry["requires_constraint_widening"] is True
    assert not any("None" in reason for reason in entry["reasons"])
    assert any("1.10.26 is outside the declared range" in reason for reason in entry["reasons"])


def test_widening_reason_reads_declared_constraint_not_effective_one():
    """The reason text must read version_constraint_declared, the root manifest's own spec, not
    version_constraint — the last-writer-wins accumulator a competing transitive/peer parent can
    clobber (the pinia/vue-router bug PLAN.md item #15 fixes)."""
    record = make_record(
        installed="1.10.13",
        latest="2.13.5",
        diff_index=VERSION_DIFF_MAJOR,
        recommended="1.10.26",
        latest_in_range="1.10.13",
        latest_in_major="1.10.26",
        recommended_from_rung=RecommendationRung.IN_MAJOR,
        version_constraint="^1.10.0",  # clobbered by some other parent's spec
        version_constraint_declared="==1.10.13",  # the manifest's own declaration
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    reason_text = " ".join(entry["reasons"])
    assert "==1.10.13" in reason_text
    assert "^1.10.0" not in reason_text


def test_in_range_recommendation_does_not_flag_constraint_widening():
    record = make_record(
        installed="1.0.0",
        latest="1.5.0",
        diff_index=VERSION_DIFF_MAJOR,
        recommended="1.5.0",
        recommended_from_rung=RecommendationRung.SOLVER,
    )
    decision = build_update_decide(make_scan([record]))
    assert "requires_constraint_widening" not in decision["updates"][0]


def test_next_action_unchanged_for_widening_pick_with_minor_drift():
    """A ladder pick reachable only by widening the constraint stays "Constrained" — pinning
    build_update_entry.can_fix (via the rung-aware has_writable_upgrade) at False."""
    record = make_record(
        installed="1.10.13",
        latest="1.10.26",
        diff_index=VERSION_DIFF_MINOR,
        recommended="1.10.26",
        recommended_from_rung=RecommendationRung.IN_MAJOR,
        version_constraint="==1.10.13",
        version_constraint_declared="==1.10.13",
    )
    decision = build_update_decide(make_scan([record]))
    entry = decision["updates"][0]
    assert entry["next_action"] == "Constrained. Check newer version"
    assert entry["requires_constraint_widening"] is True


def test_update_entry_flags_a_known_break_the_widening_gate_would_miss():
    """An agent needs the same second look the CLI asks a human for. A pick whose major line is a
    known break can sit inside the declared range, so requires_constraint_widening does not fire.
    """
    record = make_record(
        installed="11.1.0",
        latest="14.0.2",
        diff_index=VERSION_DIFF_MAJOR,
        recommended="14.0.2",
        recommended_from_rung=RecommendationRung.IN_RANGE,
        breaking_change="ESM-only from 12.0.0",
    )
    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["carries_known_break"] is True
    assert "requires_constraint_widening" not in entry
    assert "ESM-only from 12.0.0" in entry["reasons"]


def test_update_next_action_agrees_with_a_recommendation_that_clears_the_cve():
    """D4 reproduction: the uuid record from the benchmark said `to: 11.1.1/14.0.2` (a fix) and
    `next_action: Check for the Fix` (no fix) at the same time, next to `triage.action: retain`."""
    advisory = dataclasses.replace(make_cve("8.3.2"), id="GHSA-w5hq-g745-h8pq", epss=0.0001)
    record = make_record(
        name="uuid",
        installed="8.3.2",
        latest="14.0.2",
        diff_index=VERSION_DIFF_MAJOR,
        cves=[advisory],
        recommended="11.1.1",
        recommended_from_rung=RecommendationRung.LATEST,
        triage=TriageResult(ACTION_RETAIN, "No significant exploit or stability signal.", None, 1, False),
    )

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["to"] == "11.1.1"
    assert entry["next_action"] != "Check for the Fix"


def test_update_next_action_checks_for_the_fix_when_the_recommendation_is_still_affected():
    """select_target's rule 7: every reachable version still carries the CVE, so `to` is no fix."""
    advisory = dataclasses.replace(make_cve("1.0.0"), affected_versions=("1.0.0", "1.1.0"), epss=0.2)
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        cves=[advisory],
        recommended="1.1.0",
        recommended_from_rung=RecommendationRung.IN_RANGE,
    )

    assert build_update_decide(make_scan([record]))["updates"][0]["next_action"] == "Check for the Fix"


def test_update_next_action_is_constrained_when_the_cve_fix_needs_widening():
    advisory = dataclasses.replace(make_cve("1.0.0"), epss=0.001)
    record = make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        cves=[advisory],
        recommended="1.1.0",
        recommended_from_rung=RecommendationRung.LATEST,
        version_constraint="1.0.0",
    )

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "Constrained. Check newer version"
    assert entry["requires_constraint_widening"] is True


def test_a_target_still_inside_an_npm_advisory_range_is_not_a_fix():
    """D7: 12.0.0 is inside uuid's second range, so moving there fixes nothing."""
    record = make_record(
        name="uuid",
        installed="8.3.2",
        latest="14.0.2",
        diff_index=VERSION_DIFF_MAJOR,
        cves=[uuid_range_advisory()],
        recommended="12.0.0",
    )

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "Check for the Fix"


def test_a_target_outside_every_npm_advisory_range_is_a_fix():
    record = make_record(
        name="uuid",
        installed="8.3.2",
        latest="14.0.2",
        diff_index=VERSION_DIFF_MAJOR,
        cves=[uuid_range_advisory()],
        recommended="11.1.1",
    )

    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["next_action"] == "Check Release Notes"


def widening_record(*, authorized: bool, strategy: UpdateStrategy = UpdateStrategy.SECURITY) -> ScanRecord:
    return make_record(
        installed="1.0.0",
        latest="1.1.0",
        diff_index=VERSION_DIFF_MINOR,
        cves=[make_cve("1.0.0")],
        recommended="1.1.0",
        recommended_from_rung=RecommendationRung.LATEST,
        version_constraint="1.0.0",
        version_constraint_declared="1.0.0",
        strategy_selection=StrategySelection(
            strategy=strategy,
            target_version="1.1.0",
            rung=RecommendationRung.LATEST,
            motives=frozenset({UpdateMotive.EXPLOITABLE_CVE}),
            requires_widening=True,
            withheld_reason=None,
            available_at=None,
            escalation=None,
            widening_authorized=authorized,
        ),
    )


def test_an_escalated_widening_pick_says_apply_will_write_it():
    entry = build_update_decide(make_scan([widening_record(authorized=True)]))["updates"][0]

    assert entry["requires_constraint_widening"] is True
    assert entry["widening_authorized"] is True


def test_an_escalated_widening_pick_reads_as_an_update_not_a_constraint():
    """apply writes this pick, so the label cannot send the reader off to widen the range."""
    entry = build_update_decide(make_scan([widening_record(authorized=True)]))["updates"][0]

    assert entry["next_action"] == "Update Immediately"
    assert "recommend updating 1.0.0 -> 1.1.0" in entry["reasons"]
    assert not any("caps this below" in reason for reason in entry["reasons"])


def test_a_widening_pick_the_tier_did_not_authorize_has_no_such_key():
    entry = build_update_decide(make_scan([widening_record(authorized=False)]))["updates"][0]

    assert entry["requires_constraint_widening"] is True
    assert "widening_authorized" not in entry
    assert entry["next_action"] == "Constrained. Check newer version"


def test_a_widening_pick_under_a_tier_that_reaches_it_reads_as_an_update():
    record = widening_record(authorized=False, strategy=UpdateStrategy.LATEST)
    entry = build_update_decide(make_scan([record]))["updates"][0]

    assert entry["requires_constraint_widening"] is True
    assert entry["next_action"] == "Update Immediately"
