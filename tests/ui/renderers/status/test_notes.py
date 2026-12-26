"""Tests for the notes written under a status row."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime

from rich.console import Console

from ossiq.domain.common import ConstraintType
from ossiq.domain.holds import CooldownHold, RejectedCandidate, RejectionDetail
from ossiq.domain.project import (
    ConstraintSource,
    IncomingEdge,
    InstalledCopy,
    UnresolvedPeer,
)
from ossiq.domain.provenance import TrustTier
from ossiq.domain.runtime import EngineContext, EngineContextSource
from ossiq.domain.version import VersionsDifference
from ossiq.service.project.models import ScanRecord
from ossiq.settings import Settings
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.strategy.targeting import StrategySelection
from ossiq.ui.renderers.impact_utils import (
    REJECTION_DETAIL_LIMIT,
    whats_next,
)
from ossiq.ui.renderers.status.console import ConsoleStatusRenderer
from ossiq.ui.renderers.status.notes import copy_sub_row_texts, installed_cell
from tests.ui.renderers.status.helpers import (
    FULL_TABLE_WIDTH,
    MINOR,
    make_record,
    nested_record,
    plain_copy,
    render_table,
    with_provenance,
)

MAJOR = VersionsDifference("1.0.0", "2.0.0", 5, "DIFF_MAJOR")


def test_a_wrapped_note_continues_under_its_arrow():
    reason = "trust downgrade: no provenance, but earlier releases had provenance"
    record = with_provenance(make_record(), build_tier=TrustTier.NONE, violations=(reason,))
    lines = render_table([record], full=True, width=60).splitlines()

    first = next(i for i, line in enumerate(lines) if "↳ policy:" in line)
    assert len(lines[first + 1]) - len(lines[first + 1].lstrip()) == lines[first].index("↳")


def test_constrained_sub_row_shows_declared_not_effective_constraint():
    """The sub-row must read version_constraint_declared, not version_constraint — the latter is
    a last-writer-wins accumulator a competing transitive/peer parent can clobber."""
    output = render_table(
        [
            make_record(
                versions_diff_index=MINOR,
                latest_version="1.5.0",
                recommended_version="1.0.0",
                version_constraint="^1.2.0",  # clobbered by some other parent's spec
                version_constraint_declared="~1.0.0",  # the manifest's own declaration
            )
        ],
        full=True,
    )
    assert "~1.0.0 caps this below 1.5.0" in output
    assert "^1.2.0" not in output


def test_constrained_sub_row_is_full_mode_only():
    output = render_table(
        [
            make_record(
                versions_diff_index=MINOR,
                latest_version="1.5.0",
                recommended_version="1.0.0",
                version_constraint="~1.0.0",
                version_constraint_declared="~1.0.0",
            )
        ]
    )
    assert "Constrained. Check newer version" in output
    assert "caps this below" not in output


def test_constrained_sub_row_names_latest_in_major_when_it_differs_from_latest():
    output = render_table(
        [
            make_record(
                versions_diff_index=MINOR,
                latest_version="2.5.0",
                recommended_version="1.0.0",
                version_constraint="~1.0.0",
                version_constraint_declared="~1.0.0",
                latest_in_major="1.9.0",
            )
        ],
        full=True,
        width=260,
    )
    assert "~1.0.0 caps this below 2.5.0; 1.9.0 is the newest in the current major line" in output


def test_constrained_sub_row_omits_latest_in_major_clause_when_equal_to_latest():
    output = render_table(
        [
            make_record(
                versions_diff_index=MINOR,
                latest_version="1.5.0",
                recommended_version="1.0.0",
                version_constraint="~1.0.0",
                version_constraint_declared="~1.0.0",
                latest_in_major="1.5.0",
            )
        ],
        full=True,
    )
    assert "~1.0.0 caps this below 1.5.0" in output
    assert "newest in the current major line" not in output


def test_rejected_candidate_sub_row_shown_in_full_mode():
    record = make_record(versions_diff_index=MINOR, recommended_version="1.0.0")
    record.rejected_candidates = [RejectedCandidate(version="1.2.0", reason="dep-x requires >=2.0.0")]
    output = render_table([record], full=True)
    assert "1.2.0 rejected: dep-x requires >=2.0.0" in output


def test_rejected_candidate_sub_row_absent_without_full():
    record = make_record(versions_diff_index=MINOR, recommended_version="1.0.0")
    record.rejected_candidates = [RejectedCandidate(version="1.2.0", reason="dep-x requires >=2.0.0")]
    output = render_table([record])
    assert "rejected:" not in output


def test_an_unresolved_peer_puts_an_otherwise_quiet_package_on_the_table():
    """Nothing to update, but the tree is broken for it: status must not filter it out."""
    record = make_record("@vue/test-utils")
    record.unresolved_peers = [
        UnresolvedPeer("@vue/server-renderer", "3.x", optional=True, installed_elsewhere=("3.5.43",))
    ]

    output = render_table([record])

    assert "@vue/test-utils" in output
    assert "optional peer @vue/server-renderer 3.x is installed only out of reach (3.5.43)" in output


def test_a_missing_required_peer_is_named():
    record = make_record("plugin")
    record.unresolved_peers = [UnresolvedPeer("host", "^1")]

    assert "missing peer host ^1" in render_table([record])


def test_a_required_peer_installed_out_of_reach_is_not_called_optional():
    record = make_record("plugin")
    record.unresolved_peers = [UnresolvedPeer("host", "^1", installed_elsewhere=("1.2.0",))]

    output = render_table([record])

    assert "peer host ^1 is installed only out of reach (1.2.0)" in output
    assert "optional" not in output


def forced_copy(version: str, value: str, *, ossiq: bool = False) -> InstalledCopy:
    info = ConstraintSource(
        type=ConstraintType.OVERRIDE, source_file="package.json", override_value=value, is_ossiq_authored=ossiq
    )
    return InstalledCopy(version, (), info)


def test_installed_cell_is_the_plain_version_for_a_package_installed_once():
    assert installed_cell(nested_record(plain_copy("10.2.5"))) == "10.2.5"
    assert installed_cell(make_record()) == "1.0.0"


def test_installed_cell_lists_the_other_copies():
    record = nested_record(plain_copy("10.2.5"), plain_copy("9.0.9"), plain_copy("8.0.1"))
    assert installed_cell(record) == "10.2.5 [dim](+9.0.9, 8.0.1)[/]"


def test_installed_cell_marks_an_override_that_forces_a_copy():
    assert installed_cell(nested_record(forced_copy("3.5.42", "3.5.42"))) == "3.5.42 [yellow]⚑ override[/]"


def test_installed_cell_does_not_flag_an_override_ossiq_wrote():
    assert installed_cell(nested_record(forced_copy("3.5.42", "3.5.42", ossiq=True))) == "3.5.42"


def test_copy_sub_rows_name_who_requires_each_copy():
    record = nested_record(
        plain_copy("10.2.5", IncomingEdge("eslint", "10.2.0", "^10.2.4")),
        plain_copy("9.0.9", IncomingEdge("editorconfig", "1.0.7", "^9.0.1"), IncomingEdge("glob", "10.5.0", "^9.0.4")),
    )
    assert copy_sub_row_texts(record) == [
        "  [dim]↳ 10.2.5 ← eslint ^10.2.4[/]",
        "  [dim]↳ 9.0.9 ← editorconfig ^9.0.1, glob ^9.0.4[/]",
    ]


def test_copy_sub_rows_count_requirers_past_the_limit():
    edges = [IncomingEdge(f"p{i}", "1.0.0", "^9") for i in range(5)]
    rows = copy_sub_row_texts(nested_record(plain_copy("10.2.5"), plain_copy("9.0.9", *edges)))
    assert rows[1] == "  [dim]↳ 9.0.9 ← p0 ^9, p1 ^9 (+3 more)[/]"


def test_copy_sub_rows_say_when_an_override_forces_a_copy():
    rows = copy_sub_row_texts(nested_record(plain_copy("10.2.5"), forced_copy("9.0.9", "9.0.9")))
    assert rows[1] == "  [dim]↳ 9.0.9 ← no requirer[/] [yellow]⚑ forced to 9.0.9[/]"


def test_copy_sub_rows_do_not_flag_an_override_ossiq_wrote():
    rows = copy_sub_row_texts(nested_record(plain_copy("10.2.5"), forced_copy("9.0.9", "9.0.9", ossiq=True)))
    assert rows[1] == "  [dim]↳ 9.0.9 ← no requirer[/]"


def test_copy_sub_rows_are_empty_for_a_package_installed_once():
    assert copy_sub_row_texts(nested_record(plain_copy("10.2.5"))) == []


def test_copy_sub_rows_are_full_mode_only():
    record = nested_record(plain_copy("10.2.5", IncomingEdge("eslint", "10.2.0", "^10.2.4")), plain_copy("9.0.9"))
    assert "↳ 10.2.5 ← eslint ^10.2.4" in render_table([record], full=True)
    assert "↳ 10.2.5 ←" not in render_table([record])


def test_rejection_detail_moves_to_its_own_indented_row():
    record = make_record(versions_diff_index=MINOR, recommended_version="1.0.0")
    record.rejected_candidates = [
        RejectedCandidate(
            version="3.5.43",
            reason="@vue/shared requires 3.5.43",
            detail=RejectionDetail("no version satisfies", ("^3.5.18", "3.5.42")),
        )
    ]
    lines = render_table([record], full=True).splitlines()

    headline = next(i for i, line in enumerate(lines) if "3.5.43 rejected: @vue/shared requires 3.5.43" in line)
    # The spec list is not on the headline - joined there, one row widened the whole table.
    assert "no version satisfies" not in lines[headline]
    assert "no version satisfies: ^3.5.18, 3.5.42" in lines[headline + 1]


def test_rejection_detail_list_is_capped():
    record = make_record(versions_diff_index=MINOR, recommended_version="1.0.0")
    specs = tuple(f">={n}.0.0" for n in range(REJECTION_DETAIL_LIMIT + 3))
    record.rejected_candidates = [
        RejectedCandidate(version="3.5.43", reason="dep-x requires 3.5.43", detail=RejectionDetail("blocked by", specs))
    ]
    output = render_table([record], full=True)

    assert f">={REJECTION_DETAIL_LIMIT - 1}.0.0" in output
    assert f">={REJECTION_DETAIL_LIMIT}.0.0" not in output
    assert "(+3 more)" in output


def test_rejection_detail_row_absent_without_full():
    record = make_record(versions_diff_index=MINOR, recommended_version="1.0.0")
    record.rejected_candidates = [
        RejectedCandidate(
            version="1.2.0",
            reason="dep-x requires >=2.0.0",
            detail=RejectionDetail("no version satisfies", (">=2.0.0",)),
        )
    ]
    assert "no version satisfies" not in render_table([record])


def test_breaking_change_sub_row_shown_in_full_mode():
    record = make_record(versions_diff_index=MINOR, recommended_version="5.0.0")
    record.compatibility.breaking_change = "ESM-only from 5.0.0"
    output = render_table([record], full=True)
    assert "ESM-only from 5.0.0" in output


def test_breaking_change_sub_row_absent_without_full():
    record = make_record(versions_diff_index=MINOR, recommended_version="5.0.0")
    record.compatibility.breaking_change = "ESM-only from 5.0.0"
    output = render_table([record])
    assert "ESM-only from 5.0.0" not in output


def test_engine_mismatch_sub_row_shown_in_full_mode():
    record = make_record(versions_diff_index=MINOR, recommended_version="2.0.0")
    record.compatibility.engine_requirement = {"node": ">=22.0.0"}
    record.compatibility.engine_compatible = False
    output = render_table(
        [record], full=True, engine_context=EngineContext({"node": "18.0.0"}, EngineContextSource.DETECTED)
    )
    assert "requires node >=22.0.0, checked against 18.0.0" in output


def test_engine_mismatch_sub_row_names_only_the_mismatching_engine():
    # A line was printed for every engine_requirement key, mismatching or not - so a package
    # declaring both node and npm reported the npm requirement too, against a "?" placeholder.
    # The text now derives from engine_mismatch_reason, the same check the solver's gate applies.
    record = make_record(versions_diff_index=MINOR, recommended_version="2.0.0")
    record.compatibility.engine_requirement = {"node": ">=22.0.0", "npm": ">=9.0.0"}
    record.compatibility.engine_compatible = False
    output = render_table(
        [record], full=True, engine_context=EngineContext({"node": "18.0.0"}, EngineContextSource.DETECTED)
    )
    assert "requires node >=22.0.0, checked against 18.0.0" in output
    assert "npm" not in output


def test_engine_mismatch_sub_row_omitted_when_nothing_actually_mismatches():
    # engine_compatible is denormalized onto the record and can outlive the pick it was computed
    # for; rather than print a bare arrow, render nothing when the check finds no conflict.
    record = make_record(versions_diff_index=MINOR, recommended_version="2.0.0")
    record.compatibility.engine_requirement = {"node": ">=16.0.0"}
    record.compatibility.engine_compatible = False
    output = render_table(
        [record], full=True, engine_context=EngineContext({"node": "18.0.0"}, EngineContextSource.DETECTED)
    )
    assert "↳" not in output


def test_engine_mismatch_sub_row_absent_without_full():
    record = make_record(versions_diff_index=MINOR, recommended_version="2.0.0")
    record.compatibility.engine_requirement = {"node": ">=22.0.0"}
    record.compatibility.engine_compatible = False
    output = render_table([record], engine_context=EngineContext({"node": "18.0.0"}, EngineContextSource.DETECTED))
    assert "requires node" not in output


def test_engine_mismatch_sub_row_absent_when_compatible():
    record = make_record(versions_diff_index=MINOR, recommended_version="2.0.0")
    record.compatibility.engine_requirement = {"node": ">=16.0.0"}
    record.compatibility.engine_compatible = True
    output = render_table(
        [record], full=True, engine_context=EngineContext({"node": "18.0.0"}, EngineContextSource.DETECTED)
    )
    assert "requires node" not in output


def test_transitive_table_rejected_candidate_sub_row_absent_without_full():
    record = make_record(recommended_version=None)
    record.rejected_candidates = [RejectedCandidate(version="2.0.0", reason="dep-y requires >=3.0.0")]
    renderer = ConsoleStatusRenderer(Settings())
    table = renderer.transitive_table([record])
    console = Console(record=True, width=200)
    console.print(table)
    assert "rejected:" not in console.export_text()


def test_transitive_table_engine_mismatch_sub_row_absent_without_full():
    record = make_record(recommended_version="2.0.0")
    record.compatibility.engine_requirement = {"node": ">=22.0.0"}
    record.compatibility.engine_compatible = False
    renderer = ConsoleStatusRenderer(Settings())
    table = renderer.transitive_table([record])
    console = Console(record=True, width=200)
    console.print(table)
    assert "requires node" not in console.export_text()


def test_whats_next_major_drift_is_check_release_notes():
    assert "Check Release Notes" in whats_next(make_record(versions_diff_index=MAJOR))


class TestWithheldByStrategySubRow:
    """The tier, not the declared range, gets named when the tier is what withheld the package."""

    def withheld_record(self) -> ScanRecord:
        record = make_record(
            name="scikit-learn",
            versions_diff_index=MINOR,
            latest_version="1.9.1",
            version_constraint="<2.0.0",
            version_constraint_declared="<2.0.0",
        )
        record.compatibility.latest_in_range = "1.9.1"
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
        return record

    def test_withheld_package_names_the_tier_not_the_range(self):
        output = render_table([self.withheld_record()], full=True, width=FULL_TABLE_WIDTH)

        assert "Withheld" in output
        assert "available under --update-strategy standard" in output
        # The bug this replaced: <2.0.0 admits 1.9.1, so it caps nothing.
        assert "caps this below" not in output

    def test_range_that_admits_a_newer_version_is_never_blamed(self):
        """Without a strategy selection the label stays Constrained, but the range still has to
        actually exclude something before the sub-row names it."""
        record = self.withheld_record()
        record.strategy_selection = None

        output = render_table([record], full=True)

        assert "Constrained" in output
        assert "caps this below" not in output

    def test_a_genuinely_capping_range_is_still_named(self):
        record = self.withheld_record()
        record.strategy_selection = None
        record.compatibility.latest_in_range = "1.0.0"  # equals installed: nothing in range

        output = render_table([record], full=True)

        assert "<2.0.0 caps this below 1.9.1" in output


class TestCooldownHoldSubRow:
    """A blank Recommended cell next to a newer Latest reads as a bug unless the cooldown is named."""

    def held_record(self) -> ScanRecord:
        record = make_record(
            name="common-expression-language",
            versions_diff_index=MINOR,
            latest_version="0.10.0",
        )
        record.recommended_version = None
        record.strategy_selection = StrategySelection(
            strategy=UpdateStrategy.STANDARD,
            target_version=None,
            rung=None,
            motives=frozenset(),
            requires_widening=False,
            withheld_reason=None,
            available_at=None,
            escalation=None,
            cooldown_hold=CooldownHold(version="0.10.0", age_days=5, cooldown_period=7),
        )
        return record

    def test_held_package_says_wait_and_names_the_version_and_the_wait(self):
        output = render_table([self.held_record()], full=True, width=FULL_TABLE_WIDTH)

        assert "Cooldown" in output
        assert "0.10.0 is 5 days old" in output
        assert "7-day cooldown" in output
        # The reported defect, in one assertion: the label must not promise an update that
        # `apply` will refuse.
        assert "Update" not in output

    def test_the_declared_range_is_not_blamed_for_a_cooldown_hold(self):
        record = self.held_record()
        record.version_constraint = "<1.0.0"
        record.version_constraint_declared = "<1.0.0"
        record.compatibility.latest_in_range = record.installed_version

        output = render_table([record], full=True)

        assert "caps this below" not in output

    def test_package_manager_hold_names_the_setting_not_the_cooldown(self):
        record = self.held_record()
        assert record.strategy_selection is not None
        record.strategy_selection = dataclasses.replace(
            record.strategy_selection,
            cooldown_hold=CooldownHold(
                version="0.10.0",
                age_days=12,
                cooldown_period=7,
                enforced_by="uv exclude-newer",
                cutoff=datetime(2024, 5, 18, 6, 30, tzinfo=UTC),
            ),
        )

        output = render_table([record], full=True, width=FULL_TABLE_WIDTH)

        assert "Cooldown" in output
        assert "uv exclude-newer cutoff (2024-05-18 06:30 UTC)" in output
        assert "7-day cooldown" not in output

    def test_an_undated_release_says_the_index_sent_no_upload_time_not_that_it_is_young(self):
        record = self.held_record()
        assert record.strategy_selection is not None
        record.strategy_selection = dataclasses.replace(
            record.strategy_selection,
            cooldown_hold=CooldownHold(
                version="0.10.0",
                age_days=None,
                cooldown_period=7,
                enforced_by="uv exclude-newer",
                cutoff=datetime(2024, 5, 18, 6, 30, tzinfo=UTC),
            ),
        )

        output = render_table([record], full=True, width=FULL_TABLE_WIDTH)

        assert "0.10.0 has no upload time on its index, which uv exclude-newer refuses" in output
        assert "published after" not in output


def test_a_violation_is_written_under_the_package_in_every_mode():
    record = with_provenance(
        make_record(versions_diff_index=MINOR, recommended_version="1.1.0"),
        build_tier=TrustTier.NONE,
        violations=("trust downgrade: no provenance, but earlier releases had provenance",),
    )
    for full in (False, True):
        output = render_table([record], full=full, width=FULL_TABLE_WIDTH)
        assert "↳ policy: trust downgrade" in output


def test_a_package_at_latest_with_a_violation_is_not_hidden_in_the_compact_table():
    record = with_provenance(make_record(), build_tier=TrustTier.NONE, violations=("below the required provenance",))
    assert "below the required provenance" in render_table([record])


def test_a_quiet_package_with_no_violation_stays_out_of_the_compact_table():
    renderer = ConsoleStatusRenderer(Settings())
    clean = with_provenance(make_record(), build_tier=TrustTier.NONE)
    assert renderer.build_main_table([clean], []) is None


# --- the Versions cell and its notes ----------------------------------------------------------


def test_an_off_latest_recommendation_notes_the_latest():
    output = render_table(
        [make_record(versions_diff_index=MINOR, latest_version="1.5.0", recommended_version="1.2.0")], full=True
    )
    assert "1.0.0 ➔ 1.2.0" in output
    assert "↳ latest 1.5.0" in output


def test_a_recommendation_at_the_latest_adds_no_latest_note():
    output = render_table(
        [make_record(versions_diff_index=MINOR, latest_version="1.2.0", recommended_version="1.2.0")], full=True
    )
    assert "1.0.0 ➔ 1.2.0" in output
    assert "↳ latest" not in output


def test_extra_installed_copies_move_to_a_note():
    output = render_table([nested_record(plain_copy("10.2.5"), plain_copy("9.0.9"))], full=True)
    assert "↳ installed 10.2.5 (+9.0.9)" in output
