"""Tests for the `status --full` listing."""

from __future__ import annotations

import pytest
from rich.console import Console

from ossiq.domain.holds import RejectedCandidate
from ossiq.domain.provenance import SourceLevel, TrustTier
from ossiq.service.project.models import ScanRecord
from ossiq.settings import Settings
from ossiq.ui.renderers.impact_utils import (
    WHATS_NEXT_SHORT,
    WHATS_NEXT_STYLE,
    format_build_provenance,
    format_source_level,
    provenance_legend,
)
from ossiq.ui.renderers.status.console import MIN_WIDTH_DEFAULT, ConsoleStatusRenderer
from ossiq.ui.renderers.status.full_table import FULL_MIN_WIDTH, FULL_NARROW, FULL_WIDE, middle_ellipsis
from tests.ui.renderers.status.helpers import (
    FULL_TABLE_WIDTH,
    MINOR,
    constrained_record,
    make_record,
    render_report,
    render_table,
    with_provenance,
)

# --- column sets ------------------------------------------------------------------------------


def header_of(output: str) -> str:
    """The table's header row alone — "Latest" is also an Update Mode *value*, so a
    whole-output substring check cannot tell a column name from a cell."""
    return output.splitlines()[0]


def test_default_mode_shows_minimal_columns():
    header = header_of(render_table([make_record(versions_diff_index=MINOR, recommended_version="1.1.0")]))
    for shown in ("Package", "CVEs", "Installed", "Latest", "Recommended", "What's Next"):
        assert shown in header
    for hidden in ("Update Mode", "EPSS", "State", "Lag"):
        assert hidden not in header


def test_narrow_terminal_keeps_fixed_format_columns_intact():
    """At a narrow width, Rich may wrap Package/What's Next, but no_wrap columns holding short
    fixed-format content (versions, badges, counts) must never be split mid-token."""
    output = render_table(
        [
            make_record(
                name="a-very-long-package-name-that-forces-the-table-to-shrink-columns",
                versions_diff_index=MINOR,
                latest_version="9.9.9",
                recommended_version="9.9.9",
            )
        ],
        width=80,
    )
    assert "1.0.0" in output  # Installed
    assert "9.9.9" in output  # Latest / Recommended


# --- the --full listing -----------------------------------------------------------------------


@pytest.mark.parametrize("width", [80, FULL_MIN_WIDTH - 1, FULL_MIN_WIDTH, 200])
def test_full_rows_fit_their_console_width(width):
    """Why `--full` has two layouts: the worst-case package is one line, notes included, from 80 columns up."""
    record = with_provenance(
        constrained_record("@typescript-eslint/eslint-plugin"),
        build_tier=TrustTier.NONE,
        source_level=SourceLevel.VERSION_CONTROLLED,
    )
    lines = render_table([record], full=True, width=width).splitlines()
    header, row = lines[0], lines[1]

    assert max(len(line) for line in lines) <= width
    assert "Constrained" in row
    assert "~1.0.0 caps this below 1.5.0" in "\n".join(lines)
    # Only the Package column is ever cut, and from the middle.
    assert row.count("…") == 1 and row.startswith("@type") and row.split()[0].endswith("lugin")
    merged = width < FULL_MIN_WIDTH
    assert ("Src/Bld" in header) is merged
    assert ("Mode Lag" in header) is merged
    assert ("CVE EPSS" in header) is merged
    assert ("CVEs" in header.split()) is not merged


def test_the_two_layouts_swap_at_the_threshold_width():
    assert "Src/Bld" in header_of(render_table([make_record()], full=True, width=FULL_MIN_WIDTH - 1))
    assert "Src/Bld" not in header_of(render_table([make_record()], full=True, width=FULL_MIN_WIDTH))


@pytest.mark.parametrize("layout", [FULL_WIDE, FULL_NARROW])
def test_every_whats_next_code_fits_its_column(layout):
    """A new label without a code, or with a long one, would be cut mid-word in `--full`."""
    width = layout.widths(FULL_MIN_WIDTH)["What's Next"]
    assert set(WHATS_NEXT_SHORT) == set(WHATS_NEXT_STYLE)
    assert max(len(code) for code in WHATS_NEXT_SHORT.values()) <= width


@pytest.mark.parametrize(
    ("text", "width", "expected"),
    [
        ("short", 10, "short"),
        ("exactly-10", 10, "exactly-10"),
        ("@typescript-eslint/eslint-plugin", 11, "@type…lugin"),
        ("1.0.30001600", 9, "1.0.…1600"),
        ("abcdefgh", 4, "ab…h"),
    ],
)
def test_middle_ellipsis_keeps_the_head_and_the_tail(text, width, expected):
    assert middle_ellipsis(text, width) == expected
    assert len(middle_ellipsis(text, width)) <= width


def test_full_mode_lists_transitive_recommendations_as_rows():
    record = make_record("minimatch", recommended_version="5.0.0")
    record.compatibility.breaking_change = "ESM-only from 5.0.0"

    section = render_report([make_record()], transitive=[record], full=True).split("Transitive Recommendations")[1]

    assert "minimatch" in section
    assert "1.0.0 ➔ 5.0.0" in section
    assert "ESM-only from 5.0.0" in section


def test_full_mode_lists_a_transitive_package_held_back_with_its_reason():
    """No recommendation, but a reason: the row is shown, so the hold is not silent."""
    record = make_record("urllib3", recommended_version=None)
    record.rejected_candidates = [
        RejectedCandidate(version="1.26.20", reason="every release under its constraints still carries a CVE")
    ]

    section = render_report([make_record()], transitive=[record], full=True).split("Transitive Recommendations")[1]

    assert "urllib3" in section
    assert "1.26.20 rejected: every release under its constraints still carries a CVE" in section


# --- Latest column and the constrained sub-row ------------------------------------------------


def test_latest_column_shows_the_registry_latest_not_the_recommendation():
    """The whole point: Recommended is clamped to the declared range, Latest is not."""
    output = render_table(
        [
            make_record(
                versions_diff_index=MINOR,
                latest_version="1.5.0",
                recommended_version="1.0.0",
                version_constraint="~1.0.0",
            )
        ],
        full=True,
    )
    assert "1.5.0" in output


def test_latest_column_is_a_dash_when_unknown():
    output = render_table([make_record(versions_diff_index=MINOR, latest_version=None)], full=True)
    assert "—" in output


def test_whats_next_abbreviated_below_the_narrow_threshold():
    output = render_table([constrained_record()], width=MIN_WIDTH_DEFAULT - 1)
    assert "Constrained" in output
    assert "Check newer version" not in output


def test_whats_next_keeps_the_full_label_at_the_threshold():
    output = render_table([constrained_record()], width=MIN_WIDTH_DEFAULT)
    assert "Constrained. Check newer version" in output


# --- transitive table ----------------------------------------------------------------------------


def test_transitive_table_default_columns():
    renderer = ConsoleStatusRenderer(Settings())
    table = renderer.transitive_table([make_record(versions_diff_index=MINOR, recommended_version="1.1.0")])
    console = Console(record=True, width=200)
    console.print(table)
    output = console.export_text()
    assert "What's Next" in output
    assert "EPSS" not in output
    assert "Age" not in output


def test_default_mode_leaves_the_provenance_columns_to_full():
    header = header_of(render_table([make_record(versions_diff_index=MINOR, recommended_version="1.1.0")]))
    assert "Build" not in header
    assert "Source" not in header


@pytest.mark.parametrize(
    ("tier", "badge"),
    [(TrustTier.TRUSTED_PUBLISHER, "L2"), (TrustTier.PROVENANCE, "L1"), (TrustTier.NONE, "L0")],
)
def test_the_build_column_badges_the_installed_releases_tier(tier, badge):
    output = render_table([with_provenance(make_record(), build_tier=tier)], full=True, width=FULL_TABLE_WIDTH)
    assert badge in output.splitlines()[1].split()


def test_a_package_whose_tier_was_not_read_shows_a_dash_not_none():
    output = render_table([with_provenance(make_record(), build_tier=None)], full=True, width=FULL_TABLE_WIDTH)
    assert "L0" not in output


@pytest.mark.parametrize(
    ("level", "badge"),
    [(SourceLevel.VERSION_CONTROLLED, "L1"), (SourceLevel.PROTECTED_HISTORY, "L2"), (SourceLevel.REVIEWED, "L3")],
)
def test_the_source_column_badges_the_repositorys_level(level, badge):
    record = with_provenance(make_record(), source_level=level)
    assert badge in render_table([record], full=True, width=FULL_TABLE_WIDTH).splitlines()[1].split()


class TestRedCellsFollowTheRuleThatFailed:
    """One policy can fail on the build and pass on the source (or the reverse): only the failing cell is red."""

    BUILD = "no provenance, below the required provenance"
    SOURCE = "source repository is version-controlled, below the required protected-history"

    def record(self, *violations: str) -> ScanRecord:
        return with_provenance(
            make_record(),
            build_tier=TrustTier.NONE,
            source_level=SourceLevel.PROTECTED_HISTORY,
            violations=violations,
        )

    def test_a_build_failure_reddens_the_build_cell_only(self):
        record = self.record(self.BUILD)

        assert "✗L0" in format_build_provenance(record)
        assert "✗" not in format_source_level(record)

    def test_a_source_failure_reddens_the_source_cell_only(self):
        record = self.record(self.SOURCE)

        assert "✗" not in format_build_provenance(record)
        assert "✗L2" in format_source_level(record)

    def test_both_failing_reddens_both(self):
        record = self.record(self.BUILD, self.SOURCE)

        assert "✗" in format_build_provenance(record) and "✗" in format_source_level(record)

    def test_neither_failing_reddens_neither(self):
        record = self.record()

        assert "✗" not in format_build_provenance(record) + format_source_level(record)


@pytest.mark.parametrize(
    "record",
    [
        make_record(),
        make_record(recommended_version="1.0.0"),
        make_record(versions_diff_index=MINOR, latest_version="1.5.0"),
        make_record(versions_diff_index=MINOR, latest_version="1.5.0", recommended_version="1.0.0"),
    ],
    ids=["at latest", "recommends itself", "nothing to recommend", "held on the installed version"],
)
def test_no_arrow_without_a_newer_version_to_move_to(record):
    row = render_table([record], full=True).splitlines()[1]
    assert "➔" not in row and "—" not in row.split("  ")[1]
    assert row.split()[1] == "1.0.0"


def test_a_package_held_behind_the_latest_still_names_the_latest():
    output = render_table([make_record(versions_diff_index=MINOR, latest_version="1.5.0")], full=True)
    assert "↳ latest 1.5.0" in output


def test_a_conflict_prints_no_target():
    record = make_record(versions_diff_index=MINOR, latest_version="1.5.0", recommended_version="1.5.0")
    record.constraint_conflict = ["a ^1.0.0", "b ^2.0.0"]
    output = render_table([record], full=True)
    assert "➔" not in output.splitlines()[1]
    assert "no version satisfies: a ^1.0.0 + b ^2.0.0" in output
    assert "↳ latest 1.5.0" in output


def test_a_long_version_is_cut_from_the_middle():
    record = make_record(versions_diff_index=MINOR, latest_version="1.0.30001600", recommended_version="1.0.30001600")
    record.installed_version = "1.0.30001599-beta.12"
    row = render_table([record], full=True, width=80).splitlines()[1]
    assert "…" in row
    assert "1.0.30001599-beta.12" not in row


# --- the footer legend ------------------------------------------------------------------------


def test_the_legend_spells_out_every_badge_in_the_console_words():
    source, build = provenance_legend()
    assert source == "L1 vcs · L2 protected · L3 reviewed"
    assert build.startswith("L0 none · L1 attested · L2 trusted")


def test_the_legend_follows_the_full_listing_only():
    assert "Src  L1 vcs" in render_report([make_record()], full=True)
    assert "Src  L1 vcs" not in render_report([make_record(versions_diff_index=MINOR, recommended_version="1.1.0")])
