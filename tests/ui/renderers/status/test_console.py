"""Tests for the status console renderer."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from rich.console import Console

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.diagnostics import SignalCoverage
from ossiq.domain.holds import CutoffHeldFix
from ossiq.domain.project import (
    ConstraintSource,
    PeerRequirement,
)
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.version import VersionsDifference
from ossiq.risk.maintenance import MaintenanceAssessment, MaintenanceState
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.settings import Settings
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.strategy.targeting import StrategySelection
from ossiq.ui.renderers.impact_utils import (
    whats_next,
)
from ossiq.ui.renderers.status.console import COVERAGE_NAME_LIMIT, MIN_WIDTH_DEFAULT, ConsoleStatusRenderer
from tests.ui.renderers.status.helpers import (
    MINOR,
    constrained_record,
    make_record,
    nested_record,
    plain_copy,
    render_report,
    render_table,
)

PATCH = VersionsDifference("1.0.0", "1.0.1", 3, "DIFF_PATCH")


def assessment(state: MaintenanceState) -> MaintenanceAssessment:
    not_maintained = state in (MaintenanceState.ABANDONED, MaintenanceState.DEPRECATED)
    return MaintenanceAssessment(
        posterior={s.value: 0.0 for s in MaintenanceState},
        state=state.value,
        p_not_maintained=1.0 if not_maintained else 0.0,
        observations={},
    )


def fake_cve(name: str = "left-pad", epss: float | None = None) -> CVE:
    return CVE(
        id="CVE-2020-0001",
        cve_ids=("CVE-2020-0001",),
        source=CveDatabase.OSV,
        package_name=name,
        package_registry=ProjectPackagesRegistry.NPM,
        summary="",
        severity=Severity.HIGH,
        affected_versions=("1.0.0",),
        affected_ranges=(),
        published=None,
        link="",
        epss=epss,
    )


def test_constrained_package_names_the_range_holding_it_back():
    output = render_table(
        [
            make_record(
                versions_diff_index=MINOR,
                latest_version="1.5.0",
                recommended_version="1.0.0",
                version_constraint="~1.0.0",
                version_constraint_declared="~1.0.0",
            )
        ],
        full=True,
    )
    assert "Constrained" in output
    assert "~1.0.0 caps this below 1.5.0" in output


def test_compact_row_fits_at_the_threshold_width():
    """What pins MIN_WIDTH_DEFAULT: at the threshold a representative worst-case row still renders
    on one line with nothing ellipsized. Adding a column means re-measuring the constant, not
    nudging it."""
    output = render_table([constrained_record("vite-plugin-vue-devtools")], width=MIN_WIDTH_DEFAULT)
    assert "Constrained. Check newer version" in output
    assert "…" not in output


def test_abbreviation_is_console_only():
    """whats_next without `short` returns the canonical label, so info / agent / export are
    untouched by the console's width handling."""
    assert whats_next(constrained_record()) == "[yellow]Constrained. Check newer version[/]"


def widening_pick_record(*, authorized: bool) -> ScanRecord:
    """A minor-behind package whose pick, 1.5.0, sits past its `~1.0.0` range."""
    record = make_record(
        versions_diff_index=MINOR,
        latest_version="1.5.0",
        recommended_version="1.5.0",
        version_constraint="~1.0.0",
        version_constraint_declared="~1.0.0",
    )
    record.recommended_from_rung = RecommendationRung.LATEST
    record.strategy_selection = StrategySelection(
        strategy=UpdateStrategy.SECURITY,
        target_version="1.5.0",
        rung=RecommendationRung.LATEST,
        motives=frozenset(),
        requires_widening=True,
        withheld_reason=None,
        available_at=None,
        escalation=None,
        widening_authorized=authorized,
    )
    return record


def test_an_escalated_pick_past_the_range_reads_as_an_update():
    """`plan` writes an authorized widening pick, so the range is not what is holding it back."""
    output = render_table([widening_pick_record(authorized=True)], full=True)
    assert "Update" in output
    assert "Constrained" not in output
    assert "caps this below" not in output


def test_an_unauthorized_pick_past_the_range_stays_constrained():
    output = render_table([widening_pick_record(authorized=False)], full=True)
    assert "Constrained" in output
    assert "~1.0.0 caps this below 1.5.0" in output


def test_status_table_shows_every_installed_copy():
    record = nested_record(plain_copy("10.2.5"), plain_copy("9.0.9"))
    assert "10.2.5 (+9.0.9)" in render_table([record])


def peer_table_text(override_authored_by_ossiq: bool) -> str:
    record = make_record("typescript")
    record.peer_requirements = [PeerRequirement(requirer_name="plugin", spec="^5")]
    record.constraint_info = ConstraintSource(
        type=ConstraintType.OVERRIDE, source_file="package.json", is_ossiq_authored=override_authored_by_ossiq
    )
    table = ConsoleStatusRenderer(Settings()).peer_status_table([record], full=True)
    assert table is not None
    console = Console(record=True, width=200)
    console.print(table)
    return console.export_text()


def test_peer_table_says_via_override_for_an_override_the_user_wrote():
    assert "via override" in peer_table_text(override_authored_by_ossiq=False)


def test_peer_table_reads_an_override_ossiq_wrote_as_satisfied():
    output = peer_table_text(override_authored_by_ossiq=True)
    assert "via override" not in output
    assert "✓ satisfied" in output


# --- default-mode filtering ------------------------------------------------------------------


def test_default_mode_hides_up_to_date_maintained_package():
    output = render_table(
        [
            make_record("keep-me", versions_diff_index=MINOR, recommended_version="1.1.0"),
            make_record("drop-me", maintenance=assessment(MaintenanceState.MAINTAINED)),
        ]
    )
    assert "keep-me" in output
    assert "drop-me" not in output


def test_default_mode_keeps_abandoned_package_at_latest():
    output = render_table([make_record("dead-lib", maintenance=assessment(MaintenanceState.ABANDONED))])
    assert "dead-lib" in output
    assert "Find alternative" in output


def test_default_mode_hides_winding_down_package_at_latest():
    output = render_table(
        [
            make_record("keep-me", versions_diff_index=MINOR, recommended_version="1.1.0"),
            make_record("quiet-lib", maintenance=assessment(MaintenanceState.WINDING_DOWN)),
        ]
    )
    assert "quiet-lib" not in output


# --- whats_next column ------------------------------------------------------------------------


def test_whats_next_active_cve_outranks_drift():
    record = make_record(versions_diff_index=MINOR, cve=[fake_cve(epss=0.2)], epss=0.2)
    cell = whats_next(record)
    assert "Check for the Fix" in cell
    assert "[bold red]" in cell


def test_whats_next_low_epss_cve_falls_through_to_drift():
    record = make_record(versions_diff_index=MINOR, cve=[fake_cve(epss=0.05)], epss=0.05)
    assert "Update Immediately" in whats_next(record)


def test_whats_next_deprecated_at_latest_is_find_alternative():
    record = make_record(maintenance=assessment(MaintenanceState.DEPRECATED))
    cell = whats_next(record)
    assert "Find alternative" in cell
    assert "[bold red]" in cell


def test_whats_next_winding_down_is_consider_alternative():
    record = make_record(versions_diff_index=MINOR, maintenance=assessment(MaintenanceState.WINDING_DOWN))
    cell = whats_next(record)
    assert "Consider alternative" in cell
    assert "[bold yellow]" in cell


def test_whats_next_patch_drift_is_update_immediately():
    assert "Update Immediately" in whats_next(make_record(versions_diff_index=PATCH))


def test_whats_next_clean_package_is_empty():
    record = make_record(maintenance=assessment(MaintenanceState.MAINTAINED))
    assert whats_next(record) == ""


def uncovered(name: str, coverage: SignalCoverage) -> ScanRecord:
    record = make_record(name)
    record.signal_coverage = coverage
    return record


class TestSignalCoveragePanel:
    def test_panel_names_each_package_under_its_reason(self):
        output = render_report(
            [
                uncovered("gitlab-pkg", SignalCoverage.UNSUPPORTED_HOST),
                uncovered("orphan-pkg", SignalCoverage.NO_REPOSITORY),
                uncovered("private-pkg", SignalCoverage.REPOSITORY_UNAVAILABLE),
                make_record("covered-pkg"),
            ],
            full=True,
        )

        assert "Upstream Signal Coverage" in output
        assert "3 of 4 packages (including transitive) gave up less than the full signal set" in output
        for label, name in (
            ("Host changelog IQ can't read (1)", "gitlab-pkg"),
            ("No repository declared (1)", "orphan-pkg"),
            ("Repository unreachable (1)", "private-pkg"),
        ):
            line = next(line for line in output.splitlines() if label in line)
            assert name in line
        # The panel exists to name what was missed; a covered package is not a gap.
        assert "covered-pkg" not in output.split("Upstream Signal Coverage")[1]

    def test_panel_absent_when_every_package_is_covered(self):
        output = render_report([make_record("a"), make_record("b")], full=True)

        assert "Upstream Signal Coverage" not in output

    def test_panel_absent_without_full(self):
        output = render_report([uncovered("gitlab-pkg", SignalCoverage.UNSUPPORTED_HOST)])

        assert "Upstream Signal Coverage" not in output

    def test_development_packages_are_counted_too(self):
        output = render_report(
            [make_record("prod-pkg")],
            [uncovered("dev-pkg", SignalCoverage.UNSUPPORTED_HOST)],
            full=True,
        )

        assert "1 of 2 packages (including transitive) gave up less than the full signal set" in output
        assert "dev-pkg" in output

    def test_transitive_packages_are_counted_too(self):
        # Repository facts are read for the whole graph, so a transitive package's failed fetch is in
        # the scan's degraded count. Leaving it out of the panel left that count unattributable.
        output = render_report(
            [make_record("prod-pkg")],
            transitive=[uncovered("deep-pkg", SignalCoverage.REPOSITORY_UNAVAILABLE)],
            full=True,
        )

        assert "1 of 2 packages" in output
        assert "deep-pkg" in output

    def test_commit_history_gap_is_reported_separately_from_the_repository(self):
        # A package whose repo answered but whose commits did not has metadata and no maintenance
        # assessment — two failed fetches for one package, and only one of them named here.
        output = render_report([uncovered("half-pkg", SignalCoverage.ACTIVITY_UNAVAILABLE)], full=True)

        line = next(line for line in output.splitlines() if "No commit statistics (1)" in line)
        assert "half-pkg" in line

    def test_long_name_lists_are_capped(self):
        records = [uncovered(f"pkg-{n:02d}", SignalCoverage.UNSUPPORTED_HOST) for n in range(COVERAGE_NAME_LIMIT + 4)]

        # Scoped to the panel: every name is also a row in the main table above it.
        panel = render_report(records, full=True).split("Upstream Signal Coverage")[1]

        assert "pkg-00" in panel
        assert f"pkg-{COVERAGE_NAME_LIMIT:02d}" not in panel
        assert "(+4 more)" in panel


class TestUnreadNote:
    """A scan that did not ask changelog IQ says so in one line, so a blank never reads as clean."""

    @pytest.mark.parametrize(
        ("settings", "note"),
        [
            (Settings(cutoff_date="2026-01-01"), "Maintenance verdicts aren't read with --cutoff-date"),
            (Settings(), None),
        ],
    )
    def test_the_note_matches_what_was_not_asked(self, settings, note):
        renderer = ConsoleStatusRenderer(settings)
        with renderer.console.capture() as capture:
            renderer.render_unread_note()

        printed = " ".join(capture.get().split())
        assert (note in printed) if note else not printed


# --- CVE fixes held by the release cutoff -------------------------------------------------------


def held_fix(name: str = "certifi", **kwargs) -> CutoffHeldFix:
    return CutoffHeldFix(
        package_name=name,
        installed_version="1.0.0",
        version=kwargs.get("version", "1.0.1"),
        published_at=datetime(2026, 10, 18, 16, 21, tzinfo=UTC),
        enforced_by="uv exclude-newer",
        exception_setting="[tool.uv] exclude-newer-package",
        cutoff=kwargs.get("cutoff", datetime(2026, 9, 18, tzinfo=UTC)),
        fixes=("GHSA-6q48-6c7w-9gw2",),
    )


def held_record(name: str = "certifi", **kwargs) -> ScanRecord:
    record = make_record(name, versions_diff_index=MINOR, cve=[fake_cve(name)], version_constraint=">=1")
    record.cutoff_held_fix = held_fix(name, **kwargs)
    return record


class TestCutoffHeldFixBlock:
    """The one move left for a CVE whose fix the cutoff refuses is named, with a command that copies whole."""

    def test_a_transitive_package_with_only_a_held_fix_gets_a_row_and_the_block(self):
        output = render_report([make_record("left-pad")], transitive=[held_record()], width=100)

        assert "Transitive Recommendations" in output
        assert "Check fix" in output or "Check for the Fix" in output
        assert "CVE fixes past the uv exclude-newer cutoff (2026-09-18 00:00 UTC):" in output
        assert "certifi  1.0.0 → 1.0.1  fixes GHSA-6q48-6c7w-9gw2" in output
        assert "To exempt only those releases in [tool.uv] exclude-newer-package and install them, run:" in output
        assert "ossiq upgrade start /tmp/demo --override certifi==1.0.1" in output

    def test_direct_and_transitive_fixes_share_one_command(self):
        output = render_report([held_record("left-pad")], transitive=[held_record()])

        assert "--override left-pad==1.0.1 --override certifi==1.0.1" in output

    def test_shown_in_full_mode_too(self):
        assert "--override certifi==1.0.1" in render_report([held_record()], full=True)

    def test_a_cutoff_that_differs_per_package_is_not_stated_as_one_date(self):
        output = render_report([held_record("left-pad"), held_record(cutoff=None)])

        assert "CVE fixes past the uv exclude-newer cutoff:" in output

    def test_no_block_without_a_held_fix(self):
        assert "exempt" not in render_report([make_record("left-pad")])


class TestUnneededOverridesLine:
    @staticmethod
    def report(unneeded: tuple[str, ...]) -> str:
        renderer = ConsoleStatusRenderer(Settings())
        renderer.console = Console(record=True, width=200)
        renderer.render(
            ScanResult(
                project_name="demo",
                packages_registry=ProjectPackagesRegistry.NPM,
                project_path="/tmp/demo",
                production_packages=[make_record("left-pad")],
                optional_packages=[],
                unneeded_overrides=unneeded,
            )
        )
        return renderer.console.export_text()

    def test_the_header_counts_them_and_names_the_command_that_removes_them(self):
        output = self.report(("ms@2.1.2", "foo@1.0.0"))

        assert "Overrides written by OSS IQ and no longer needed: 2" in output
        assert "`ossiq upgrade` removes them first" in output

    def test_the_header_says_nothing_without_any(self):
        assert "no longer needed" not in self.report(())
