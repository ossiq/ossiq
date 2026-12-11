"""B4: the CLI progress stepper must never render a plain success checkmark for a step whose
data source was actually degraded - see ossiq-defect-report.md, B4.
"""

import time
from io import StringIO
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from ossiq.domain.common import (
    DataCompleteness,
    DataSourceStatus,
    DegradeReason,
    FetchDiagnostics,
    RateLimitBudget,
    ScanStep,
)
from ossiq.domain.github_auth import TokenSource
from ossiq.messages import HELP_WARNING_PARTIAL_DATA_BRIEF
from ossiq.settings import Settings
from ossiq.ui.system import (
    SCAN_STEPS,
    STEP_INDEX,
    TOKEN_SOURCE_LABELS,
    describe_token_source,
    is_interactive,
    render_scan_steps,
    show_scan_progress,
    show_settings,
    warn_about_budget,
    warn_about_degraded_steps,
)


def render_to_text(idx: int, step_status: dict[ScanStep, DataSourceStatus]) -> str:
    buf = StringIO()
    Console(file=buf, width=120, no_color=True, force_terminal=False).print(render_scan_steps(idx, step_status))
    return buf.getvalue()


class TestRenderScanSteps:
    def test_ok_step_shows_plain_checkmark(self):
        text = render_to_text(2, {ScanStep.PACKAGES: DataSourceStatus.OK})
        assert "✓  Fetching package metadata" in text

    @pytest.mark.parametrize(
        "step,status,plain_checkmark_line,expected_substrings",
        [
            (
                ScanStep.VULNERABILITIES,
                DataSourceStatus.UNREACHABLE,
                "✓  Checking for vulnerabilities via OSV.dev",
                ["✗", "unreachable"],
            ),
            (
                ScanStep.REPOSITORIES,
                DataSourceStatus.RATE_LIMITED,
                "✓  Fetching repository info and activity from GitHub",
                ["rate limited"],
            ),
            (
                ScanStep.REPOSITORIES,
                DataSourceStatus.PARTIAL,
                "✓  Fetching repository info and activity from GitHub",
                ["⚠", "partial"],
            ),
        ],
        ids=["unreachable_step", "rate_limited_step", "partial_step"],
    )
    def test_degraded_step_never_shows_a_plain_checkmark(
        self,
        step: ScanStep,
        status: DataSourceStatus,
        plain_checkmark_line: str,
        expected_substrings: list[str],
    ):
        """The report's literal scenario: a firewalled OSV host. Once the scan has moved past a
        degraded step, it must not render as an unqualified green ✓.
        """
        idx = STEP_INDEX[step] + 1
        text = render_to_text(idx, {step: status})
        assert plain_checkmark_line not in text
        for substring in expected_substrings:
            assert substring in text

    def test_step_with_no_recorded_status_defaults_to_ok(self):
        """Steps that don't yet report completeness (packages, versions, solver, epss) must keep
        behaving exactly as before - a plain checkmark once passed, no false warnings.
        """
        text = render_to_text(2, {})
        assert "✓  Reading project dependencies" in text
        assert "✓  Fetching package metadata" in text

    def test_current_step_shows_spinner_not_a_status_icon(self):
        idx = STEP_INDEX[ScanStep.VULNERABILITIES]
        text = render_to_text(idx, {})
        lines = [line for line in text.splitlines() if "Checking for vulnerabilities via OSV.dev" in line]
        assert len(lines) == 1
        assert "✓" not in lines[0]
        assert "✗" not in lines[0]

    def test_future_step_shows_pending_marker(self):
        text = render_to_text(0, {})
        assert "○  Fetching package metadata" in text


class TestShowScanProgressIntegration:
    """Drives the real ScanProgress callbacks the way scan.py actually calls them."""

    def test_degraded_step_produces_a_warning_after_the_progress_bar(self):
        settings = Settings(verbose=False)
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", True),
            patch("ossiq.ui.system.error_console", MagicMock()),
            patch("ossiq.ui.system.show_warning") as warn,
        ):
            with show_scan_progress(settings) as progress:
                progress.on_step_start(ScanStep.PACKAGES)
                progress.on_step_start(ScanStep.VULNERABILITIES)
                progress.on_step_done(ScanStep.VULNERABILITIES, DataSourceStatus.UNREACHABLE)
                progress.on_step_start(ScanStep.EPSS)

        warn.assert_called_once_with(HELP_WARNING_PARTIAL_DATA_BRIEF)
        assert "--verbose" in HELP_WARNING_PARTIAL_DATA_BRIEF

    def test_silent_shows_one_spinner_line_in_place_of_the_step_list(self):
        error_console = MagicMock()
        spinner = error_console.status.return_value.__enter__.return_value
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", True),
            patch("ossiq.ui.system.error_console", error_console),
            patch("ossiq.ui.system.Live") as live,
            patch("ossiq.ui.system.show_warning") as warn,
        ):
            with show_scan_progress(Settings(silent=True)) as progress:
                progress.on_step_start(ScanStep.VULNERABILITIES)
                progress.on_step_done(ScanStep.VULNERABILITIES, DataSourceStatus.UNREACHABLE)

        live.assert_not_called()
        assert spinner.update.call_args.args[0].plain == dict(SCAN_STEPS)[ScanStep.VULNERABILITIES]
        warn.assert_called_once_with(HELP_WARNING_PARTIAL_DATA_BRIEF)

    def test_clean_run_produces_no_warning(self):
        settings = Settings(verbose=False)
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", True),
            patch("ossiq.ui.system.error_console", MagicMock()),
            patch("ossiq.ui.system.show_warning") as warn,
        ):
            with show_scan_progress(settings) as progress:
                progress.on_step_start(ScanStep.PACKAGES)
                progress.on_step_start(ScanStep.VULNERABILITIES)
                progress.on_step_done(ScanStep.VULNERABILITIES, DataSourceStatus.OK)
                progress.on_step_start(ScanStep.EPSS)

        warn.assert_not_called()

    def test_outcome_for_a_step_never_started_is_still_recorded(self):
        """on_step_done is independent of on_step_start: prefetch_scan_data reports the
        repositories outcome after several sub-fetches, and the spinner has already moved on.
        """
        settings = Settings(verbose=False)
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", True),
            patch("ossiq.ui.system.error_console", MagicMock()),
            patch("ossiq.ui.system.show_warning") as warn,
        ):
            with show_scan_progress(settings) as progress:
                progress.on_step_done(ScanStep.REPOSITORIES, DataSourceStatus.RATE_LIMITED)

        warn.assert_called_once_with(HELP_WARNING_PARTIAL_DATA_BRIEF)

    def test_verbose_mode_yields_a_progress_that_draws_nothing(self):
        """The verbose/agent-format path yields a real ScanProgress, so scan() never has to check
        whether it has one. on_step_start is a no-op there; on_step_done still records the outcome,
        which is what TestDegradedWarningOnEverySurface then depends on.
        """
        settings = Settings(verbose=True)
        with show_scan_progress(settings) as progress:
            progress.on_step_start(ScanStep.PACKAGES)
            progress.on_step_done(ScanStep.VULNERABILITIES, DataSourceStatus.UNREACHABLE)


class TestMaintenanceStep:
    """changelog IQ's verdicts are a scan step of their own, so an outage is not blamed on GitHub."""

    def test_the_stepper_has_a_row_for_it(self):
        text = render_to_text(STEP_INDEX[ScanStep.MAINTENANCE] + 1, {ScanStep.MAINTENANCE: DataSourceStatus.PARTIAL})

        assert "Fetching maintenance verdicts from changelog IQ" in text
        assert "✓  Fetching maintenance verdicts from changelog IQ" not in text

    @pytest.mark.parametrize(
        ("settings", "drawn"),
        [
            (Settings(verbose=False), True),
            (Settings(verbose=False, disable_ossiq_api=True), False),
            (Settings(verbose=False, stability=False), False),
        ],
        ids=["default", "--disable-ossiq-api", "--no-stability"],
    )
    def test_only_a_scan_that_asks_changelogiq_draws_the_row(self, settings, drawn):
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", True),
            patch("ossiq.ui.system.error_console", MagicMock()),
            patch("ossiq.ui.system.Live"),
            patch("ossiq.ui.system.show_warning"),
            patch("ossiq.ui.system.render_scan_steps", wraps=render_scan_steps) as render,
        ):
            with show_scan_progress(settings) as progress:
                progress.on_step_start(ScanStep.PACKAGES)

        steps = render.call_args.args[2]
        assert (ScanStep.MAINTENANCE in [key for key, _ in steps]) is drawn

    def test_a_degraded_maintenance_step_points_at_disable_ossiq_api(self):
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(
                DataCompleteness(by_step={ScanStep.MAINTENANCE: DataSourceStatus.UNREACHABLE}), verbose=True
            )

        message = warn.call_args.args[0]
        assert "Fetching maintenance verdicts from changelog IQ: unreachable" in message
        assert "--disable-ossiq-api" in message

    def test_a_degraded_github_step_does_not(self):
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(
                DataCompleteness(by_step={ScanStep.REPOSITORIES: DataSourceStatus.RATE_LIMITED}), verbose=True
            )

        assert "--disable-ossiq-api" not in warn.call_args.args[0]


class TestWarnAboutDegradedSteps:
    """The warning reads degradation off DataCompleteness.degraded_steps rather than
    re-implementing that filter — one definition of "this step did not come back ok"."""

    def test_no_warning_for_a_clean_completeness(self):
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(
                DataCompleteness(by_step={ScanStep.VULNERABILITIES: DataSourceStatus.OK}), verbose=True
            )

        warn.assert_not_called()

    def test_warning_lists_only_the_degraded_steps_by_label(self):
        completeness = DataCompleteness(
            by_step={
                ScanStep.REPOSITORIES: DataSourceStatus.OK,
                ScanStep.VULNERABILITIES: DataSourceStatus.UNREACHABLE,
            }
        )
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(completeness, verbose=True)

        message = warn.call_args.args[0]
        assert "Checking for vulnerabilities via OSV.dev: unreachable" in message
        assert "GitHub" not in message

    def test_empty_completeness_is_not_a_warning(self):
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(DataCompleteness(), verbose=True)

        warn.assert_not_called()

    def test_warning_names_the_cause_behind_a_degraded_step(self):
        """`partial` alone sent a user hunting for an exhausted quota when three repositories
        had simply been renamed - the number and the cause are what distinguish the two."""
        completeness = DataCompleteness(
            by_step={ScanStep.REPOSITORIES: DataSourceStatus.PARTIAL},
            diagnostics={ScanStep.REPOSITORIES: FetchDiagnostics(failures=((DegradeReason.NOT_FOUND, 3),))},
        )
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(completeness, verbose=True)

        message = warn.call_args.args[0]
        assert "partial — 3 not found (renamed, deleted or private)" in message

    def test_repository_warning_says_the_count_is_requests_and_points_at_the_panel(self):
        """The reported confusion: "3 not found" reads as three packages, but one package that
        loses its repository, its commits and its README raises all three on its own. The count
        alone matched nothing the user could see anywhere in the report."""
        completeness = DataCompleteness(
            by_step={ScanStep.REPOSITORIES: DataSourceStatus.PARTIAL},
            diagnostics={ScanStep.REPOSITORIES: FetchDiagnostics(failures=((DegradeReason.NOT_FOUND, 3),))},
        )
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(completeness, verbose=True)

        message = warn.call_args.args[0]
        assert "Counts are requests, not packages" in message
        assert "Upstream Signal Coverage" in message

    def test_a_non_repository_step_gets_no_coverage_pointer(self):
        # The panel only explains GitHub coverage; pointing at it from an OSV failure would send
        # the reader somewhere that says nothing about it.
        completeness = DataCompleteness(by_step={ScanStep.VULNERABILITIES: DataSourceStatus.UNREACHABLE})
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(completeness, verbose=True)

        assert "Upstream Signal Coverage" not in warn.call_args.args[0]

    def test_warning_reports_the_quota_the_scan_ended_on(self):
        completeness = DataCompleteness(
            by_step={ScanStep.REPOSITORIES: DataSourceStatus.RATE_LIMITED},
            diagnostics={
                ScanStep.REPOSITORIES: FetchDiagnostics(
                    failures=((DegradeReason.RATE_LIMITED, 2),),
                    budgets=(RateLimitBudget(resource="core", limit=5000, remaining=0),),
                )
            },
        )
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_degraded_steps(completeness, verbose=True)

        message = warn.call_args.args[0]
        assert "core: 0/5000 left" in message


class TestBudgetWarning:
    """The forecast is only worth interrupting for when it says the scan won't fit."""

    def test_an_ample_quota_is_not_news(self):
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_budget((RateLimitBudget(resource="core", limit=5000, remaining=4900, needed=90),))

        warn.assert_not_called()

    def test_a_short_quota_is_warned_about_with_what_the_scan_needs(self):
        now = time.time()
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_budget(
                (RateLimitBudget(resource="core", limit=5000, remaining=12, reset_at=now + 43 * 60, needed=90),)
            )

        message = warn.call_args.args[0]
        assert "core: 12/5000 left, this scan needs ~90, resets in 4" in message
        assert "OSSIQ_GITHUB_TOKEN" not in message  # a 5000 limit means a token is already in play
        assert "ossiq auth login" not in message

    def test_an_unauthenticated_limit_leads_with_the_token_and_offers_the_login_only_with_a_keyring(self):
        with patch("ossiq.ui.system.show_warning") as warn:
            warn_about_budget((RateLimitBudget(resource="core", limit=60, remaining=5, needed=90),))

        message = warn.call_args.args[0]
        assert "containers" in message
        assert "where a system keyring is available" in message
        assert message.index("OSSIQ_GITHUB_TOKEN") < message.index("ossiq auth login")


class TestShowSettingsToken:
    """The token is never printed; the panel says whether one is set and where it came from."""

    def render(self, settings: Settings, token_source: TokenSource | None) -> str:
        buf = StringIO()
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", True),
            patch("ossiq.ui.system.error_console", Console(file=buf, width=200, no_color=True)),
        ):
            show_settings(MagicMock(obj=settings), "Settings", settings.model_dump(), token_source=token_source)
        return buf.getvalue()

    def test_names_the_source_of_a_token_and_hides_the_token(self):
        text = self.render(Settings(verbose=True, github_token="ghp_SECRET"), TokenSource.ENV_OSSIQ)

        assert "github_token: set (OSSIQ_GITHUB_TOKEN environment variable)" in text
        assert "ghp_SECRET" not in text

    def test_does_not_claim_the_environment_for_a_keyring_login(self):
        text = self.render(Settings(verbose=True, github_token="gho_SECRET"), TokenSource.KEYRING)

        assert "set from environment" not in text
        assert "GitHub login (system keyring)" in text

    def test_without_a_known_source_it_still_says_a_token_is_set(self):
        text = self.render(Settings(verbose=True, github_token="ghp_SECRET"), None)

        assert "github_token: set" in text
        assert "ghp_SECRET" not in text

    def test_no_token_is_shown_as_none(self):
        assert "github_token: None" in self.render(Settings(verbose=True, github_token=None), None)


class TestTokenSourceLabels:
    def test_every_source_has_a_label(self):
        assert set(TOKEN_SOURCE_LABELS) == set(TokenSource)

    def test_labels_name_the_thing_the_user_can_act_on(self):
        assert "OSSIQ_GITHUB_TOKEN" in describe_token_source(TokenSource.ENV_OSSIQ)
        assert "--github-token" == describe_token_source(TokenSource.CLI_FLAG)
        assert "~/.ossiq/config" in describe_token_source(TokenSource.LEGACY_CONFIG_FILE)


class TestIsInteractive:
    @pytest.mark.parametrize(
        ("stdin_tty", "stderr_tty", "expected"),
        [(True, True, True), (True, False, False), (False, True, False), (False, False, False)],
    )
    def test_needs_both_stdin_and_stderr_to_be_terminals(self, monkeypatch, stdin_tty, stderr_tty, expected):
        monkeypatch.setattr("sys.stdin", MagicMock(isatty=lambda: stdin_tty))
        monkeypatch.setattr("sys.stderr", MagicMock(isatty=lambda: stderr_tty))

        assert is_interactive() is expected


class TestDegradedWarningOnEverySurface:
    """The stepper is skipped under --verbose and without Rich; the warning is not.

    show_scan_progress used to return before warn_about_degraded_steps on both paths, so a
    verbose CI log — the one place someone would go looking for it — never carried it.
    """

    def run_scan(self, settings: Settings, rich_available: bool) -> MagicMock:
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", rich_available),
            patch("ossiq.ui.system.error_console", MagicMock()),
            patch("ossiq.ui.system.show_warning") as warn,
        ):
            with show_scan_progress(settings) as progress:
                progress.on_step_start(ScanStep.VULNERABILITIES)
                progress.on_step_done(ScanStep.VULNERABILITIES, DataSourceStatus.UNREACHABLE)
        return warn

    def test_verbose_still_warns(self):
        warn = self.run_scan(Settings(verbose=True), rich_available=True)

        warn.assert_called_once()
        assert "vulnerabilities" in warn.call_args.args[0].lower()

    def test_missing_rich_still_warns(self):
        warn = self.run_scan(Settings(verbose=False), rich_available=False)

        warn.assert_called_once()

    def test_verbose_clean_run_still_warns_about_nothing(self):
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", True),
            patch("ossiq.ui.system.error_console", MagicMock()),
            patch("ossiq.ui.system.show_warning") as warn,
        ):
            with show_scan_progress(Settings(verbose=True)) as progress:
                progress.on_step_done(ScanStep.VULNERABILITIES, DataSourceStatus.OK)

        warn.assert_not_called()

    def test_a_scan_that_raises_still_warns_about_what_it_got(self):
        """The warning moved into a finally: a scan that dies partway has more need of it, not
        less, and its partial outcomes are already recorded."""
        with (
            patch("ossiq.ui.system.RICH_AVAILABLE", True),
            patch("ossiq.ui.system.error_console", MagicMock()),
            patch("ossiq.ui.system.show_warning") as warn,
            pytest.raises(RuntimeError),
        ):
            with show_scan_progress(Settings(verbose=True)) as progress:
                progress.on_step_done(ScanStep.VULNERABILITIES, DataSourceStatus.RATE_LIMITED)
                MagicMock(side_effect=RuntimeError("scan blew up"))()

        warn.assert_called_once()
