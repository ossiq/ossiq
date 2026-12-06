"""pip's `uploaded-prior-to`: read so OSS IQ never recommends a release pip refuses, with nothing to exempt."""

import subprocess
from datetime import UTC, datetime, timedelta, timezone
from unittest.mock import patch

from ossiq.adapters.package_managers.api_pep621 import PackageManagerPythonPep621
from ossiq.adapters.package_managers.api_pip import PackageManagerPythonPip
from ossiq.adapters.package_managers.api_pip_classic import PackageManagerPythonPipClassic
from ossiq.adapters.package_managers.pip.settings import (
    UPLOADED_PRIOR_TO_SOURCE,
    pip_config_entry,
    pip_config_value,
    pip_index_url,
    pip_indexes,
    pip_release_cutoff,
    release_cutoff_from_pip_setting,
    uploaded_prior_to,
)

NOW = datetime(2026, 11, 25, tzinfo=UTC)
PROBE = "ossiq.adapters.package_managers.pip.settings.subprocess.run"
# What `pip config list` printed for a pip.conf with both sections and PIP_UPLOADED_PRIOR_TO set (pip 26.2).
CONFIG_LIST = """global.uploaded-prior-to='2020-01-01'
install.uploaded-prior-to='P30D'
:env:.config-file='/tmp/pip.conf'
:env:.uploaded-prior-to='P7D'
"""


class TestUploadedPriorTo:
    def test_the_environment_beats_install_beats_global(self):
        assert uploaded_prior_to(CONFIG_LIST) == "P7D"
        assert uploaded_prior_to(CONFIG_LIST.replace(":env:.uploaded", ":env:.other")) == "P30D"
        assert uploaded_prior_to("global.uploaded-prior-to='2020-01-01'\n") == "2020-01-01"

    def test_other_commands_and_keys_are_ignored(self):
        assert uploaded_prior_to("download.uploaded-prior-to='P1D'\nglobal.index-url='https://x'\n") is None

    def test_no_output_is_unset(self):
        assert uploaded_prior_to("") is None


class TestPipIndexUrl:
    def test_the_environment_beats_install_beats_global(self):
        listing = "global.index-url='http://g.test/simple'\ninstall.index-url='http://i.test/simple'\n"

        assert pip_config_value(listing, "index-url") == "http://i.test/simple"
        assert (
            pip_config_value(listing + ":env:.index-url='http://e.test/simple'\n", "index-url")
            == "http://e.test/simple"
        )
        assert pip_config_value(CONFIG_LIST, "index-url") is None

    def test_reads_what_pip_config_list_resolves(self, tmp_path):
        answer = subprocess.CompletedProcess([], 0, stdout=":env:.index-url='http://pypi:8080/simple'\n")
        with patch(PROBE, return_value=answer):
            assert pip_index_url(str(tmp_path)) == "http://pypi:8080/simple"

    def test_no_pip_is_no_index(self, tmp_path):
        with patch(PROBE, side_effect=FileNotFoundError("pip")):
            assert pip_index_url(str(tmp_path)) is None


class TestPipIndexes:
    def test_names_the_section_a_value_comes_from(self):
        listing = "global.index-url='http://g.test/simple'\n:env:.index-url='http://e.test/simple'\n"

        assert pip_config_entry(listing, "index-url") == (":env:", "http://e.test/simple")

    def test_lists_the_index_then_its_extras_and_says_where_each_is_set(self, tmp_path):
        listing = (
            "global.index-url='https://u:p@main.test/simple'\n"
            ":env:.extra-index-url='https://one.test/simple https://two.test/simple'\n"
        )

        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout=listing)):
            found = pip_indexes(str(tmp_path))

        assert [(i.url, i.source) for i in found] == [
            ("https://u:p@main.test/simple", "`index-url` in your pip config"),
            ("https://one.test/simple", "`PIP_EXTRA_INDEX_URL`"),
            ("https://two.test/simple", "`PIP_EXTRA_INDEX_URL`"),
        ]

    def test_a_multi_line_value_is_printed_on_one_line_with_its_newlines_escaped(self, tmp_path):
        listing = "global.extra-index-url='\\nhttps://one.test/simple\\nhttps://two.test/simple'\n"

        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout=listing)):
            assert [i.url for i in pip_indexes(str(tmp_path))] == ["https://one.test/simple", "https://two.test/simple"]

    def test_no_pip_is_no_indexes(self, tmp_path, monkeypatch):
        monkeypatch.delenv("PIP_INDEX_URL", raising=False)
        monkeypatch.delenv("PIP_EXTRA_INDEX_URL", raising=False)
        with patch(PROBE, side_effect=FileNotFoundError("pip")):
            assert pip_indexes(str(tmp_path)) == []

    def test_without_pip_its_variables_still_name_the_indexes(self, tmp_path, monkeypatch):
        # A `uv venv` has no pip; scanning pypi.org instead would send it the private index's names.
        monkeypatch.setenv("PIP_INDEX_URL", "https://main.test/simple")
        monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://one.test/simple https://two.test/simple")
        with patch(PROBE, side_effect=FileNotFoundError("pip")):
            found = pip_indexes(str(tmp_path))

        assert [(i.url, i.source) for i in found] == [
            ("https://main.test/simple", "`PIP_INDEX_URL`"),
            ("https://one.test/simple", "`PIP_EXTRA_INDEX_URL`"),
            ("https://two.test/simple", "`PIP_EXTRA_INDEX_URL`"),
        ]


class TestReleaseCutoffFromPipSetting:
    def test_a_duration_counts_days_back_from_now(self):
        cutoff = release_cutoff_from_pip_setting("P7D", now=NOW)

        assert cutoff is not None
        assert cutoff.source == UPLOADED_PRIOR_TO_SOURCE
        assert cutoff.default == NOW - timedelta(days=7)
        assert cutoff.exception_setting is None

    def test_pip_fails_on_a_release_with_no_upload_time(self):
        for raw in ("P7D", "2026-01-01T00:00:00Z"):
            cutoff = release_cutoff_from_pip_setting(raw, now=NOW)

            assert cutoff is not None
            assert not cutoff.admits("idna", None)

    def test_a_datetime_with_a_zone_is_taken_as_is(self):
        utc = release_cutoff_from_pip_setting("2026-01-01T00:00:00Z", now=NOW)
        offset = release_cutoff_from_pip_setting("2026-01-01T12:30:00+05:00", now=NOW)

        assert utc is not None and utc.default == datetime(2026, 1, 1, tzinfo=UTC)
        assert offset is not None and offset.default == datetime(
            2026, 1, 1, 12, 30, tzinfo=timezone(timedelta(hours=5))
        )

    def test_a_value_without_a_zone_is_local_time(self):
        cutoff = release_cutoff_from_pip_setting("2026-01-01", now=NOW)

        assert cutoff is not None
        assert cutoff.default == datetime(2026, 1, 1).astimezone()

    def test_p0d_unset_or_garbage_is_no_cutoff(self):
        assert release_cutoff_from_pip_setting("P0D", now=NOW) is None
        assert release_cutoff_from_pip_setting(None, now=NOW) is None
        assert release_cutoff_from_pip_setting("a week", now=NOW) is None


class TestPipReleaseCutoff:
    def test_reads_what_pip_config_list_resolves(self, tmp_path):
        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout=CONFIG_LIST)) as probe:
            cutoff = pip_release_cutoff(str(tmp_path), now=NOW)

        assert probe.call_args[0][0] == ["pip", "config", "list"]
        assert cutoff is not None and cutoff.default == NOW - timedelta(days=7)

    def test_no_pip_is_no_cutoff(self, tmp_path):
        with patch(PROBE, side_effect=FileNotFoundError("pip")):
            assert pip_release_cutoff(str(tmp_path), now=NOW) is None


def test_every_adapter_that_installs_with_pip_reports_the_cutoff(tmp_path, settings):
    answer = subprocess.CompletedProcess([], 0, stdout="global.uploaded-prior-to='P3D'\n")
    for adapter in (PackageManagerPythonPipClassic, PackageManagerPythonPep621, PackageManagerPythonPip):
        with patch(PROBE, return_value=answer):
            cutoff = adapter(str(tmp_path), settings).release_cutoff()

        assert cutoff is not None and cutoff.source == UPLOADED_PRIOR_TO_SOURCE, adapter
