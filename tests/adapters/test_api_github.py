# pylint: disable=redefined-outer-name,unused-variable,protected-access,unused-argument
"""
Tests for SourceCodeProviderApiGithub in ossiq.adapters.api_github module.

This module tests the GitHub API adapter implementation, including:
- Session setup (with and without token)
- Batched repository activity and per-call fetch status
- Default-branch source levels
"""

from collections.abc import Mapping
from unittest.mock import Mock, patch

import pytest
import requests

from ossiq.adapters.api_github import SourceCodeProviderApiGithub
from ossiq.adapters.api_interfaces import AbstractSourceCodeProviderApi
from ossiq.clients.batch import BatchRunSummary
from ossiq.domain.common import (
    DataSourceStatus,
    RepositoryProvider,
    combine_statuses,
)
from ossiq.domain.provenance import SourceLevel
from ossiq.settings import Settings


@pytest.fixture
def github_api_with_token():
    """Fixture providing a GitHub API instance with authentication token."""
    return SourceCodeProviderApiGithub(settings=Settings(github_token="test_token_12345"))


@pytest.fixture
def github_api_without_token():
    """Fixture providing a GitHub API instance without authentication token."""
    return SourceCodeProviderApiGithub(settings=Settings(github_token=None))


class TestInitialization:
    """
    Test suite for SourceCodeProviderApiGithub initialization.

    Tests constructor behavior with and without GitHub token.
    """

    def test_initialization_with_token(self):
        """Test initialization with GitHub token."""
        api = SourceCodeProviderApiGithub(settings=Settings(github_token="my_token"))
        assert api.github_token == "my_token"
        assert api.repository_provider == RepositoryProvider.PROVIDER_GITHUB

    def test_initialization_without_token(self):
        """Test initialization without GitHub token."""
        api = SourceCodeProviderApiGithub(settings=Settings(github_token=None))
        assert api.github_token is None
        assert api.repository_provider == RepositoryProvider.PROVIDER_GITHUB

    def test_initialization_takes_a_bare_github_token_through_settings(self, monkeypatch):
        """GITHUB_TOKEN is resolved by Settings, so the adapter reads exactly one field."""
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_bare")

        api = SourceCodeProviderApiGithub(settings=Settings())

        assert api.github_token == "ghp_bare"
        assert api.session.headers["Authorization"] == "Bearer ghp_bare"

    def test_adapter_does_not_read_the_environment_itself(self, monkeypatch):
        """A token that Settings was built without stays absent, whatever the environment holds."""
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_bare")

        api = SourceCodeProviderApiGithub(settings=Settings(github_token=None))

        assert api.github_token is None
        assert "Authorization" not in api.session.headers

    def test_repr(self, github_api_with_token):
        """Test string representation."""
        assert repr(github_api_with_token) == "<SourceCodeProviderApiGithub instance>"

    def test_repository_provider_constant(self, github_api_with_token):
        """Test that repository_provider is correctly set."""
        assert github_api_with_token.repository_provider == RepositoryProvider.PROVIDER_GITHUB


class TestRepositoryActivityBatch:
    """repository_activity_batch merges paginated GraphQL follow-ups per URL and drops errored repos."""

    def test_accumulates_pages_and_drops_errored_repos(self, github_api_with_token, monkeypatch):
        url_ok = "https://github.com/org/ok"
        url_bad = "https://github.com/org/bad"

        class FakeBatchClient:
            def __init__(self, strategy):
                self.strategy = strategy
                self.last_summary = BatchRunSummary(chunks_ok=2)

            def run_batch(self, repo_urls):
                yield {
                    url_ok: {"issues": [{"n": 1}], "pulls": [], "pinned_titles": ["Notice: Deprecation"]},
                    url_bad: None,
                }
                yield {url_ok: {"issues": [{"n": 2}], "pulls": [{"p": 1}], "pinned_titles": []}}

        monkeypatch.setattr("ossiq.adapters.api_github.BatchClient", FakeBatchClient)
        fetch = github_api_with_token.repository_activity_batch([url_ok, url_bad], "2026-01-01T00:00:00Z")

        assert url_bad not in fetch.data
        assert fetch.data[url_ok]["issues"] == [{"n": 1}, {"n": 2}]
        assert fetch.data[url_ok]["pulls"] == [{"p": 1}]
        assert fetch.data[url_ok]["pinned_titles"] == ["Notice: Deprecation"]


class TestFetchStatus:
    """B4: a batch fetch must expose whether GitHub actually answered, not just what it returned -
    the report's own evidence ("host blocked" -> ✓ shown anyway). The status rides back with the
    payload rather than being left on the instance for the caller to go and read.
    """

    def test_host_unreachable_is_unreachable_not_ok(self, github_api_with_token):
        with (
            patch.object(github_api_with_token.session, "get", side_effect=requests.ConnectionError("blocked")),
            patch("ossiq.clients.batch.time.sleep"),
        ):
            fetch = github_api_with_token.repositories_info_batch(["https://github.com/org/repo"])

        assert fetch.data == {}
        assert fetch.status == DataSourceStatus.UNREACHABLE

    def test_quota_exhausted_is_rate_limited(self, github_api_with_token):
        resp = Mock(spec=requests.Response)
        resp.status_code = 429
        resp.headers = {"x-ratelimit-remaining": "0"}

        with patch.object(github_api_with_token.session, "get", return_value=resp):
            fetch = github_api_with_token.repositories_info_batch(["https://github.com/org/repo"])

        assert fetch.status == DataSourceStatus.RATE_LIMITED

    def test_successful_fetch_is_ok(self, github_api_with_token):
        resp = Mock(spec=requests.Response)
        resp.status_code = 200
        resp.json.return_value = {"description": "d", "license": None, "topics": []}
        resp.headers = {}

        with patch.object(github_api_with_token.session, "get", return_value=resp):
            fetch = github_api_with_token.repositories_info_batch(["https://github.com/org/repo"])

        assert "https://github.com/org/repo" in fetch.data
        assert fetch.status == DataSourceStatus.OK

    def test_each_call_reports_its_own_status_independently(self, github_api_with_token):
        """No shared accumulator on the instance: one call succeeding and the next failing are
        two separate facts. Combining them into the one 'repositories' step is the scan
        pipeline's job (prefetch_scan_data), where it is explicit.
        """
        ok_resp = Mock(spec=requests.Response)
        ok_resp.status_code = 200
        ok_resp.json.return_value = {"description": "d", "license": None, "topics": []}
        ok_resp.headers = {}

        with patch.object(github_api_with_token.session, "get", return_value=ok_resp):
            repos = github_api_with_token.repositories_info_batch(["https://github.com/org/repo"])
        assert repos.status == DataSourceStatus.OK

        with (
            patch.object(github_api_with_token.session, "get", side_effect=requests.ConnectionError("blocked")),
            patch("ossiq.clients.batch.time.sleep"),
        ):
            commits = github_api_with_token.commits_batch(["https://github.com/org/repo"])
        assert commits.status == DataSourceStatus.UNREACHABLE
        # Some data came through (the repo info), some didn't (the commits) - that combination
        # is exactly what "partial" means, not "unreachable" (which requires nothing came through
        # at all). combine_statuses is what the scan applies to reach that verdict.
        assert combine_statuses([repos.status, commits.status]) == DataSourceStatus.PARTIAL


class TestSourceLevelFromControls:
    """How GitHub's two answers about a default branch become a SLSA-style source level."""

    FULL_HISTORY = [{"type": "deletion"}, {"type": "non_fast_forward"}]
    REVIEW = {"type": "pull_request", "parameters": {"required_approving_review_count": 1}}

    def test_neither_answer_readable_is_unknown(self):
        assert SourceCodeProviderApiGithub.source_level_from_controls(None, None) is None

    def test_a_readable_repo_with_no_protection_is_only_version_controlled(self):
        assert SourceCodeProviderApiGithub.source_level_from_controls(False, []) == SourceLevel.VERSION_CONTROLLED

    def test_a_ruleset_blocking_force_pushes_and_deletion_protects_history(self):
        assert (
            SourceCodeProviderApiGithub.source_level_from_controls(False, self.FULL_HISTORY)
            == SourceLevel.PROTECTED_HISTORY
        )

    def test_half_of_that_is_not_enough(self):
        assert (
            SourceCodeProviderApiGithub.source_level_from_controls(False, [{"type": "deletion"}])
            == SourceLevel.VERSION_CONTROLLED
        )
        assert (
            SourceCodeProviderApiGithub.source_level_from_controls(False, [{"type": "non_fast_forward"}])
            == SourceLevel.VERSION_CONTROLLED
        )

    def test_a_ruleset_that_only_wants_status_checks_protects_nothing(self):
        assert (
            SourceCodeProviderApiGithub.source_level_from_controls(False, [{"type": "required_status_checks"}])
            == SourceLevel.VERSION_CONTROLLED
        )

    def test_classic_protection_counts_as_protected_history(self):
        assert SourceCodeProviderApiGithub.source_level_from_controls(True, []) == SourceLevel.PROTECTED_HISTORY

    def test_classic_protection_alone_when_the_rules_could_not_be_read(self):
        assert SourceCodeProviderApiGithub.source_level_from_controls(True, None) == SourceLevel.PROTECTED_HISTORY

    def test_protected_history_plus_a_required_approval_is_reviewed(self):
        assert (
            SourceCodeProviderApiGithub.source_level_from_controls(False, [*self.FULL_HISTORY, self.REVIEW])
            == SourceLevel.REVIEWED
        )

    def test_a_required_approval_without_protected_history_is_not_reviewed(self):
        assert (
            SourceCodeProviderApiGithub.source_level_from_controls(False, [self.REVIEW])
            == SourceLevel.VERSION_CONTROLLED
        )

    def test_a_pull_request_rule_asking_for_no_approvals_does_not_count(self):
        rule = {"type": "pull_request", "parameters": {"required_approving_review_count": 0}}

        assert SourceCodeProviderApiGithub.source_level_from_controls(True, [rule]) == SourceLevel.PROTECTED_HISTORY

    def test_a_pull_request_rule_with_no_parameters_does_not_count(self):
        assert (
            SourceCodeProviderApiGithub.source_level_from_controls(True, [{"type": "pull_request"}])
            == SourceLevel.PROTECTED_HISTORY
        )


class TestBranchControlsBatch:
    URL = "https://github.com/pallets/flask"

    @staticmethod
    def respond(by_suffix: Mapping[str, object]):
        """A fake session.get answering by the endpoint asked for; a missing suffix is a 404."""

        def get(url, **kwargs):
            resp = Mock(spec=requests.Response)
            resp.headers = {}
            for suffix, body in by_suffix.items():
                if url.endswith(suffix):
                    resp.status_code = 200
                    resp.json.return_value = body
                    return resp
            resp.status_code = 404
            return resp

        return get

    def test_both_answers_are_combined_into_one_level(self, github_api_with_token):
        answers = {
            "/rules/branches/main": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
            ],
            "/branches/main": {"protected": True, "protection": {"enabled": False}},
        }

        with patch.object(github_api_with_token.session, "get", side_effect=self.respond(answers)):
            fetch = github_api_with_token.branch_controls_batch({self.URL: "main"})

        assert fetch.data == {self.URL: SourceLevel.REVIEWED}
        assert fetch.status == DataSourceStatus.OK

    def test_a_repo_whose_requests_all_failed_is_unknown_not_unprotected(self, github_api_with_token):
        with patch.object(github_api_with_token.session, "get", side_effect=self.respond({})):
            fetch = github_api_with_token.branch_controls_batch({self.URL: "main"})

        assert fetch.data == {}

    def test_one_readable_answer_is_enough_to_judge(self, github_api_with_token):
        answers = {"/branches/main": {"protection": {"enabled": True}}}

        with patch.object(github_api_with_token.session, "get", side_effect=self.respond(answers)):
            fetch = github_api_with_token.branch_controls_batch({self.URL: "main"})

        assert fetch.data == {self.URL: SourceLevel.PROTECTED_HISTORY}

    def test_an_unreachable_host_is_reported_as_such(self, github_api_with_token):
        with (
            patch.object(github_api_with_token.session, "get", side_effect=requests.ConnectionError("blocked")),
            patch("ossiq.clients.batch.time.sleep"),
        ):
            fetch = github_api_with_token.branch_controls_batch({self.URL: "main"})

        assert fetch.data == {}
        assert fetch.status == DataSourceStatus.UNREACHABLE

    def test_each_repo_gets_its_own_level(self, github_api_with_token):
        other = "https://github.com/psf/requests"

        def get(url, **kwargs):
            resp = Mock(spec=requests.Response)
            resp.headers = {}
            resp.status_code = 200
            if "psf/requests" in url:
                resp.json.return_value = [] if "/rules/" in url else {"protection": {"enabled": True}}
            else:
                resp.json.return_value = [] if "/rules/" in url else {"protection": {"enabled": False}}
            return resp

        with patch.object(github_api_with_token.session, "get", side_effect=get):
            fetch = github_api_with_token.branch_controls_batch({self.URL: "main", other: "main"})

        assert fetch.data == {self.URL: SourceLevel.VERSION_CONTROLLED, other: SourceLevel.PROTECTED_HISTORY}

    def test_a_provider_that_cannot_say_reports_nothing(self):
        # The default method never touches the instance, so it can be called on the interface itself.
        fetch = AbstractSourceCodeProviderApi.branch_controls_batch(Mock(), {self.URL: "main"})

        assert fetch.data == {}
