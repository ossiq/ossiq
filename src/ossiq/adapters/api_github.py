"""
Implementation of SourceCodeApiClient for Github
"""

import logging

import requests

from ossiq.clients.client_github import (
    BatchClient,
    GithubBranchControlsBatchStrategy,
    GithubCommitsBatchStrategy,
    GithubGraphQLBatchStrategy,
    GithubReadmeBatchStrategy,
    GithubRepoBatchStrategy,
    fetch_rate_limit,
    repo_owner_name,
)
from ossiq.clients.common import make_session
from ossiq.settings import Settings

# from ossiq.clients.github import GithubSession
from ..domain.common import (
    RateLimitBudget,
    RepositoryProvider,
    SourceFetch,
    combine_statuses,
    merge_diagnostics,
)
from ..domain.provenance import SourceLevel
from ..domain.repository import Repository
from .api_interfaces import AbstractSourceCodeProviderApi

logger = logging.getLogger(__name__)


class SourceCodeProviderApiGithub(AbstractSourceCodeProviderApi):
    """
    Implementation of SourceCodeApiClient for Github
    """

    repository_provider: RepositoryProvider = RepositoryProvider.PROVIDER_GITHUB

    github_token: str | None
    session: requests.Session

    def __init__(self, settings: Settings):
        self.github_token = settings.github_token
        self.api_url = settings.github_api_url

        session = make_session(settings.http_pool_size)
        # Essential GitHub Headers
        session.headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})

        if self.github_token:
            session.headers["Authorization"] = f"Bearer {self.github_token}"

        self.session = session

    def __repr__(self):
        return "<SourceCodeProviderApiGithub instance>"

    def repositories_info_batch(self, repo_urls: list[str]) -> SourceFetch[dict[str, Repository]]:
        """
        Fetch GitHub repository metadata for a list of URLs in parallel.
        """
        client = BatchClient(GithubRepoBatchStrategy(self.session, self.api_url))
        result: dict[str, Repository] = {}
        for chunk_result in client.run_batch(repo_urls):
            for url, repo_data in chunk_result.items():
                # Parsed by the same function that built the request path, so the Repository can
                # never disagree with the URL that was actually fetched.
                try:
                    owner, name = repo_owner_name(url)
                except ValueError:
                    continue
                result[url] = Repository(
                    provider=RepositoryProvider.PROVIDER_GITHUB,
                    name=name,
                    owner=owner,
                    description=repo_data.get("description"),
                    html_url=f"https://github.com/{owner}/{name}",
                    license=(repo_data.get("license") or {}).get("spdx_id") or None,
                    archived=repo_data.get("archived"),
                    pushed_at=repo_data.get("pushed_at"),
                    topics=repo_data.get("topics") or [],
                    default_branch=repo_data.get("default_branch"),
                )
        return SourceFetch(result, client.last_summary.status, client.last_summary.diagnostics)

    def commits_batch(self, repo_urls: list[str], until: str | None = None) -> SourceFetch[dict[str, list[dict]]]:
        """
        Fetch the last 100 commits for a list of repo URLs in parallel.

        Feeds the gap-based stability estimator. `until` mirrors the scan's cutoff date, when set.
        """
        client = BatchClient(GithubCommitsBatchStrategy(self.session, until, self.api_url))
        result: dict[str, list[dict]] = {}
        for chunk_result in client.run_batch(repo_urls):
            for url, commits in chunk_result.items():
                if commits:
                    result[url] = commits
        return SourceFetch(result, client.last_summary.status, client.last_summary.diagnostics)

    def repository_activity_batch(self, repo_urls: list[str], since: str | None = None) -> SourceFetch[dict[str, dict]]:
        """Fetch issue / PR activity for a list of repo URLs via batched GraphQL.

        `since` is the ISO-8601 start of the engagement window. Issues and PRs are fetched in
        separate requests per repo, and paginated follow-ups arrive as separate chunk results, so
        per-URL issue and PR node lists are concatenated across chunks; `pinned_titles` is kept
        from whichever chunk carried it. A repo whose alias errored (renamed/deleted) is dropped.
        """
        client = BatchClient(GithubGraphQLBatchStrategy(self.session, since or "", self.api_url))
        stream_items = [(url, stream) for url in repo_urls for stream in ("issues", "pulls")]
        issues: dict[str, list] = {}
        pulls: dict[str, list] = {}
        pinned: dict[str, list[str]] = {}
        for chunk_result in client.run_batch(stream_items):
            for url, payload in chunk_result.items():
                if payload is None:
                    continue
                issues.setdefault(url, []).extend(payload.get("issues") or [])
                pulls.setdefault(url, []).extend(payload.get("pulls") or [])
                if payload.get("pinned_titles"):
                    pinned[url] = payload["pinned_titles"]
        return SourceFetch(
            {
                url: {"issues": issues.get(url, []), "pulls": pulls.get(url, []), "pinned_titles": pinned.get(url, [])}
                for url in issues.keys() | pulls.keys()
                if issues.get(url) or pulls.get(url)
            },
            client.last_summary.status,
            client.last_summary.diagnostics,
        )

    def readmes_batch(self, repo_urls: list[str]) -> SourceFetch[dict[str, str]]:
        """Fetch the top of each repo's README in parallel, for the deprecation-banner scan."""
        client = BatchClient(GithubReadmeBatchStrategy(self.session, self.api_url))
        result: dict[str, str] = {}
        for chunk_result in client.run_batch(repo_urls):
            for url, text in chunk_result.items():
                if text:
                    result[url] = text
        return SourceFetch(result, client.last_summary.status, client.last_summary.diagnostics)

    def branch_controls_batch(self, branches: dict[str, str]) -> SourceFetch[dict[str, SourceLevel]]:
        """Read how each repo protects its default branch, from classic protection and rulesets.

        Two requests per repo. A repo for which neither could be read is absent from the result, so
        an unreachable repo is never reported as an unprotected one.
        """
        items = list(branches.items())
        protection_client = BatchClient(GithubBranchControlsBatchStrategy(self.session, "protection", self.api_url))
        rules_client = BatchClient(GithubBranchControlsBatchStrategy(self.session, "rules", self.api_url))
        protection: dict[str, bool] = {}
        rules: dict[str, list[dict]] = {}
        for chunk_result in protection_client.run_batch(items):
            protection.update(chunk_result)
        for chunk_result in rules_client.run_batch(items):
            rules.update(chunk_result)

        levels: dict[str, SourceLevel] = {}
        for url in branches:
            level = self.source_level_from_controls(protection.get(url), rules.get(url))
            if level is not None:
                levels[url] = level
        summaries = (protection_client.last_summary, rules_client.last_summary)
        return SourceFetch(
            levels,
            combine_statuses(summary.status for summary in summaries),
            merge_diagnostics(summary.diagnostics for summary in summaries),
        )

    @staticmethod
    def source_level_from_controls(protection_enabled: bool | None, rules: list[dict] | None) -> SourceLevel | None:
        """Judge how well a default branch keeps its history from what GitHub says protects it.

        Args:
            protection_enabled: Whether classic branch protection is on; None when it could not be read.
            rules: The active ruleset rules for the branch, each with its `type` and `parameters`; None
                when they could not be read.

        Returns:
            `REVIEWED` when the history is protected and a pull request with an approval is required,
            `PROTECTED_HISTORY` when force-pushes and deletion are blocked, `VERSION_CONTROLLED` when the
            repository was readable but protects neither, and None when neither answer could be read.
        """
        # shortcut: classic protection's allow_force_pushes setting is admin-only, so classic protection
        # counts as blocking force-pushes (GitHub's default); read it with a token that can administer
        # the repository if this ever has to be exact.
        if protection_enabled is None and rules is None:
            return None
        types = {rule.get("type") for rule in rules or []}
        protected_history = {"deletion", "non_fast_forward"} <= types or bool(protection_enabled)
        reviewed = any(
            rule.get("type") == "pull_request"
            and ((rule.get("parameters") or {}).get("required_approving_review_count") or 0) >= 1
            for rule in rules or []
        )
        if protected_history and reviewed:
            return SourceLevel.REVIEWED
        return SourceLevel.PROTECTED_HISTORY if protected_history else SourceLevel.VERSION_CONTROLLED

    def rate_limit_budgets(self) -> tuple[RateLimitBudget, ...]:
        """What this token's GitHub quota looks like right now, before the scan spends any of it.

        Returns:
            One budget per metered resource, or an empty tuple when GitHub didn't answer - a
            pre-flight check that fails is one less thing to report, never a failed scan.
        """
        return fetch_rate_limit(self.session, api_url=self.api_url)
