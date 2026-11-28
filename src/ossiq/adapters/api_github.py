"""
Implementation of SourceCodeApiClient for Github
"""

import datetime
import itertools
import logging
import re
from collections.abc import Callable, Iterable

import requests

from ossiq.clients.batch import is_rate_limit_response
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
from ossiq.clients.common import get_user_agent
from ossiq.settings import Settings

# from ossiq.clients.github import GithubSession
from ..domain.common import (
    VERSION_DATA_SOURCE_GITHUB_RELEASES,
    VERSION_DATA_SOURCE_GITHUB_TAGS,
    RateLimitBudget,
    RepositoryProvider,
    SourceFetch,
    combine_statuses,
    merge_diagnostics,
)
from ..domain.exceptions import GithubRateLimitError
from ..domain.provenance import SourceLevel
from ..domain.repository import Repository
from ..domain.version import Commit, PackageVersion, RepositoryVersion, User, sort_versions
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

        session = requests.Session()
        # Essential GitHub Headers
        session.headers.update(
            {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": get_user_agent(),
            }
        )

        if self.github_token:
            session.headers["Authorization"] = f"Bearer {self.github_token}"

        self.session = session

    def __repr__(self):
        return "<SourceCodeProviderApiGithub instance>"

    def extract_next_url(self, link_header: str | None):
        """
        Parse header <https://api.github.com/repositories/47118129/tags?page=2>;
            rel="next" and extract URL
        """
        if link_header is None:
            return None

        match = re.search(r"<(.*?)>; rel=\"next\"", link_header)
        if match:
            return match.group(1)

        return None

    def make_github_api_request(self, url: str, timeout: int = 15) -> tuple[str | None, dict]:
        """
        Make a request to the GitHub API and properly handle pagination
        """
        response = self.session.get(url, timeout=timeout)

        # Basically let user know that we're done here with Github.
        # Plain 403s (org PAT restrictions, blocked repos) are not rate limits
        # and fall through to raise_for_status below.
        if response.status_code == 403 and is_rate_limit_response(response):
            remaining_rate_limit = response.headers.get("x-ratelimit-remaining", "N/A")

            try:
                reset_rate_limit_time = datetime.datetime.fromtimestamp(
                    int(response.headers.get("x-ratelimit-reset", "N/A"))
                ).isoformat()
            except (ValueError, TypeError):
                reset_rate_limit_time = "N/A"

            total_rate_limit = response.headers.get("x-ratelimit-limit", "N/A")

            raise GithubRateLimitError(
                remaining=remaining_rate_limit,
                total=total_rate_limit,
                reset_time=reset_rate_limit_time,
            )

        response.raise_for_status()

        return self.extract_next_url(response.headers.get("Link", None)), response.json()

    def paginate_github_api_request(self, url: str) -> Iterable[dict]:
        """
        Paginate responses from Github API
        """
        next_url = url

        while next_url:
            next_url, data = self.make_github_api_request(next_url)
            yield from data

    def load_releases(self, repository: Repository, versions_set: set[str]) -> Iterable[RepositoryVersion]:
        """
        Fetch releases from a GitHub repo that match the provided versions.
        """
        url = f"{self.api_url}/repos/{repository.owner}/{repository.name}/releases"

        n = 0
        # NOTE: we need to pull all the releases we're interested in and then break iteration
        for release in self.paginate_github_api_request(url):
            normalized_tag = release["tag_name"]
            if normalized_tag in versions_set:
                yield RepositoryVersion(
                    version_source_type=VERSION_DATA_SOURCE_GITHUB_RELEASES,
                    version=normalized_tag,
                    ref_name=release["tag_name"],
                    release_name=release["name"],
                    release_notes=release.get("body", None),
                    source_url=release["html_url"],
                    patch_url=None,
                    commits=None,
                    ref_previous=None,
                )
                n += 1

            if n == len(versions_set):
                break

    def load_commits_between_refs(
        self, repository: Repository, start_ref: str | None, end_ref: str | None
    ) -> tuple[str, list[Commit]] | tuple[None, None]:
        """
        Load commits between two git references (tags/commits) and its patch URL.

        NOTE: A potential optimization is to pull all commits between the oldest and
        newest versions in one API call, then associate them with tags client-side.
        This would reduce API calls but increase complexity.
        """

        if start_ref or not end_ref:
            return None, None

        compare_url = f"{self.api_url}/repos/{repository.owner}/{repository.name}/compare/{start_ref}...{end_ref}"

        _, compare_data = self.make_github_api_request(compare_url)

        commits_raw = compare_data.get("commits", [])
        commits = []

        for commit_data in commits_raw:
            commit = commit_data["commit"]
            author, committer = commit_data.get("author"), commit_data.get("committer")

            author_user = None
            if author and commit.get("author"):
                author_user = User(
                    id=author.get("id"),
                    username=author.get("login"),
                    profile_url=author.get("html_url"),
                    display_name=commit["author"].get("name"),
                    email=commit["author"].get("email"),
                )

            committer_user = None
            if committer and commit.get("committer"):
                committer_user = User(
                    id=committer.get("id"),
                    username=committer.get("login"),
                    profile_url=committer.get("html_url"),
                    display_name=commit["committer"].get("name"),
                    email=commit["committer"].get("email"),
                )

            commits.append(
                Commit(
                    sha=commit_data["sha"],
                    message=commit["message"],
                    author=author_user,
                    committer=committer_user,
                    authored_at=commit.get("author", {}).get("date"),
                    committed_at=commit.get("committer", {}).get("date"),
                )
            )

        return str(compare_data.get("patch_url")), commits

    def get_diff_for_version(self, repository: Repository, repository_version: RepositoryVersion) -> RepositoryVersion:
        """
        Pull commits associated with the given RepositoryVersion by
        comparing it to its previous ref.
        """

        patch_url, commits = self.load_commits_between_refs(
            repository,
            repository_version.ref_previous,
            repository_version.ref_name,
        )

        repository_version.patch_url = patch_url
        repository_version.commits = commits

        return repository_version

    def load_versions_from_tags(self, repository: Repository, versions_set: set[str]) -> Iterable[RepositoryVersion]:
        """
        Fetch tags from a GitHub repo and convert them to RepositoryVersion objects.
        """
        url = f"{self.api_url}/repos/{repository.owner}/{repository.name}/tags"

        n = 0
        for tag in self.paginate_github_api_request(url):
            version = tag["name"]
            if version in versions_set:
                source_url = f"{repository.html_url}/releases/tag/{tag['name']}"
                yield RepositoryVersion(
                    version_source_type=VERSION_DATA_SOURCE_GITHUB_TAGS,
                    version=version,
                    ref_name=tag["name"],
                    release_name=None,
                    source_url=source_url,
                    commits=None,
                    ref_previous=None,
                    release_notes=None,
                    patch_url=None,
                )
                n += 1
            if n == len(versions_set):
                break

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

    def repository_info(self, repository_url: str | None) -> Repository:
        """
        Extract GitHub repository info from a given github URL.
        """
        if repository_url is None:
            raise ValueError("Repository URL cannot be None")
        owner, repo_name = repo_owner_name(repository_url)

        # Fetch repository details to get the description
        repo_api_url = f"{self.api_url}/repos/{owner}/{repo_name}"
        _, repo_data = self.make_github_api_request(repo_api_url)

        return Repository(
            provider=RepositoryProvider.PROVIDER_GITHUB,
            name=repo_name,
            owner=owner,
            description=repo_data.get("description"),
            html_url=f"https://github.com/{owner}/{repo_name}",
        )

    def repository_versions(
        self,
        repository: Repository,
        package_versions: list[PackageVersion],
        comparator: Callable,
    ) -> Iterable[RepositoryVersion]:
        """
        Pull versions info available from the given repository. Github releases
        is the default way to get it, then fallback to tags.
        """
        versions_set = {pv.version for pv in package_versions}

        # 1. Try loading from releases first, as they contain more metadata.
        releases = list(self.load_releases(repository, versions_set))

        released_versions = releases

        # 2. If some versions were not found as releases, fall back to checking tags.
        # This handles cases where a version is tagged but not formally released.
        if len(releases) != len(versions_set):
            released_versions_set = {rv.version for rv in releases}
            missing_versions = versions_set - released_versions_set
            tags_as_versions = self.load_versions_from_tags(repository, missing_versions)
            released_versions = list(itertools.chain(releases, tags_as_versions))

        # 3. Sort all found versions semantically.
        versions = sort_versions(released_versions, comparator=comparator)
        if not versions:
            return

        # 4. The first (oldest) version is our baseline; yield it as is.
        yield versions[0]

        # 5. For all subsequent versions, calculate the commit difference from the previous one.
        for version_from, version_to in itertools.zip_longest(versions, versions[1:]):
            if not version_to:
                break

            version_to.ref_previous = version_from.ref_name

            version_to_with_diff = self.get_diff_for_version(repository, version_to)

            yield version_to_with_diff
