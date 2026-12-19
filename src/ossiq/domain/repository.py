"""A package's source repository, and what changelog IQ says about it."""

from dataclasses import dataclass
from enum import StrEnum

from ossiq.domain.provenance import SourceLevel


class Repository:
    """Class for a Repository."""

    provider: str
    name: str
    owner: str
    description: str | None
    html_url: str | None
    license: str | None
    archived: bool | None
    pushed_at: str | None
    topics: list[str]
    default_branch: str | None

    def __init__(
        self,
        provider: str,
        name: str,
        owner: str,
        description: str | None,
        html_url: str | None,
        license: str | None = None,
        archived: bool | None = None,
        pushed_at: str | None = None,
        topics: list[str] | None = None,
        default_branch: str | None = None,
    ):
        self.provider = provider
        self.owner = owner
        self.name = name
        self.description = description
        self.html_url = html_url
        self.license = license
        # Abandonment signals, all free from the repository metadata call. archived is the
        # saturating case; pushed_at is the graded one; topics carry an explicit "deprecated"
        # marker when the maintainers set one.
        self.archived = archived
        self.pushed_at = pushed_at
        self.topics = topics or []
        # The branch whose protection says how well the history is kept; None when the host did not name one.
        self.default_branch = default_branch

    def __repr__(self):
        return f"""{self.provider} Repository(
  name='{self.name}'
  owner='{self.owner}'
  url='{self.html_url}'
)"""


class RepositoryStatus(StrEnum):
    """Whether changelog IQ could read a package's repository, spelled as its API spells it."""

    FOUND = "found"
    NO_REPOSITORY = "no_repository"
    UNSUPPORTED_HOST = "unsupported_host"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class PackageMeta:
    """changelog IQ's answer about one package's source repository."""

    status: RepositoryStatus
    url: str | None = None
    """The canonical repository URL, set for every status but `no_repository`."""

    repository: Repository | None = None
    """The repository's facts, only when the status is `found`."""

    source_level: SourceLevel | None = None
    """How the default branch keeps its history; None when the server could not tell."""
