"""Client for changelog IQ (https://changelogiq.dev): changelogs, maintenance verdicts, repository facts and
look-alike names.

A changelog is UCS v1 markdown (https://changelogiq.dev/ucs). Most answers are prepared on first request: a
single-package endpoint answers `429` with `Retry-After` until then, a bulk one marks the item `pending`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from urllib.parse import quote, urlencode

import requests

from ossiq.clients.batch import BatchClient, BatchStrategy, BatchStrategySettings, ChunkResult, retry_delay
from ossiq.clients.common import get_user_agent
from ossiq.domain.changelog import ChangelogItem, ChangelogStatus, MigrationGuide, RangeChangelog
from ossiq.domain.diagnostics import DataSourceStatus, DegradeReason, FetchDiagnostics, SourceFetch

API_URL = "https://api.changelogiq.dev"
WEB_URL = "https://changelogiq.dev"
REQUEST_TIMEOUT = 30.0
# Generating a long range takes a while the first time. shortcut: a fixed 15-minute budget, no setting;
# add one if anyone's range genuinely takes longer.
WAIT_BUDGET_SECONDS = 900.0
# A maintenance verdict is measured on first ask too, but a scan waits for dozens at once, so the budget is
# shared across them. shortcut: fixed 3 minutes, no setting; add one if cold scans of big projects run out.
MAINTENANCE_WAIT_BUDGET_SECONDS = 180.0
# "Still in progress, retry later": 429 is the current answer; earlier deploys sent 202.
PENDING_STATUSES = (202, 429)
META_BULK_LIMIT = 500
"""Names one `bulk/packages/meta` request may carry; the API refuses a longer list."""

BREAKING_PREFIX = "**Breaking:** "
FRONT_MATTER_KEY = re.compile(r"^(\w+): (.*)$")
VERSION_HEADING = re.compile(r"^## \[(.+?)\] - (\S+)( \[YANKED\])?$")
CATEGORY = re.compile(r"^### (\w+)$")
GUIDE = re.compile(r"^- (.+?): \[(.+)\]\((.+)\)$")
REFERENCES = re.compile(r" \((\[#\d+\]\(https?://[^)\s]+\)(?:, \[#\d+\]\(https?://[^)\s]+\))*)\)$")
REFERENCE_URL = re.compile(r"\]\((https?://[^)\s]+)\)")
# Escapes first, so an escaped backtick is not taken for the start of a code span, which is verbatim.
INERT_TEXT = re.compile(r"(?P<escaped>\\[!-/:-@\[-`{-~])|(?P<code>`[^`]*`)|(?P<lt>&lt;)")


def plain_text(text: str) -> str:
    """Undo the escaping UCS puts on text to make it inert, outside code spans."""

    def restore(match: re.Match[str]) -> str:
        if match["escaped"]:
            return match["escaped"][1]
        if match["lt"]:
            return "<"
        return match["code"]

    return INERT_TEXT.sub(restore, text)


def api_url(ecosystem: str, package: str, from_version: str, to_version: str, base_url: str = API_URL) -> str:
    query = urlencode({"from": from_version, "to": to_version})
    return f"{base_url}/v1/{ecosystem}/packages/{quote(package, safe='')}/changelog?{query}"


def web_url(ecosystem: str, package: str, from_version: str, to_version: str) -> str:
    """The changelogiq.dev page where a person reads the same range."""
    query = urlencode({"ecosystem": ecosystem, "package": package, "from": from_version, "to": to_version})
    return f"{WEB_URL}/?{query}"


def parse_front_matter(lines: list[str]) -> tuple[dict[str, object], int]:
    """The `---` block's keys, and the index of the first line after it. Values are JSON."""
    if not lines or lines[0] != "---":
        return {}, 0
    try:
        end = lines.index("---", 1)
    except ValueError:
        end = len(lines)
    front: dict[str, object] = {}
    for line in lines[1:end]:
        if match := FRONT_MATTER_KEY.match(line):
            try:
                front[match.group(1)] = json.loads(match.group(2))
            except json.JSONDecodeError:
                continue
    return front, end + 1


def parse_item(line: str, version: str, category: str) -> ChangelogItem:
    """One `- ` line of a changelog section: the breaking prefix, the text and the trailing references."""
    body = line.removeprefix("- ")
    breaking = body.startswith(BREAKING_PREFIX)
    body = body.removeprefix(BREAKING_PREFIX)
    references: tuple[str, ...] = ()
    if refs := REFERENCES.search(body):
        references = tuple(REFERENCE_URL.findall(refs.group(1)))
        body = body[: refs.start()]
    return ChangelogItem(version, category, plain_text(body), breaking, references)


def parse_ucs(text: str, source_url: str, page_url: str) -> RangeChangelog:
    """Read a UCS v1 document. Unknown front-matter keys are ignored, as the format requires."""
    lines = text.splitlines()
    front, start = parse_front_matter(lines)

    guides: list[MigrationGuide] = []
    items: list[ChangelogItem] = []
    section, version, category = "", "", ""
    for line in lines[start:]:
        if line == "# Migration guides":
            section = "guides"
        elif line == "# Changelog":
            section = "changelog"
        elif section == "guides" and (match := GUIDE.match(line)):
            guides.append(MigrationGuide(match.group(1), plain_text(match.group(2)), match.group(3)))
        elif section == "changelog":
            if match := VERSION_HEADING.match(line):
                version, category = match.group(1), ""
            elif match := CATEGORY.match(line):
                category = match.group(1)
            elif category and line.startswith("- "):
                items.append(parse_item(line, version, category))

    cves = front.get("cve_references")
    risk = front.get("risk_level")
    return RangeChangelog(
        status=ChangelogStatus.OK,
        source_url=source_url,
        web_url=page_url,
        risk_level=risk if isinstance(risk, str) else None,
        breaking_change=front.get("breaking_change") is True,
        security_fix=front.get("security_fix") is True,
        cve_references=tuple(str(cve) for cve in cves) if isinstance(cves, list) else (),
        items=tuple(items),
        guides=tuple(guides),
        markdown=text,
    )


class RangeChangelogBatchStrategy(BatchStrategy):
    """GET one range changelog as UCS markdown.

    The answer is the response itself: whether it is the changelog, still generating or too wide a
    range is in its status code, which `fetch_range_changelog` reads.
    """

    def __init__(
        self,
        session: requests.Session,
        on_wait: Callable[[str], None] | None = None,
        budget: float = WAIT_BUDGET_SECONDS,
    ):
        self.session = session
        self.on_wait = on_wait
        self.budget = budget

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(
            chunk_size=1,
            max_retries=3,
            max_workers=1,
            request_timeout=REQUEST_TIMEOUT,
            decoded_statuses=(422, 429),
            wait_budget=self.budget,
        )

    def retry_after(self, resp: requests.Response) -> float | None:
        if resp.status_code not in PENDING_STATUSES:
            return None
        if self.on_wait is not None and (text := resp.text.strip()):
            self.on_wait(text)  # one worker only, so the progress text is never interleaved
        return retry_delay(resp)

    def prepare_item(self, item: str) -> str:
        return item

    def perform_request(self, chunk: list[str]) -> requests.Response:
        return self.session.get(
            chunk[0],
            headers={"Accept": "text/markdown", "User-Agent": get_user_agent()},
            timeout=self.config.request_timeout,
        )

    def decode_response(self, resp: requests.Response) -> requests.Response:
        return resp

    def process_response(self, source_items: list[str], response: ChunkResult) -> requests.Response:  # noqa: ARG002
        return response.data[0]


def fetch_range_changelog(
    session: requests.Session,
    ecosystem: str,
    package: str,
    from_version: str,
    to_version: str,
    *,
    base_url: str = API_URL,
    on_wait: Callable[[str], None] | None = None,
    budget: float = WAIT_BUDGET_SECONDS,
) -> RangeChangelog:
    """Fetch the changelog of the versions after *from_version* up to *to_version*.

    Waits while the API generates it. Every failure comes back as a status on the result: a
    changelog that cannot be had must not stop an upgrade, only be shown as missing.

    Args:
        session: The HTTP session to use.
        ecosystem: "npm" or "pypi".
        package: The registry name.
        from_version: The installed version, which the range starts after.
        to_version: The target version.
        base_url: The API root; replaced in tests.
        on_wait: Receives the API's progress text each time it asks for a retry.
        budget: Seconds to wait for generation before giving up as PENDING.

    Returns:
        The changelog, or a result whose status says why there is none.
    """
    source_url = api_url(ecosystem, package, from_version, to_version, base_url)
    page_url = web_url(ecosystem, package, from_version, to_version)

    def missing(status: ChangelogStatus, detail: str) -> RangeChangelog:
        return RangeChangelog(status=status, source_url=source_url, web_url=page_url, detail=detail)

    client = BatchClient(RangeChangelogBatchStrategy(session, on_wait, budget))
    answers = list(client.run_batch([source_url]))
    if not answers:
        failures = client.last_summary.failures
        reason = failures[0][0] if failures else DegradeReason.UNKNOWN
        if reason is DegradeReason.NOT_FOUND:
            return missing(ChangelogStatus.NOT_FOUND, "changelog IQ does not know this package or version")
        return missing(ChangelogStatus.UNAVAILABLE, f"changelog IQ could not answer: {reason}")
    response = answers[0]
    if response.status_code == 200:
        return parse_ucs(response.text, source_url, page_url)
    text = response.text.strip()
    if response.status_code in PENDING_STATUSES:  # still generating when the budget ended
        return missing(ChangelogStatus.PENDING, text or "still generating")
    if response.status_code == 422:
        return missing(ChangelogStatus.RANGE_TOO_WIDE, text or "range not accepted")
    return missing(ChangelogStatus.UNAVAILABLE, f"changelog IQ answered {response.status_code}")


def package_url(ecosystem: str, package: str, resource: str, base_url: str = API_URL) -> str:
    return f"{base_url}/v1/{ecosystem}/packages/{quote(package, safe='')}/{resource}"


class PackageBatchStrategy(BatchStrategy):
    """GET one JSON resource of each package (`maintenance`, `similar`), one package per request.

    A package that has an answer returns its JSON object; one still being prepared answers `429` and is
    set aside until its `Retry-After` is due, so the others are not held up.
    """

    def __init__(
        self,
        session: requests.Session,
        ecosystem: str,
        resource: str,
        base_url: str = API_URL,
        budget: float = MAINTENANCE_WAIT_BUDGET_SECONDS,
    ):
        self.session = session
        self.ecosystem = ecosystem
        self.resource = resource
        self.base_url = base_url
        self.budget = budget

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(
            chunk_size=1,
            max_retries=3,
            max_workers=8,
            request_timeout=REQUEST_TIMEOUT,
            decoded_statuses=(429,),
            wait_budget=self.budget,
        )

    def retry_after(self, resp: requests.Response) -> float | None:
        return retry_delay(resp) if resp.status_code in PENDING_STATUSES else None

    def prepare_item(self, item: str) -> str:
        return item

    def perform_request(self, chunk: list[str]) -> requests.Response:
        return self.session.get(
            package_url(self.ecosystem, chunk[0], self.resource, self.base_url),
            headers={"Accept": "application/json", "User-Agent": get_user_agent()},
            timeout=self.config.request_timeout,
        )

    def decode_response(self, resp: requests.Response) -> dict:
        if resp.status_code in PENDING_STATUSES:  # still being prepared when the budget ended
            raise ValueError(f"{self.resource} is still being prepared")
        payload = resp.json()
        if not isinstance(payload, dict):
            raise ValueError(f"{self.resource} is not a JSON object")
        return payload

    def process_response(self, source_items: list[str], response: ChunkResult) -> dict[str, dict]:
        return {source_items[0]: response.data[0]}


def fetch_package_batch(
    session: requests.Session,
    ecosystem: str,
    resource: str,
    names: Iterable[str],
    *,
    base_url: str = API_URL,
    budget: float = MAINTENANCE_WAIT_BUDGET_SECONDS,
) -> SourceFetch[dict[str, dict]]:
    """Fetch one changelog IQ resource of each package: its weekly `maintenance` verdict, or the popular
    packages it looks `similar` to.

    One request per name, never a bulk endpoint, which refuses the whole batch over one invalid name. A
    package still being prepared is asked again when its `Retry-After` is due, until the shared budget runs
    out; one whose estimate ends past the budget is given up on at once.

    Args:
        session: The HTTP session to use.
        ecosystem: "npm" or "pypi".
        resource: The last segment of the package's URL, `maintenance` or `similar`.
        names: Registry names; repeats are asked once.
        base_url: The API root; replaced in tests.
        budget: Seconds to wait, shared by all names, before the ones still pending are given up on.

    Returns:
        The raw JSON of each name that was answered, keyed by name. The status is OK when every name
        was, PARTIAL when some were, UNREACHABLE when none were; the diagnostics count why the rest were not.
    """
    client = BatchClient(PackageBatchStrategy(session, ecosystem, resource, base_url, budget))
    found: dict[str, dict] = {}
    for answers in client.run_batch(dict.fromkeys(names)):
        found.update(answers)
    return SourceFetch(found, client.last_summary.status, client.last_summary.diagnostics)


class MetaBatchStrategy(BatchStrategy):
    """POST names to `bulk/packages/meta`, which answers each on its own: one bad name costs only itself.

    While any item is `pending` the request is made again after the shortest `retry_after`, until the wait
    budget ends; the last answer is then read as it is.
    """

    # shortcut: a re-ask repeats the answered names of its chunk too; ask for the pending ones only if a
    # cold scan of a big project moves too many bytes.

    def __init__(
        self,
        session: requests.Session,
        ecosystem: str,
        base_url: str = API_URL,
        budget: float = MAINTENANCE_WAIT_BUDGET_SECONDS,
    ):
        self.session = session
        self.ecosystem = ecosystem
        self.base_url = base_url
        self.budget = budget

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(
            chunk_size=META_BULK_LIMIT,
            max_retries=3,
            max_workers=4,
            request_timeout=REQUEST_TIMEOUT,
            wait_budget=self.budget,
        )

    def retry_after(self, resp: requests.Response) -> float | None:
        if resp.status_code != 200:
            return None
        try:
            delays = [
                float(item.get("retry_after") or 1)
                for item in resp.json()["results"].values()
                if item.get("status") == "pending"
            ]
        except (ValueError, KeyError, TypeError, AttributeError):
            return None  # decode_response reports the unreadable body
        return min(delays, default=None)

    def prepare_item(self, item: str) -> str:
        return item

    def perform_request(self, chunk: list[str]) -> requests.Response:
        return self.session.post(
            f"{self.base_url}/v1/{self.ecosystem}/bulk/packages/meta",
            json={"packages": chunk},
            headers={"Accept": "application/json", "User-Agent": get_user_agent()},
            timeout=self.config.request_timeout,
        )

    def decode_response(self, resp: requests.Response) -> dict:
        payload = resp.json()
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, dict):
            raise ValueError("the bulk meta answer has no results")
        return results

    def process_response(self, source_items: list[str], response: ChunkResult) -> dict[str, dict]:
        results = response.data[0]
        return {
            name: item
            for name in source_items
            if isinstance(item := results.get(name), dict) and item.get("status") != "pending"
        }


def fetch_meta_batch(
    session: requests.Session,
    ecosystem: str,
    names: Iterable[str],
    *,
    base_url: str = API_URL,
    budget: float = MAINTENANCE_WAIT_BUDGET_SECONDS,
) -> SourceFetch[dict[str, dict]]:
    """Fetch the repository facts of many packages, `META_BULK_LIMIT` to a request.

    Args:
        session: The HTTP session to use.
        ecosystem: "npm" or "pypi".
        names: Registry names; repeats are asked once.
        base_url: The API root; replaced in tests.
        budget: Seconds to wait on pending names before they are given up on.

    Returns:
        The raw item (`status`, and `meta` when it is `ok`) of each name that was answered. The status is
        OK when every name was, PARTIAL when some were, UNREACHABLE when none were.
    """
    wanted = list(dict.fromkeys(names))
    client = BatchClient(MetaBatchStrategy(session, ecosystem, base_url, budget))
    found: dict[str, dict] = {}
    for answers in client.run_batch(wanted):
        found.update(answers)

    diagnostics = client.last_summary.diagnostics
    # A request that succeeded can still leave names unanswered: the ones pending when the budget ended.
    unanswered = len(wanted) - len(found) - len(client.last_summary.failed_items)
    if unanswered:
        diagnostics = diagnostics.merge(FetchDiagnostics(failures=((DegradeReason.EMPTY_RESPONSE, unanswered),)))
    if len(found) == len(wanted):
        status = DataSourceStatus.OK
    else:
        status = DataSourceStatus.PARTIAL if found else DataSourceStatus.UNREACHABLE
    return SourceFetch(found, status, diagnostics)
