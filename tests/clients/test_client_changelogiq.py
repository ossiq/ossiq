"""changelog IQ client: the UCS v1 parser against a real response and the spec's example, and the wait loop."""

from __future__ import annotations

from pathlib import Path

import pytest
import requests
from pytest_httpserver import HTTPServer

from ossiq.clients.client_changelogiq import (
    API_URL,
    api_url,
    fetch_meta_batch,
    fetch_package_batch,
    fetch_range_changelog,
    package_url,
    parse_ucs,
    plain_text,
    web_url,
)
from ossiq.domain.changelog import ChangelogStatus
from ossiq.domain.diagnostics import DataSourceStatus, DegradeReason

FIXTURES = Path(__file__).parent / "fixtures"
PATH = "/v1/npm/packages/zod/changelog"

# The example from https://changelogiq.dev/ucs, which the API's own tests render with production code.
UCS_EXAMPLE = """---
package: "example"
ecosystem: "npm"
from_version: "1.5.0"
to_version: "2.0.0"
release_date: "2024-02-01"
risk_level: "HIGH"
breaking_change: true
security_fix: true
cve_references: ["CVE-2024-12345"]
future_key: {"ignored": true}
---

# Migration guides

- 1.6.0: [Upgrading to 1.6](https://example.com/upgrade-1.6)

# Changelog

## [2.0.0] - 2024-02-01 [YANKED]

_Drops the legacy loader and fixes a parser vulnerability._

### Added

- Add a `strict` option ([#50](https://github.com/o/r/issues/50), [#52](https://github.com/o/r/issues/52))

### Removed

- **Breaking:** Remove the Python 3.8 shim ([#47](https://github.com/o/r/issues/47))
- Remove `load_legacy()`

### Security

- Fix a parser denial of service (CVE-2024-12345)

## [1.6.0] - 2024-01-10

_Deprecates the legacy loader._

### Deprecated

- Deprecate `load_legacy()`, use `load()` instead ([#41](https://github.com/o/r/issues/41))

[2.0.0]: https://github.com/o/r/compare/v1.6.0...v2.0.0
[1.6.0]: https://github.com/o/r/compare/v1.5.0...v1.6.0
"""


@pytest.fixture(autouse=True)
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Every sleep BatchClient would do, recorded: backoff after a 5xx or a refused connection, and pending waits."""
    slept: list[float] = []
    monkeypatch.setattr("ossiq.clients.batch.time.sleep", slept.append)
    return slept


def fetch(httpserver: HTTPServer, **kwargs):
    return fetch_range_changelog(
        requests.Session(),
        "npm",
        "zod",
        "3.21.0",
        "3.23.8",
        base_url=httpserver.url_for("").rstrip("/"),
        **kwargs,
    )


def test_the_front_matter_becomes_the_summary_and_unknown_keys_are_ignored() -> None:
    changelog = parse_ucs(UCS_EXAMPLE, "api", "web")

    assert changelog.status is ChangelogStatus.OK
    assert (changelog.risk_level, changelog.breaking_change, changelog.security_fix) == ("HIGH", True, True)
    assert changelog.cve_references == ("CVE-2024-12345",)


def test_a_breaking_item_loses_its_prefix_and_keeps_its_version_and_references() -> None:
    (breaking,) = parse_ucs(UCS_EXAMPLE, "api", "web").breaking_items

    assert (breaking.version, breaking.category) == ("2.0.0", "Removed")
    assert breaking.text == "Remove the Python 3.8 shim"
    assert breaking.references == ("https://github.com/o/r/issues/47",)


def test_code_spans_and_item_text_survive_and_every_item_is_read() -> None:
    items = parse_ucs(UCS_EXAMPLE, "api", "web").items

    assert [(i.version, i.category) for i in items] == [
        ("2.0.0", "Added"),
        ("2.0.0", "Removed"),
        ("2.0.0", "Removed"),
        ("2.0.0", "Security"),
        ("1.6.0", "Deprecated"),
    ]
    assert items[2].text == "Remove `load_legacy()`"
    assert items[0].references == ("https://github.com/o/r/issues/50", "https://github.com/o/r/issues/52")


def test_migration_guides_are_read_with_their_version() -> None:
    (guide,) = parse_ucs(UCS_EXAMPLE, "api", "web").guides

    assert (guide.version, guide.title, guide.url) == ("1.6.0", "Upgrading to 1.6", "https://example.com/upgrade-1.6")


def test_a_real_response_is_read_whole() -> None:
    text = (FIXTURES / "changelogiq_zod_3.21.0_3.23.8.md").read_text()

    changelog = parse_ucs(text, "api", "web")

    assert changelog.risk_level == "HIGH"
    assert {i.version for i in changelog.items} >= {"3.21.1", "3.22.0", "3.23.0", "3.23.8"}
    assert any(i.breaking and i.version == "3.23.0" for i in changelog.items)
    assert [g.version for g in changelog.guides] == ["3.22.1", "3.23.0"]
    assert changelog.markdown == text


def test_inert_text_is_restored_outside_code_spans_only() -> None:
    assert plain_text(r"a &lt;b&gt; \[x\]\(y\) `&lt;keep\.`") == r"a <b&gt; [x](y) `&lt;keep\.`"


def test_the_urls_name_the_range_and_encode_a_scoped_package() -> None:
    api = api_url("npm", "@types/node", "20.0.0", "22.1.0")
    web = web_url("npm", "@types/node", "20.0.0", "22.1.0")

    assert api == "https://api.changelogiq.dev/v1/npm/packages/%40types%2Fnode/changelog?from=20.0.0&to=22.1.0"
    assert web == "https://changelogiq.dev/?ecosystem=npm&package=%40types%2Fnode&from=20.0.0&to=22.1.0"


def test_a_ready_changelog_is_fetched_with_the_range(httpserver: HTTPServer, waits: list[float]) -> None:
    httpserver.expect_request(PATH, query_string={"from": "3.21.0", "to": "3.23.8"}).respond_with_data(
        UCS_EXAMPLE, content_type="text/markdown"
    )

    result = fetch(httpserver)

    assert result.status is ChangelogStatus.OK and waits == []


@pytest.mark.parametrize("status", [202, 429])
def test_an_in_progress_answer_is_waited_out_and_its_progress_text_reported(
    httpserver: HTTPServer, waits: list[float], caplog: pytest.LogCaptureFixture, status: int
) -> None:
    httpserver.expect_ordered_request(PATH).respond_with_data(
        "Generating 3 of 8 versions of zod. Retry in 2 s.", status=status, headers={"Retry-After": "2"}
    )
    httpserver.expect_ordered_request(PATH).respond_with_data(UCS_EXAMPLE, content_type="text/markdown")
    seen: list[str] = []

    result = fetch(httpserver, on_wait=seen.append)

    assert result.status is ChangelogStatus.OK
    assert waits == pytest.approx([2.0], abs=0.5)
    assert seen == ["Generating 3 of 8 versions of zod. Retry in 2 s."]
    assert "Pausing all threads" not in caplog.text


@pytest.mark.parametrize("status", [202, 429])
def test_a_changelog_still_generating_when_the_budget_ends_is_pending(
    httpserver: HTTPServer, caplog: pytest.LogCaptureFixture, status: int
) -> None:
    httpserver.expect_request(PATH).respond_with_data("Generating.", status=status, headers={"Retry-After": "30"})

    result = fetch(httpserver, budget=10.0)

    assert result.status is ChangelogStatus.PENDING
    assert "Pausing all threads" not in caplog.text


@pytest.mark.parametrize(
    ("code", "status"),
    [(404, ChangelogStatus.NOT_FOUND), (422, ChangelogStatus.RANGE_TOO_WIDE), (500, ChangelogStatus.UNAVAILABLE)],
)
def test_an_error_is_a_status_not_an_exception(httpserver: HTTPServer, code: int, status: ChangelogStatus) -> None:
    httpserver.expect_request(PATH).respond_with_data("nope", status=code)

    result = fetch(httpserver)

    assert result.status is status
    assert result.web_url.startswith("https://changelogiq.dev/")


def test_an_unreachable_host_is_unavailable() -> None:
    result = fetch_range_changelog(requests.Session(), "npm", "zod", "1.0.0", "2.0.0", base_url="http://127.0.0.1:1")

    assert result.status is ChangelogStatus.UNAVAILABLE


def maintenance_path(name: str) -> str:
    return f"/v1/npm/packages/{name}/maintenance"


def fetch_maintenance(httpserver: HTTPServer, names: list[str], **kwargs):
    return fetch_package_batch(
        requests.Session(), "npm", "maintenance", names, base_url=httpserver.url_for("").rstrip("/"), **kwargs
    )


def test_a_scoped_name_is_percent_encoded_in_the_package_url() -> None:
    scoped = f"{API_URL}/v1/npm/packages/%40types%2Fnode"

    assert package_url("npm", "@types/node", "maintenance") == f"{scoped}/maintenance"
    assert package_url("npm", "@types/node", "similar") == f"{scoped}/similar"


def test_a_similarity_answer_comes_back_as_its_raw_json_and_a_rejected_name_is_counted(httpserver: HTTPServer) -> None:
    answer = {"verdict": "similar", "matches": [{"package": "react"}]}
    httpserver.expect_request("/v1/npm/packages/reakt/similar").respond_with_json(answer)
    httpserver.expect_request("/v1/npm/packages/bad/similar").respond_with_data("invalid", status=422)

    result = fetch_package_batch(
        requests.Session(), "npm", "similar", ["reakt", "reakt", "bad"], base_url=httpserver.url_for("").rstrip("/")
    )

    assert result.status is DataSourceStatus.PARTIAL
    assert result.data == {"reakt": answer}
    assert dict(result.diagnostics.failures) == {DegradeReason.REJECTED: 1}
    assert len(httpserver.log) == 2  # a repeated name is asked once


def test_a_measured_package_comes_back_as_its_raw_json(httpserver: HTTPServer, waits: list[float]) -> None:
    httpserver.expect_request(maintenance_path("zod")).respond_with_json({"package": "zod", "maintenance": None})

    result = fetch_maintenance(httpserver, ["zod", "zod"])

    assert result.status is DataSourceStatus.OK
    assert result.data == {"zod": {"package": "zod", "maintenance": None}}
    assert waits == []
    assert len(httpserver.log) == 1  # a repeated name is asked once


@pytest.mark.parametrize("status", [202, 429])
def test_a_package_still_being_measured_is_asked_again_after_its_retry_after(
    httpserver: HTTPServer, waits: list[float], caplog: pytest.LogCaptureFixture, status: int
) -> None:
    httpserver.expect_ordered_request(maintenance_path("zod")).respond_with_data(
        "Measuring zod. Retry in 2 s.", status=status, headers={"Retry-After": "2"}
    )
    httpserver.expect_ordered_request(maintenance_path("zod")).respond_with_json({"package": "zod"})

    result = fetch_maintenance(httpserver, ["zod"])

    assert result.status is DataSourceStatus.OK
    assert result.data == {"zod": {"package": "zod"}}
    assert waits == pytest.approx([2.0], abs=0.5)
    assert DegradeReason.RATE_LIMITED not in dict(result.diagnostics.failures)
    assert "Pausing all threads" not in caplog.text


@pytest.mark.parametrize("status", [202, 429])
def test_the_budget_ends_the_wait_and_the_pending_name_is_left_out(
    httpserver: HTTPServer, waits: list[float], caplog: pytest.LogCaptureFixture, status: int
) -> None:
    httpserver.expect_request(maintenance_path("zod")).respond_with_json({"package": "zod"})
    httpserver.expect_request(maintenance_path("slow")).respond_with_data(
        "Measuring.", status=status, headers={"Retry-After": "30"}
    )

    result = fetch_maintenance(httpserver, ["zod", "slow"], budget=10.0)

    assert result.status is DataSourceStatus.PARTIAL
    assert list(result.data) == ["zod"]
    assert result.diagnostics.failures == ((DegradeReason.EMPTY_RESPONSE, 1),)
    assert waits == []
    assert "Pausing all threads" not in caplog.text


def test_an_unknown_package_is_dropped_and_counted(httpserver: HTTPServer) -> None:
    httpserver.expect_request(maintenance_path("zod")).respond_with_json({"package": "zod"})
    httpserver.expect_request(maintenance_path("ghost")).respond_with_json({"detail": "package not found"}, status=404)

    result = fetch_maintenance(httpserver, ["zod", "ghost"])

    assert result.status is DataSourceStatus.PARTIAL
    assert list(result.data) == ["zod"]
    assert result.diagnostics.failures == ((DegradeReason.NOT_FOUND, 1),)


def test_a_rejected_name_and_a_server_error_are_told_apart(httpserver: HTTPServer) -> None:
    httpserver.expect_request(maintenance_path("bad")).respond_with_data("invalid", status=422)
    httpserver.expect_request(maintenance_path("down")).respond_with_data("boom", status=500)

    result = fetch_maintenance(httpserver, ["bad", "down"])

    assert result.status is DataSourceStatus.UNREACHABLE
    assert dict(result.diagnostics.failures) == {DegradeReason.REJECTED: 1, DegradeReason.UNAVAILABLE: 1}


def test_a_200_that_is_not_a_json_object_is_an_empty_response(httpserver: HTTPServer) -> None:
    httpserver.expect_request(maintenance_path("zod")).respond_with_data("<html>", content_type="text/html")

    result = fetch_maintenance(httpserver, ["zod"])

    assert result.data == {}
    assert result.diagnostics.failures == ((DegradeReason.EMPTY_RESPONSE, 1),)


def test_an_unreachable_host_gives_nothing_and_says_unreachable() -> None:
    result = fetch_package_batch(requests.Session(), "npm", "maintenance", ["zod", "ky"], base_url="http://127.0.0.1:1")

    assert result.status is DataSourceStatus.UNREACHABLE
    assert result.data == {}
    assert result.diagnostics.failures == ((DegradeReason.UNAVAILABLE, 2),)


def test_no_names_make_no_request(httpserver: HTTPServer) -> None:
    result = fetch_maintenance(httpserver, [])

    assert result.status is DataSourceStatus.OK
    assert result.data == {}
    assert httpserver.log == []


# --- bulk repository facts ------------------------------------------------------------------

META_PATH = "/v1/npm/bulk/packages/meta"
FOUND = {"status": "ok", "meta": {"repository": {"status": "found"}}}
PENDING = {"status": "pending", "retry_after": 2}


def fetch_meta(httpserver: HTTPServer, names: list[str], **kwargs):
    return fetch_meta_batch(requests.Session(), "npm", names, base_url=httpserver.url_for("").rstrip("/"), **kwargs)


def test_each_name_of_a_bulk_answer_is_read_on_its_own(httpserver: HTTPServer) -> None:
    results = {"react": FOUND, "ghost": {"status": "not_found"}, "not a name": {"status": "invalid_name"}}
    httpserver.expect_request(META_PATH, method="POST").respond_with_json({"results": results})

    result = fetch_meta(httpserver, ["react", "react", "ghost", "not a name"])

    assert result.status is DataSourceStatus.OK  # "the server does not know it" is an answer
    assert result.data == results
    assert [request.get_json() for request, _ in httpserver.log] == [{"packages": ["react", "ghost", "not a name"]}]


def test_a_pending_name_is_asked_again_after_its_retry_after(httpserver: HTTPServer, waits: list[float]) -> None:
    httpserver.expect_ordered_request(META_PATH).respond_with_json({"results": {"react": FOUND, "slow": PENDING}})
    httpserver.expect_ordered_request(META_PATH).respond_with_json({"results": {"react": FOUND, "slow": FOUND}})

    result = fetch_meta(httpserver, ["react", "slow"])

    assert result.status is DataSourceStatus.OK
    assert set(result.data) == {"react", "slow"}
    assert waits == pytest.approx([2.0], abs=0.5)


def test_a_name_still_pending_when_the_budget_ends_keeps_the_others(httpserver: HTTPServer) -> None:
    pending = {"status": "pending", "retry_after": 30}
    httpserver.expect_request(META_PATH).respond_with_json({"results": {"react": FOUND, "slow": pending}})

    result = fetch_meta(httpserver, ["react", "slow"], budget=10.0)

    assert result.status is DataSourceStatus.PARTIAL
    assert list(result.data) == ["react"]
    assert result.diagnostics.failures == ((DegradeReason.EMPTY_RESPONSE, 1),)


def test_a_refused_bulk_request_gives_nothing(httpserver: HTTPServer) -> None:
    httpserver.expect_request(META_PATH).respond_with_json({"detail": "too many"}, status=422)

    result = fetch_meta(httpserver, ["react"])

    assert result.status is DataSourceStatus.UNREACHABLE
    assert result.data == {}
    assert result.diagnostics.failures == ((DegradeReason.REJECTED, 1),)


def test_a_bulk_request_carries_at_most_500_names(httpserver: HTTPServer) -> None:
    httpserver.expect_request(META_PATH).respond_with_json({"results": {}})

    fetch_meta(httpserver, [f"pkg{number}" for number in range(501)])

    assert sorted(len(request.get_json()["packages"]) for request, _ in httpserver.log) == [1, 500]
