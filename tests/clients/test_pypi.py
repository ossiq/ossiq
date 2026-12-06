# pylint: disable=protected-access
"""
Tests for the PyPI strategies and Simple API parsers in the ossiq.clients.client_pypi module.
"""

from unittest.mock import MagicMock

import pytest
import requests

from ossiq.clients.batch import BatchClient, ChunkResult
from ossiq.clients.client_pypi import (
    WHEEL_TAIL_BYTES,
    MetadataSource,
    PypiMetadataFileBatchStrategy,
    PypiSimpleIndexBatchStrategy,
    PypiVersionBatchStrategy,
    PypiWheelMetadataBatchStrategy,
    SimpleIndex,
    info_from_metadata,
    metadata_source,
    not_hosted,
    parse_simple_html,
    parse_simple_index,
    release_files,
)
from tests.clients.wheels import METADATA, build_wheel, serve_file


class TestVersionStrategy:
    @staticmethod
    def decode(document: dict) -> dict:
        resp = MagicMock()
        resp.json.return_value = document
        return PypiVersionBatchStrategy(MagicMock()).decode_response(resp)

    def test_reads_the_whole_info_block(self):
        info = {"summary": "HTTP", "requires_dist": ["idna"], "project_urls": {"Source": "https://x"}}

        assert self.decode({"info": info}) == info

    def test_a_document_without_info_is_an_empty_one(self):
        assert self.decode({}) == {}

    def test_keys_the_info_by_the_pair(self):
        item = ("requests", "2.31.0", "https://mirror.test/pypi/requests/2.31.0/json")

        result = PypiVersionBatchStrategy(MagicMock()).process_response(
            [item], ChunkResult(data=[{"a": 1}], success=True)
        )

        assert result == {("requests", "2.31.0"): {"a": 1}}


def simple_index(*files: tuple[str, str | None], status: dict | None = None) -> dict:
    """A `simple.v1+json` project page with the given (filename, provenance URL) files."""
    payload: dict = {
        "meta": {"api-version": "1.4"},
        "name": "demo",
        "files": [{"filename": name, "hashes": {"sha256": "0" * 64}, "provenance": url} for name, url in files],
    }
    if status is not None:
        payload["project-status"] = status
    return payload


class TestParseSimpleIndex:
    def test_reads_the_status_of_an_archived_project(self):
        assert parse_simple_index(simple_index(status={"status": "archived"})).status == {"status": "archived"}

    def test_reads_the_reason_when_the_index_gives_one(self):
        index = parse_simple_index(simple_index(status={"status": "deprecated", "reason": "Use other-lib instead"}))

        assert index.status == {"status": "deprecated", "reason": "Use other-lib instead"}

    def test_a_page_with_no_status_is_an_empty_status(self):
        # PEP 792 lets an index leave the object out for an active project.
        assert parse_simple_index(simple_index()).status == {}

    def test_a_status_that_is_not_text_is_dropped(self):
        assert parse_simple_index(simple_index(status={"status": 7, "reason": None})).status == {}

    @pytest.mark.parametrize("payload", [None, [], "<html></html>", 5])
    def test_a_payload_that_is_not_an_object_is_an_empty_index(self, payload):
        assert parse_simple_index(payload) == SimpleIndex(status={}, provenance={})

    def test_keys_provenance_by_file_name(self):
        url = "https://pypi.org/integrity/demo/1.0/demo-1.0.tar.gz/provenance"
        index = parse_simple_index(simple_index(("demo-1.0.tar.gz", url), ("demo-1.0-py3-none-any.whl", None)))

        assert index.provenance == {"demo-1.0.tar.gz": url, "demo-1.0-py3-none-any.whl": None}

    def test_a_file_without_a_provenance_key_is_unattested(self):
        payload = {"files": [{"filename": "demo-1.0.tar.gz"}]}

        assert parse_simple_index(payload).provenance == {"demo-1.0.tar.gz": None}

    def test_skips_file_entries_that_name_no_file(self):
        payload = {"files": [{"provenance": "https://x"}, "junk", {"filename": 3}]}

        assert parse_simple_index(payload).provenance == {}


WHEEL = "demo-1.0.0-py3-none-any.whl"
SDIST = "demo-1.0.0.tar.gz"


class TestReleaseFiles:
    def test_groups_the_files_of_a_version_and_names_their_package_type(self):
        releases = release_files([{"filename": WHEEL}, {"filename": SDIST}, {"filename": "demo-2.0.0.tar.gz"}])

        assert {version: [f["packagetype"] for f in files] for version, files in releases.items()} == {
            "1.0.0": ["bdist_wheel", "sdist"],
            "2.0.0": ["sdist"],
        }

    def test_keys_a_release_by_the_spelling_the_page_lists(self):
        # Callers match release keys by string equality, and PEP 440 reads 1.0 and 1.0.0 as one version.
        assert list(release_files([{"filename": SDIST}], versions=["1.0"])) == ["1.0"]

    def test_a_file_whose_version_cannot_be_named_is_left_out(self):
        files = [{"filename": "demo-1.0.0-py3.9.egg"}, {"filename": "demo.exe"}, {"filename": "notes.txt"}]

        assert release_files(files) == {}


class TestParseSimpleIndexFiles:
    def page(self, **file: object) -> dict:
        return {"meta": {"api-version": "1.1"}, "files": [{"filename": SDIST, "url": "../files/" + SDIST, **file}]}

    def test_reads_what_a_release_needs_from_a_file(self):
        index = parse_simple_index(
            self.page(
                **{"upload-time": "2026-01-02T03:04:05.123456Z", "requires-python": ">=3.9", "core-metadata": True}
            ),
            "https://host/simple/demo/",
        )

        (entry,) = index.releases["1.0.0"]
        assert entry == {
            "filename": SDIST,
            "url": "https://host/simple/files/demo-1.0.0.tar.gz",
            "upload_time_iso_8601": "2026-01-02T03:04:05.123456Z",
            "yanked": False,
            "requires_python": ">=3.9",
            "core_metadata": True,
            "packagetype": "sdist",
        }

    @pytest.mark.parametrize(
        ("yanked", "expected"), [(True, True), ("broken on arm", True), ("", True), (False, False)]
    )
    def test_a_yanked_file_may_give_its_reason(self, yanked, expected):
        (entry,) = parse_simple_index(self.page(yanked=yanked)).releases["1.0.0"]

        assert entry["yanked"] is expected

    def test_the_pep_658_attribute_under_its_old_name_counts(self):
        (entry,) = parse_simple_index(self.page(**{"dist-info-metadata": {"sha256": "abc"}})).releases["1.0.0"]

        assert entry["core_metadata"] is True

    def test_a_field_that_is_not_text_is_dropped(self):
        (entry,) = parse_simple_index(self.page(**{"upload-time": 5, "requires-python": ["x"]})).releases["1.0.0"]

        assert (entry["upload_time_iso_8601"], entry["requires_python"]) == (None, None)


HTML_PAGE = """<!DOCTYPE html><html><head>
<meta name="pypi:project-status" content="archived">
<meta name="pypi:project-status-reason" content="Use other-lib">
</head><body>
<a href="../../packages/demo/1.0.0/demo-1.0.0-py3-none-any.whl#sha256=abc"
   data-requires-python="&gt;=3.9" data-dist-info-metadata="sha256=def" data-provenance="https://x/prov">demo-1.0.0-py3-none-any.whl</a><br/>
<a href="/files/demo-1.0.0.tar.gz" data-yanked="broken">demo-1.0.0.tar.gz</a>
<a href="/files/demo-0.9.0.tar.gz"></a>
</body></html>"""


class TestParseSimpleHtml:
    @pytest.fixture
    def index(self):
        return parse_simple_html(HTML_PAGE, "https://host/simple/demo/")

    def test_reads_the_project_status(self, index):
        assert index.status == {"status": "archived", "reason": "Use other-lib"}

    def test_reads_files_with_their_attributes_and_no_upload_time(self, index):
        wheel, sdist = index.releases["1.0.0"]

        assert wheel["url"] == "https://host/packages/demo/1.0.0/demo-1.0.0-py3-none-any.whl"
        assert (wheel["requires_python"], wheel["core_metadata"], wheel["yanked"]) == (">=3.9", True, False)
        assert (sdist["core_metadata"], sdist["yanked"]) == (False, True)
        assert wheel["upload_time_iso_8601"] is sdist["upload_time_iso_8601"] is None

    def test_a_file_named_only_by_its_url_still_counts(self, index):
        assert [f["filename"] for f in index.releases["0.9.0"]] == ["demo-0.9.0.tar.gz"]

    def test_lists_provenance_only_for_files_that_name_one(self, index):
        # A page that says nothing about attestations must leave a release unjudged, not unattested.
        assert index.provenance == {WHEEL: "https://x/prov"}

    def test_a_page_with_no_file_has_no_releases(self):
        assert parse_simple_html("<html><body><a href='/login'>Sign in</a></body></html>").releases == {}


class TestSimpleIndexRequest:
    def test_requests_the_canonical_simple_url(self):
        session = MagicMock()
        PypiSimpleIndexBatchStrategy(session).perform_request(["Typed_AST"])

        assert session.get.call_args[0][0] == "https://pypi.org/simple/typed-ast/"

    def test_prefers_the_json_page_and_accepts_html(self):
        session = MagicMock()
        PypiSimpleIndexBatchStrategy(session).perform_request(["demo"])

        accept = session.get.call_args.kwargs["headers"]["Accept"]
        assert accept.startswith("application/vnd.pypi.simple.v1+json")
        assert "text/html" in accept

    @pytest.mark.parametrize(
        ("url", "status", "expected"),
        [
            ("https://download.pytorch.org/whl/cpu", 403, True),
            ("https://mirror.test/simple", 404, True),
            ("https://mirror.test/simple", 403, False),
            ("https://notpytorch.org/simple", 403, False),
            ("https://download.pytorch.org/whl/cpu", 401, False),
        ],
    )
    def test_only_a_404_or_the_pytorch_index_403_means_not_hosted(self, url, status, expected):
        assert not_hosted(url, status) is expected

    def test_process_response_keys_the_index_by_the_requested_name(self):
        strategy = PypiSimpleIndexBatchStrategy(MagicMock())
        index = parse_simple_index(simple_index(("demo-1.0.tar.gz", "https://x"), status={"status": "archived"}))

        result = strategy.process_response(["Typed_AST"], ChunkResult(data=[index], success=True))

        assert result == {"Typed_AST": index}


class TestSimpleIndexAgainstAServer:
    """The request, end to end over real HTTP."""

    @pytest.fixture
    def strategy(self, httpserver):
        return PypiSimpleIndexBatchStrategy(requests.Session(), httpserver.url_for("/simple"))

    def test_reads_status_provenance_and_files_from_one_json_response(self, httpserver, strategy):
        page = simple_index((SDIST, "https://x/provenance"), status={"status": "archived"})
        httpserver.expect_request("/simple/typed-ast/").respond_with_json(
            page, content_type="application/vnd.pypi.simple.v1+json"
        )

        (chunk,) = BatchClient(strategy).run_batch(["typed_ast"])

        index = chunk["typed_ast"]
        assert index.status == {"status": "archived"}
        assert index.provenance == {SDIST: "https://x/provenance"}
        assert list(index.releases) == ["1.0.0"]

    def test_reads_a_page_that_only_comes_as_html(self, httpserver, strategy):
        httpserver.expect_request("/simple/demo/").respond_with_data(HTML_PAGE, content_type="text/html")

        (chunk,) = BatchClient(strategy).run_batch(["demo"])

        assert sorted(chunk["demo"].releases) == ["0.9.0", "1.0.0"]

    def test_a_page_that_lists_no_file_is_dropped_rather_than_read_as_an_empty_project(self, httpserver, strategy):
        # What a login screen answering 200 looks like.
        httpserver.expect_request("/simple/demo/").respond_with_data("<html></html>", content_type="text/html")

        assert list(BatchClient(strategy).run_batch(["demo"])) == []

    def test_an_unknown_project_is_dropped_rather_than_guessed_active(self, httpserver, strategy):
        httpserver.expect_request("/simple/nope/").respond_with_data("Not Found", status=404)

        assert list(BatchClient(strategy).run_batch(["nope"])) == []


class TestInfoFromMetadata:
    def test_maps_the_headers_onto_the_json_apis_info_keys(self):
        info = info_from_metadata(METADATA)

        assert info["summary"] == "A demo"
        assert info["requires_python"] == ">=3.9"
        assert info["requires_dist"] == ["idna>=2", 'tomli; python_version < "3.11"']
        assert info["project_urls"] == {"Source": "https://github.com/acme/demo", "Docs": "https://demo.example/docs"}
        assert info["classifiers"] == ["Programming Language :: Python :: 3"]

    def test_a_release_with_no_requirements_has_none(self):
        assert info_from_metadata("Metadata-Version: 2.1\nName: demo\nVersion: 1\n")["requires_dist"] is None


class TestMetadataSource:
    @staticmethod
    def entry(filename: str, **fields) -> dict:
        return {"filename": filename, "url": f"https://host/files/{filename}?sig=1", "packagetype": "sdist", **fields}

    def test_a_file_with_a_metadata_file_names_it_beside_the_path_not_after_the_query(self):
        wheel = self.entry(WHEEL, packagetype="bdist_wheel", core_metadata=True)

        assert metadata_source([wheel]) == MetadataSource(
            metadata_url=f"https://host/files/{WHEEL}.metadata?sig=1", wheel_url=wheel["url"]
        )

    def test_prefers_a_pure_python_wheel_to_a_platform_one(self):
        platform = self.entry("demo-1.0.0-cp312-cp312-linux_x86_64.whl", packagetype="bdist_wheel")
        pure = self.entry(WHEEL, packagetype="bdist_wheel")

        assert metadata_source([platform, self.entry(SDIST), pure]) == MetadataSource(wheel_url=pure["url"])

    def test_an_sdist_without_a_metadata_file_offers_nothing(self):
        assert metadata_source([self.entry(SDIST)]) is None

    def test_a_file_without_a_url_is_not_a_source(self):
        assert metadata_source([{"filename": WHEEL, "packagetype": "bdist_wheel", "core_metadata": True}]) is None


class TestMetadataFileAgainstAServer:
    def test_reads_the_metadata_file_of_a_release(self, httpserver):
        httpserver.expect_request("/files/demo.whl.metadata").respond_with_data(METADATA)
        item = ("demo", "1.0.0", httpserver.url_for("/files/demo.whl.metadata"))

        (chunk,) = BatchClient(PypiMetadataFileBatchStrategy(requests.Session())).run_batch([item])

        assert chunk[("demo", "1.0.0")]["requires_dist"] == ["idna>=2", 'tomli; python_version < "3.11"']


class TestWheelMetadataAgainstAServer:
    @staticmethod
    def read(httpserver, name: str = "demo.whl") -> list:
        item = ("demo", "1.0.0", httpserver.url_for(f"/files/{name}"))
        return list(BatchClient(PypiWheelMetadataBatchStrategy(requests.Session())).run_batch([item]))

    def test_a_small_wheel_costs_one_request(self, httpserver):
        serve_file(httpserver, "/files/demo.whl", build_wheel())

        (chunk,) = self.read(httpserver)

        assert chunk[("demo", "1.0.0")]["summary"] == "A demo"
        assert len(httpserver.log) == 1

    def test_metadata_written_last_is_in_the_tail_of_a_large_wheel(self, httpserver):
        wheel = build_wheel(padding=3 * WHEEL_TAIL_BYTES)
        serve_file(httpserver, "/files/demo.whl", wheel)

        (chunk,) = self.read(httpserver)

        assert chunk[("demo", "1.0.0")]["requires_python"] == ">=3.9"
        assert len(httpserver.log) == 1
        assert len(wheel) > 3 * WHEEL_TAIL_BYTES

    def test_metadata_outside_the_tail_is_fetched_by_further_ranges(self, httpserver):
        serve_file(httpserver, "/files/demo.whl", build_wheel(padding=3 * WHEEL_TAIL_BYTES, metadata_first=True))

        (chunk,) = self.read(httpserver)

        assert chunk[("demo", "1.0.0")]["requires_python"] == ">=3.9"
        assert 1 < len(httpserver.log) <= 4

    def test_a_further_range_that_fails_once_is_asked_again(self, httpserver, monkeypatch):
        monkeypatch.setattr("ossiq.clients.batch.time.sleep", lambda seconds: None)
        serve_file(httpserver, "/files/demo.whl", build_wheel(padding=3 * WHEEL_TAIL_BYTES, metadata_first=True))
        # Matched before the file's own handler: the first range with a start, i.e. the read after the tail.
        httpserver.expect_oneshot_request(
            "/files/demo.whl",
            headers={"Range": "bytes=<start>-<end>"},
            header_value_matcher=lambda _name, actual, _expected: (actual or "")[6:7].isdigit(),
        ).respond_with_data("busy", status=503)

        (chunk,) = self.read(httpserver)

        assert chunk[("demo", "1.0.0")]["requires_python"] == ">=3.9"
        assert [response.status_code for _, response in httpserver.log].count(503) == 1

    def test_a_server_that_ignores_range_is_not_read_when_the_wheel_is_large(self, httpserver):
        serve_file(httpserver, "/files/demo.whl", build_wheel(padding=3 * WHEEL_TAIL_BYTES), honour_range=False)

        assert self.read(httpserver) == []

    def test_a_server_that_ignores_range_is_still_read_when_the_wheel_is_small(self, httpserver):
        serve_file(httpserver, "/files/demo.whl", build_wheel(), honour_range=False)

        (chunk,) = self.read(httpserver)

        assert chunk[("demo", "1.0.0")]["summary"] == "A demo"

    def test_a_wheel_without_metadata_is_dropped(self, httpserver):
        serve_file(httpserver, "/files/demo.whl", build_wheel(members=False))

        assert self.read(httpserver) == []

    def test_a_file_that_is_not_a_zip_is_dropped(self, httpserver):
        serve_file(httpserver, "/files/demo.whl", b"<html>sign in</html>")

        assert self.read(httpserver) == []
