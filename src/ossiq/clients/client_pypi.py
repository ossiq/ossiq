"""
Pre-configured HTTP session and batch strategies for a PyPI index: its Simple API, and the JSON API beside it.
"""

import email.policy
import io
import logging
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from email.parser import HeaderParser
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urldefrag, urljoin, urlsplit

import requests
from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from ossiq.clients.batch import BatchClient, BatchStrategy, BatchStrategySettings, ChunkResult
from ossiq.clients.common import decode_registry_json

logger = logging.getLogger(__name__)

PYPI_REGISTRY = "https://pypi.org/pypi"
PYPI_SIMPLE = "https://pypi.org/simple"
SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"
# What a server may answer with: the JSON form when it has one (it carries upload times), else PEP 503 HTML.
SIMPLE_ACCEPT = f"{SIMPLE_JSON}, text/html;q=0.1"


class PypiReleaseInfoStrategy(BatchStrategy):
    """Fetch one release's `info` per `(name, version, url)` item; subclasses say how to read the URL.

    prepare_item   : (name, version, URL)
    perform_request: GET the URL
    process_response: returns {(name, version): info}
    """

    def __init__(self, session: requests.Session):
        self.session = session

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(chunk_size=1, max_retries=3, max_workers=5, request_timeout=15.0)

    def prepare_item(self, item: tuple[str, str, str]) -> tuple[str, str, str]:
        return item

    def perform_request(self, chunk: list) -> requests.Response:
        return self.session.get(chunk[0][2], timeout=self.config.request_timeout)

    def process_response(self, source_items: list, response: ChunkResult) -> dict:
        name, version, _ = source_items[0]
        return {(name, version): response.data[0]}


class PypiVersionBatchStrategy(PypiReleaseInfoStrategy):
    """Read a release's `info` from its JSON API document."""

    def decode_response(self, resp: requests.Response) -> dict[str, Any]:
        return resp.json().get("info") or {}


@dataclass(frozen=True)
class SimpleIndex:
    """What the Simple API says about one project: its files, PEP 792 status and each file's attestation."""

    status: dict[str, str]
    """`{"status": ..., "reason": ...}`, with `reason` only when given. Empty when the index declares no
    status, which PEP 792 allows for an active project."""

    provenance: dict[str, str | None]
    """Provenance URL (PEP 740) per file name; None for a file published without an attestation."""

    releases: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    """Each version's files, keyed as in the legacy JSON API's `releases` map, plus `core_metadata` (whether
    a PEP 658 `.metadata` is served). `upload_time_iso_8601` is None on a PEP 503 HTML page."""


def as_text(value: object) -> str | None:
    """*value* when it is a string, which is all a hostile or sloppy index can be trusted to send."""
    return value if isinstance(value, str) else None


def release_files(files: Iterable[dict[str, Any]], versions: Sequence[str] = ()) -> dict[str, list[dict[str, Any]]]:
    """Group a Simple page's files by release, as the legacy JSON API's `releases` map does.

    A file's version comes from its name. It is keyed by the page's own spelling when the page lists
    its `versions` (PEP 700), because callers match release keys by string equality.

    shortcut: eggs, installers and `.tar.bz2` sdists are left out, as packaging cannot name their
    version; none of them is installed by a current pip or uv.
    """
    spelled: dict[Version, str] = {}
    for text in versions:
        try:
            spelled[Version(text)] = text
        except InvalidVersion:
            continue
    releases: dict[str, list[dict[str, Any]]] = {}
    for entry in files:
        filename = entry["filename"]
        try:
            if filename.endswith(".whl"):
                version, packagetype = parse_wheel_filename(filename)[1], "bdist_wheel"
            else:
                version, packagetype = parse_sdist_filename(filename)[1], "sdist"
        except ValueError:
            continue
        releases.setdefault(spelled.get(version, str(version)), []).append({**entry, "packagetype": packagetype})
    return releases


def parse_simple_index(payload: Any, page_url: str = "") -> SimpleIndex:
    """Read a `simple.v1+json` project page: its files, project status and per-file provenance.

    Args:
        payload: The decoded JSON body. Anything that is not an object reads as an empty index.
        page_url: The URL the page came from, which a relative file URL is read against.

    Returns:
        The status in the shape the JSON form gives its `project-status` object, the files grouped
        by release, and a provenance URL (or None) for every named file.
    """
    if not isinstance(payload, dict):
        return SimpleIndex(status={}, provenance={})
    raw_status = payload.get("project-status")
    declared: dict[str, object] = raw_status if isinstance(raw_status, dict) else {}
    status = {key: value for key in ("status", "reason") if isinstance(value := declared.get(key), str)}
    provenance: dict[str, str | None] = {}
    files: list[dict[str, Any]] = []
    for entry in payload.get("files") or []:
        if not isinstance(entry, dict) or not isinstance(filename := entry.get("filename"), str):
            continue
        provenance[filename] = as_text(entry.get("provenance"))
        url = as_text(entry.get("url"))
        files.append(
            {
                "filename": filename,
                "url": urljoin(page_url, url) if url else None,
                "upload_time_iso_8601": as_text(entry.get("upload-time")),
                # A bool, or the reason as text (an empty one still means yanked).
                "yanked": entry.get("yanked") not in (None, False),
                "requires_python": as_text(entry.get("requires-python")),
                "core_metadata": bool(entry.get("core-metadata") or entry.get("dist-info-metadata")),
            }
        )
    versions = [version for version in payload.get("versions") or [] if isinstance(version, str)]
    return SimpleIndex(status=status, provenance=provenance, releases=release_files(files, versions))


class SimplePage(HTMLParser):
    """Collects the file anchors and the `<meta>` tags of a PEP 503 project page."""

    def __init__(self) -> None:
        super().__init__()
        self.anchors: list[tuple[dict[str, str | None], str]] = []
        self.metas: dict[str, str] = {}
        self.anchor: dict[str, str | None] | None = None
        self.label = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "a":
            self.anchor, self.label = attributes, ""
        elif tag == "meta" and (name := attributes.get("name")):
            self.metas[name] = attributes.get("content") or ""

    def handle_data(self, data: str) -> None:
        if self.anchor is not None:
            self.label += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self.anchor is not None:
            self.anchors.append((self.anchor, self.label.strip()))
            self.anchor = None


def parse_simple_html(body: str, page_url: str = "") -> SimpleIndex:
    """Read a PEP 503 project page, the form every index serves and the only one some do.

    It carries no upload times, so every release reads as undated. Provenance is listed only for the
    files that name one: a page that says nothing about attestations leaves a release unjudged, where
    the JSON form's explicit `null` means "unattested".

    Args:
        body: The page's HTML.
        page_url: The URL the page came from, which relative hrefs are read against.
    """
    page = SimplePage()
    page.feed(body)
    page.close()
    status = {
        key: value
        for key, meta in (("status", "pypi:project-status"), ("reason", "pypi:project-status-reason"))
        if (value := page.metas.get(meta))
    }
    files: list[dict[str, Any]] = []
    provenance: dict[str, str | None] = {}
    for attrs, label in page.anchors:
        if not (href := attrs.get("href")):
            continue
        url = urldefrag(urljoin(page_url, href))[0]
        # The anchor's text is the file name (PEP 503); the URL's last segment is where it is usually repeated.
        filename = label or unquote(urlsplit(url).path.rpartition("/")[2])
        if attestation := attrs.get("data-provenance"):
            provenance[filename] = urljoin(page_url, attestation)
        files.append(
            {
                "filename": filename,
                "url": url,
                "upload_time_iso_8601": None,
                "yanked": "data-yanked" in attrs,
                "requires_python": attrs.get("data-requires-python"),
                "core_metadata": any(
                    attrs[key] != "false" for key in ("data-core-metadata", "data-dist-info-metadata") if key in attrs
                ),
            }
        )
    return SimpleIndex(status=status, provenance=provenance, releases=release_files(files))


def not_hosted(index_url: str, status: int) -> bool:
    """Return whether *status* from the index at *index_url* says it does not host the project."""
    host = urlsplit(index_url).hostname or ""
    # The PyTorch index answers 403, not 404, for a project it does not host; uv special-cases it too.
    return status == 404 or (status == 403 and (host == "pytorch.org" or host.endswith(".pytorch.org")))


class PypiSimpleIndexBatchStrategy(BatchStrategy):
    """
    BatchStrategy for a project's Simple API page, asked at each of its indexes until one hosts it.

    prepare_item   : package name string (identity — used as key in process_response)
    perform_request: GET /simple/{name}/ at each index in turn, as PEP 691 JSON if served, else PEP 503 HTML
    process_response: returns {name: SimpleIndex}
    """

    def __init__(
        self,
        session: requests.Session,
        base_url: str = PYPI_SIMPLE,
        extras: Sequence[str] = (),
        pins: Mapping[str, str] | None = None,
    ):
        self.session = session
        self.base_url = base_url
        self.extras = tuple(extras)
        self.pins = pins or {}
        # The index each package was last asked at: the one that served it, or refused it.
        self.asked_at: dict[str, str] = {}

    def indexes_for(self, name: str) -> list[str]:
        """Return the indexes to ask for *name*, in order: its pin alone, else the extras, then the default."""
        if pin := self.pins.get(canonicalize_name(name)):
            return [pin]
        return list(dict.fromkeys([*self.extras, self.base_url]))

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(
            chunk_size=1,
            max_retries=3,
            max_workers=5,
            request_timeout=15.0,
            unauthorized_quorum=5,
        )

    def prepare_item(self, item: str) -> str:
        return item

    def perform_request(self, chunk: list) -> requests.Response:
        """Ask each index in turn; only an index that does not host the project moves it on, as in uv.

        A refusal stops here: asking another index would read whatever a different publisher put under the name.
        """
        name = chunk[0]
        for url in self.indexes_for(name):
            resp = self.session.get(
                f"{url}/{canonicalize_name(name)}/",
                headers={"Accept": SIMPLE_ACCEPT},
                timeout=self.config.request_timeout,
            )
            self.asked_at[name] = url
            if not not_hosted(url, resp.status_code):
                break
        return resp

    def decode_response(self, resp: requests.Response) -> SimpleIndex:
        """Read the page by the form it came in; a page that lists no release file is not a project page.

        An HTML 200 with no file in it is what a login screen or an error page looks like, so it must not
        read as a project with nothing released.
        """
        if "json" in resp.headers.get("Content-Type", "").lower():
            index = parse_simple_index(decode_registry_json(resp), resp.url)
        else:
            index = parse_simple_html(resp.text, resp.url)
        if not index.releases:
            raise ValueError("the page lists no release file")
        return index

    def process_response(self, source_items: list, response: ChunkResult) -> dict[str, SimpleIndex]:
        return {source_items[0]: response.data[0]}


# The end of a wheel holds its zip directory and, because wheel builders write `.dist-info` last, usually
# its METADATA too: 128 KiB is the whole file for a small wheel and the directory of one with ~1500 files.
WHEEL_TAIL_BYTES = 128 * 1024
WHEEL_BLOCK_BYTES = 64 * 1024


@dataclass(frozen=True)
class MetadataSource:
    """Where a release's core metadata can be read when the JSON API has none."""

    metadata_url: str | None = None
    """The `.metadata` file the index serves beside a file (PEP 658): the metadata alone, a few KB."""

    wheel_url: str | None = None
    """A wheel whose METADATA can be read out of its zip directory with Range requests."""


def metadata_source(files: Iterable[dict[str, Any]]) -> MetadataSource | None:
    """Pick, from one release's files, where to read its metadata.

    A wheel is preferred to anything else, and a pure-Python one (`-none-any`) to a platform one: it is the
    smallest, and every wheel of a release declares the same requirements bar environment markers.

    Args:
        files: One release's entries, as `SimpleIndex.releases` lists them.

    Returns:
        The sources the files offer, or None when they offer neither.
    """
    ranked = sorted(
        (entry for entry in files if entry.get("url")),
        key=lambda entry: (entry.get("packagetype") != "bdist_wheel", not entry["filename"].endswith("-none-any.whl")),
    )
    served = next((entry for entry in ranked if entry.get("core_metadata")), None)
    wheel = next((entry for entry in ranked if entry.get("packagetype") == "bdist_wheel"), None)
    if served is None and wheel is None:
        return None
    parts = urlsplit(served["url"]) if served else None
    return MetadataSource(
        metadata_url=parts._replace(path=f"{parts.path}.metadata").geturl() if parts else None,
        wheel_url=wheel["url"] if wheel else None,
    )


def info_from_metadata(text: str) -> dict[str, Any]:
    """Map a release's core metadata headers onto the keys of the JSON API's `info`, so callers read one shape.

    Args:
        text: A METADATA or `.metadata` file. Only its headers are read; the body is the long description.
    """
    message = HeaderParser(policy=email.policy.default).parsestr(text)
    urls: dict[str, str] = {}
    for entry in message.get_all("Project-URL") or []:
        label, _, url = str(entry).partition(",")
        if url.strip():
            urls[label.strip()] = url.strip()
    return {
        "summary": message.get("Summary"),
        "author": message.get("Author"),
        "home_page": message.get("Home-page"),
        "license": message.get("License-Expression") or message.get("License"),
        "requires_python": message.get("Requires-Python"),
        "requires_dist": [str(entry) for entry in message.get_all("Requires-Dist") or []] or None,
        "classifiers": [str(entry) for entry in message.get_all("Classifier") or []],
        "project_urls": urls or None,
    }


class PypiMetadataFileBatchStrategy(PypiReleaseInfoStrategy):
    """Read a release's `info` from its PEP 658 `.metadata` file."""

    def decode_response(self, resp: requests.Response) -> dict[str, Any]:
        return info_from_metadata(resp.content.decode("utf-8", errors="replace"))


class RangeFile(io.RawIOBase):
    """A read-only, seekable view of a remote file that `zipfile` can open, read with HTTP Range requests.

    It starts with the file's tail in hand and fetches a block only where a read falls outside the one it holds.
    """

    def __init__(self, session: requests.Session, url: str, size: int, tail: bytes, timeout: float):
        self.session, self.url, self.size, self.timeout = session, url, size, timeout
        self.block_start, self.block = size - len(tail), tail
        self.position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self.position = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: self.size}[whence] + offset
        return self.position

    def fetch(self, start: int, length: int) -> None:
        """Replace the block in hand with `length` bytes (at least a block's worth) from `start`.

        Raises:
            requests.HTTPError: The server failed (5xx), which BatchClient retries.
            ValueError: The server did not answer the range with a 206.
        """
        end = min(start + max(length, WHEEL_BLOCK_BYTES), self.size) - 1
        resp = self.session.get(
            self.url,
            headers={"Range": f"bytes={start}-{end}", "Accept-Encoding": "identity"},
            timeout=self.timeout,
        )
        if resp.status_code >= 500:
            resp.raise_for_status()
        if resp.status_code != 206:
            raise ValueError(f"HTTP {resp.status_code} for a range request")
        self.block_start, self.block = start, resp.content

    def readinto(self, buffer: Any) -> int:
        start, end = self.position, min(self.position + len(buffer), self.size)
        if end <= start:
            return 0
        if not (self.block_start <= start and end <= self.block_start + len(self.block)):
            self.fetch(start, end - start)
        data = self.block[start - self.block_start : end - self.block_start]
        buffer[: len(data)] = data
        self.position += len(data)
        return len(data)


def wheel_tail(resp: requests.Response) -> tuple[int, bytes]:
    """Return a wheel's size and the tail a Range request got of it.

    Raises:
        ValueError: The server ignored the range and the wheel is over `WHEEL_TAIL_BYTES`.
    """
    if resp.status_code == 206:
        return int(resp.headers["Content-Range"].rpartition("/")[2]), resp.content
    if int(resp.headers.get("Content-Length", WHEEL_TAIL_BYTES + 1)) <= WHEEL_TAIL_BYTES:
        return len(resp.content), resp.content
    logger.debug(
        "%s ignored a Range request, so its wheels over %d bytes are not read",
        urlsplit(resp.url).netloc,
        WHEEL_TAIL_BYTES,
    )
    raise ValueError("the server ignored the Range header")


class PypiWheelMetadataBatchStrategy(PypiReleaseInfoStrategy):
    """Read a release's METADATA out of its wheel's zip directory, without downloading the wheel.

    The request takes the last `WHEEL_TAIL_BYTES`; `RangeFile` fetches anything else `zipfile` asks for.
    A server that ignores `Range` is read only when the wheel is small, so a large one costs nothing.
    """

    def perform_request(self, chunk: list) -> requests.Response:
        # Streamed so that a 200 (the whole wheel) can be closed unread.
        return self.session.get(
            chunk[0][2],
            headers={"Range": f"bytes=-{WHEEL_TAIL_BYTES}", "Accept-Encoding": "identity"},
            timeout=self.config.request_timeout,
            stream=True,
        )

    def decode_response(self, resp: requests.Response) -> dict[str, Any]:
        """Open the wheel's zip directory and read its `.dist-info/METADATA`.

        Raises:
            ValueError: The server ignored the range and the wheel is large, or what came back is not a
                wheel with metadata, which BatchClient reports as an empty response.
        """
        # What a redirect (GitLab, to object storage) led to expires; asking the original URL again does not.
        url = (resp.history[0] if resp.history else resp).url
        try:
            size, tail = wheel_tail(resp)
            with zipfile.ZipFile(RangeFile(self.session, url, size, tail, self.config.request_timeout)) as wheel:
                name = next(n for n in wheel.namelist() if n.count("/") == 1 and n.endswith(".dist-info/METADATA"))
                return info_from_metadata(wheel.read(name).decode("utf-8", errors="replace"))
        except (KeyError, StopIteration, zipfile.BadZipFile) as exc:
            raise ValueError(f"no wheel metadata: {exc}") from exc
        finally:
            resp.close()


__all__ = (
    "BatchClient",
    "PypiMetadataFileBatchStrategy",
    "PypiSimpleIndexBatchStrategy",
    "PypiVersionBatchStrategy",
    "PypiWheelMetadataBatchStrategy",
)
