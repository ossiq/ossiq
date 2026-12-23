"""
Module to handle HTTP layer and caching
"""

import hashlib
import logging
import re
import sqlite3
import time
import zlib
from contextlib import closing
from pathlib import Path
from typing import Any

import requests
import requests_cache
from requests.utils import to_native_string

logger = logging.getLogger(__name__)

VARY_NOISE = frozenset({"authorization", "cookie", "x-requested-with"})
"""`Vary` entries that stop requests-cache reusing a stored response. A server that answers every
authenticated call with `Vary: Authorization, Cookie, ...` turns every hit into a miss: `Authorization` is
redacted into `ignored_parameters`, so it can never be Vary-matched. We send one fixed login and `Accept`
per run, so dropping these loses nothing."""

COMPRESSION_LEVEL = 6
"""Registry metadata dominates the cache (one npm packument can run to tens of MB) and, being JSON,
stores at about a fifth of its size at this level."""

CACHE_FORMAT_VERSION = 3
"""Kept in the sqlite `user_version`, which requests-cache leaves alone. Raise it when the key or the
serializer changes. Rows in a file below it were written under other ones, so none can be read again -
and one written before `login_scoped_key` holds a private response any login would be handed."""

REGISTRY_CACHE_TTL_SECONDS = 30 * 60
"""How long a response stays fresh unless its host is listed in `install_requests_cache` as slower-moving.
Registries are what a yank, an unpublish or a new advisory shows up in; npmjs itself says 5 minutes. An
expired row is revalidated by ETag, so a package that has not changed costs a 304, not a download."""

WHEEL_URL = re.compile(r"\.whl(\?|$)")
"""Regex, not glob: a glob's trailing wildcard also matches `.whl.metadata`."""

CACHE_RETENTION_SECONDS = 7 * 24 * 3600
"""How long an expired response is kept. Until then requests-cache can revalidate it, so a re-scan gets
a 304 instead of downloading a large packument again; after that it is dead weight."""

VACUUM_MIN_FREE_BYTES = 64 * 1024 * 1024
"""VACUUM rewrites the whole file, so it only runs once at least this much space is free..."""

VACUUM_MIN_FREE_SHARE = 0.25
"""...and that space is at least this share of the file."""

UPKEEP_LOCK_TIMEOUT_SECONDS = 1.0
"""How long the upkeep waits for another process to release the file before leaving it to the next run."""

LEGACY_CACHE_SIDECARS = ("-wal", "-shm", "-journal")
"""Files sqlite may keep next to a database, removed along with it."""

LOGIN_DIGEST_HEADER = "X-Ossiq-Login"
"""Put on the stored copy of a request only, after it was sent, so it never goes over the wire.
requests-cache stores `Authorization` as `REDACTED`, and its `Vary` check rebuilds the stored request's key:
without this digest that key names no login, never matches the live one, and every response that varies
is downloaded again."""


def trim_vary_header(response: requests.Response) -> bool:
    """Strip VARY_NOISE from a response's `Vary` header before requests-cache stores it.

    Returns True: `prepare_for_cache` passes that on as the `filter_fn` answer to "cache this
    response?" (the code / method filters still apply on top).
    """
    vary = response.headers.get("Vary")
    if vary:
        kept = [part.strip() for part in vary.split(",") if part.strip().lower() not in VARY_NOISE]
        if kept:
            response.headers["Vary"] = ", ".join(kept)
        else:
            del response.headers["Vary"]
    return True


def login_scoped_key(request: requests.PreparedRequest, **kwargs: Any) -> str:
    """Cache key that also tells apart the logins a request is made with.

    requests-cache leaves `Authorization` out of its key, so a response a private registry served to
    one login would be replayed to any other, or to a run with none. The header's hash joins the key
    (the header itself is never stored).

    Args:
        request: The request about to be sent.
        **kwargs: Passed to requests-cache's own key function.

    Returns:
        The key under which the response is stored and looked up.
    """
    key = requests_cache.create_key(request, **kwargs)
    login = login_digest(request)
    if not login:
        return key
    return hashlib.sha256(f"{key}\n{login}".encode()).hexdigest()


def login_digest(request: requests.PreparedRequest) -> str | None:
    """The login a request was made with, as a digest that survives requests-cache's redaction.

    Returns:
        The stored request's LOGIN_DIGEST_HEADER, else a digest of the live `Authorization` header; None
        for a request made without a login.
    """
    if digest := request.headers.get(LOGIN_DIGEST_HEADER):
        return to_native_string(digest)
    login = request.headers.get("Authorization")
    if not login:
        return None
    return hashlib.sha256(login.encode() if isinstance(login, str) else login).hexdigest()


def record_login(request: requests.PreparedRequest) -> None:
    """Mark a sent request with its login digest, before its `Authorization` header is redacted or dropped."""
    if digest := login_digest(request):
        request.headers[LOGIN_DIGEST_HEADER] = digest


def redact_redirect_hops(response: requests.Response) -> None:
    """Strip credentials from the requests behind a response's redirect hops.

    requests-cache redacts its ignored parameters from the final request only, but stores every hop of
    `response.history` with the request as it was sent. A registry that answers 301 would otherwise get
    its token written to disk with the hop.
    """
    for hop in response.history:
        # The Vary check keys the last hop's request, so it must still name its login.
        record_login(hop.request)
        for name in requests_cache.DEFAULT_IGNORED_PARAMS:
            hop.request.headers.pop(name, None)


def prepare_for_cache(response: requests.Response) -> bool:
    """Ready a response for storage; wired in as `filter_fn`, so it also says whether to cache it.

    Returns:
        False for a bulk answer that still leaves a name pending; otherwise True, and the method, status and
        URL rules decide.
    """
    record_login(response.request)
    redact_redirect_hops(response)
    return trim_vary_header(response) and not bulk_answer_pending(response)


def bulk_answer_pending(response: requests.Response) -> bool:
    """Whether a changelog IQ bulk answer leaves a name `pending`; replaying it would only repeat the wait."""
    if "/bulk/packages/" not in (response.url or ""):
        return False
    try:
        return any(item.get("status") == "pending" for item in response.json()["results"].values())
    except (ValueError, KeyError, TypeError, AttributeError):
        return True  # an unreadable answer is no success either


def compress_payload(data: bytes) -> bytes:
    """Compress a pickled response for storage."""
    return zlib.compress(data, COMPRESSION_LEVEL)


def decompress_payload(data: bytes) -> bytes:
    """Undo `compress_payload`.

    Raises:
        ValueError: The row is not compressed, which requests-cache treats as a cache miss.
    """
    try:
        return zlib.decompress(data)
    except zlib.error as error:
        raise ValueError(f"unreadable cache entry: {error}") from error


CACHE_SERIALIZER = requests_cache.SerializerPipeline(
    [*requests_cache.pickle_serializer.stages, requests_cache.Stage(dumps=compress_payload, loads=decompress_payload)],
    name="pickle+zlib",
    is_binary=True,
)
"""requests-cache's own pickle format, zlib-compressed on top. Its name and stage count are part of
every cache key: changing either starts the cache over, so bump CACHE_FORMAT_VERSION with it."""


def maintain_cache(cache: requests_cache.SQLiteCache, now: float) -> None:
    """Keep the cache file from growing without bound, and scrub rows an older format left unsafe.

    Drops responses that expired more than CACHE_RETENTION_SECONDS ago, with their redirect aliases, and
    VACUUMs once enough space is free. A file below CACHE_FORMAT_VERSION is emptied first, since none of
    its rows can be read again. Another process holding the file only postpones the work to the next run.

    Args:
        cache: The cache about to be installed.
        now: The current time, in epoch seconds.
    """
    responses, redirects = cache.responses.table_name, cache.redirects.table_name
    try:
        # A connection of our own: requests-cache's write path retries a lock forever.
        with closing(sqlite3.connect(cache.db_path, timeout=UPKEEP_LOCK_TIMEOUT_SECONDS)) as con:
            with con:
                if con.execute("PRAGMA user_version").fetchone()[0] < CACHE_FORMAT_VERSION:
                    con.execute(f"DELETE FROM {responses}")
                    con.execute(f"DELETE FROM {redirects}")
                    con.execute(f"PRAGMA user_version = {CACHE_FORMAT_VERSION}")
                con.execute(f"DELETE FROM {responses} WHERE expires <= ?", (round(now - CACHE_RETENTION_SECONDS),))
                con.execute(f"DELETE FROM {redirects} WHERE value NOT IN (SELECT key FROM {responses})")
            page_size, pages, free_pages = (
                con.execute(f"PRAGMA {name}").fetchone()[0] for name in ("page_size", "page_count", "freelist_count")
            )
            if free_pages * page_size >= VACUUM_MIN_FREE_BYTES and free_pages >= pages * VACUUM_MIN_FREE_SHARE:
                con.execute("VACUUM")
    except sqlite3.OperationalError as error:
        logger.debug("HTTP cache upkeep skipped: %s", error)


def remove_legacy_cache(legacy: Path, active: Path) -> int:
    """Delete the cache file an earlier version kept, unless it is the one in use.

    Args:
        legacy: The old cache file.
        active: The cache file this run uses.

    Returns:
        Bytes freed; 0 when there was nothing to remove.
    """
    if not legacy.exists() or legacy.resolve() == active.resolve():
        return 0
    freed = 0
    for path in (legacy, *(legacy.with_name(legacy.name + suffix) for suffix in LEGACY_CACHE_SIDECARS)):
        try:
            size = path.stat().st_size
            path.unlink()
        except FileNotFoundError:
            continue
        except OSError as error:
            logger.warning("Could not remove the old HTTP cache file %s: %s", path, error)
            continue
        freed += size
    return freed


def install_requests_cache(cache_destination: str, cache_ttl_hours: int) -> Path:
    """Install a persistent sqlite3 HTTP cache for all requests sessions.

    Caches all GET/POST responses, for at most REGISTRY_CACHE_TTL_SECONDS unless the host moves slower:
    EPSS scores, download counts and changelog IQ maintenance verdicts keep cache_ttl_hours hours. Subsequent
    scans of the same project skip those network calls when the data is still fresh. Responses are stored
    compressed, without credentials, keyed by the login they were fetched with (`login_scoped_key`), and
    `maintain_cache` prunes the file first.

    Args:
        cache_destination: The sqlite file to keep the cache in.
        cache_ttl_hours: How long daily-or-slower data stays fresh.

    Returns:
        The sqlite file the cache lives in.
    """
    cache = requests_cache.SQLiteCache(cache_destination, serializer=CACHE_SERIALIZER)
    maintain_cache(cache, time.time())
    registry_ttl = min(cache_ttl_hours * 3600, REGISTRY_CACHE_TTL_SECONDS)
    requests_cache.install_cache(
        backend=cache,
        expire_after=registry_ttl,
        urls_expire_after={
            # A maintenance verdict is measured weekly on the server, so a measured answer is as good as
            # any other cached read. Listed first: the first matching pattern wins, and only a 200 is
            # stored (allowable_codes), so a 202 "still measuring" is never replayed.
            "*changelogiq.dev/v1/*/maintenance*": cache_ttl_hours * 3600,
            # Keyed by its whole body, so a changed dependency set is a miss; one with a name still pending is
            # never stored (prepare_for_cache).
            "*changelogiq.dev/v1/*/bulk/packages/meta*": registry_ttl,
            # A changelog can carry a "temporarily unavailable" notice the API itself marks no-store.
            "*changelogiq.dev*": requests_cache.DO_NOT_CACHE,
            # Wheels are Range-read for METADATA only; never store one.
            WHEEL_URL: requests_cache.DO_NOT_CACHE,
            # Daily or slower data.
            # shortcut: matches the public hosts only, a mirror gets the registry TTL; read the
            # hosts from Settings if that costs real requests.
            "*api.first.org*": cache_ttl_hours * 3600,
            "*api.npmjs.org*": cache_ttl_hours * 3600,
            "*pypistats.org*": cache_ttl_hours * 3600,
        },
        allowable_methods=("GET", "POST"),
        allowable_codes=(200,),
        filter_fn=prepare_for_cache,
        key_fn=login_scoped_key,
    )
    return Path(cache.db_path)
