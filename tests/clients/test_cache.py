"""
Tests for install_requests_cache (ossiq.clients).
"""

import sqlite3
import zlib
from contextlib import closing
from pathlib import Path
from unittest.mock import ANY, patch

import pytest
import requests
import requests_cache
from requests_cache.policy.expiration import get_url_expiration

import ossiq.clients
from ossiq.adapters.api_npm import PackageRegistryApiNpm
from ossiq.clients import (
    CACHE_FORMAT_VERSION,
    CACHE_RETENTION_SECONDS,
    CACHE_SERIALIZER,
    REGISTRY_CACHE_TTL_SECONDS,
    WHEEL_URL,
    decompress_payload,
    install_requests_cache,
    login_scoped_key,
    maintain_cache,
    prepare_for_cache,
    remove_legacy_cache,
    trim_vary_header,
)
from ossiq.domain.common import RegistryCredential
from ossiq.settings import Settings


def test_install_requests_cache_sets_url_ttls(tmp_path):
    cache_file = tmp_path / "cache.sqlite3"
    with patch("ossiq.clients.requests_cache.install_cache") as install_cache:
        installed = install_requests_cache(str(cache_file), 24)

    install_cache.assert_called_once_with(
        backend=ANY,
        expire_after=REGISTRY_CACHE_TTL_SECONDS,
        urls_expire_after={
            # A weekly maintenance verdict is cached; it must come before the glob below, which wins otherwise.
            "*changelogiq.dev/v1/*/maintenance*": 24 * 3600,
            "*changelogiq.dev/v1/*/bulk/packages/meta*": REGISTRY_CACHE_TTL_SECONDS,
            # A changelog can carry a "temporarily unavailable" notice the API itself marks no-store.
            "*changelogiq.dev*": requests_cache.DO_NOT_CACHE,
            WHEEL_URL: requests_cache.DO_NOT_CACHE,
            "*api.first.org*": 24 * 3600,
            "*api.npmjs.org*": 24 * 3600,
            "*pypistats.org*": 24 * 3600,
        },
        allowable_methods=("GET", "POST"),
        allowable_codes=(200,),
        filter_fn=prepare_for_cache,
        key_fn=login_scoped_key,
    )
    backend = install_cache.call_args.kwargs["backend"]
    assert Path(backend.db_path) == cache_file == installed
    # requests-cache stores a copy of the pipeline, so compare by name.
    assert backend.responses.serializer.name == CACHE_SERIALIZER.name


@pytest.mark.parametrize(
    "url",
    [
        "https://files.pythonhosted.org/packages/ab/cd/demo-1.0-py3-none-any.whl",
        "https://gitlab.test/api/v4/projects/7/packages/pypi/files/abc/demo-1.0-py3-none-any.whl?sig=1",
    ],
)
def test_a_wheel_is_never_cached_but_its_metadata_file_is(tmp_path, url):
    with patch("ossiq.clients.requests_cache.install_cache") as install_cache:
        install_requests_cache(str(tmp_path / "cache.sqlite3"), 24)

    rules = install_cache.call_args.kwargs["urls_expire_after"]
    assert get_url_expiration(url, rules) == requests_cache.DO_NOT_CACHE
    assert get_url_expiration(url.replace(".whl", ".whl.metadata"), rules) is None


def make_response(vary: str | None) -> requests.Response:
    response = requests.Response()
    if vary is not None:
        response.headers["Vary"] = vary
    return response


def test_trim_vary_header_drops_auth_and_cookie_entries():
    response = make_response("Accept, Authorization, Cookie, X-Requested-With, Accept-Encoding")
    assert trim_vary_header(response) is True
    assert response.headers["Vary"] == "Accept, Accept-Encoding"


def test_trim_vary_header_removes_the_header_when_only_noise_remains():
    response = make_response("Authorization, Cookie")
    trim_vary_header(response)
    assert "Vary" not in response.headers


def test_trim_vary_header_is_a_noop_without_vary():
    response = make_response(None)
    assert trim_vary_header(response) is True
    assert "Vary" not in response.headers


# --- A login must never be replayed from, or recorded in, the cache ------------------


@pytest.fixture
def install_cache(tmp_path):
    """Install ossiq's real HTTP cache on a temp file; it is removed again after the test."""
    cache_file = tmp_path / "cache.sqlite3"

    def install():
        install_requests_cache(str(cache_file), 24)
        return cache_file

    yield install
    requests_cache.uninstall_cache()


def cached_payloads(cache_file) -> bytes:
    """Every stored response, decompressed: a scan of the raw file cannot see into compressed rows."""
    requests_cache.uninstall_cache()  # releases the sqlite file so everything is on disk
    with closing(sqlite3.connect(cache_file)) as con:
        rows = con.execute("SELECT value FROM responses").fetchall()
    return b"".join(decompress_payload(value) for (value,) in rows)


VARY = [None, "Accept-Encoding, Accept"]
"""No `Vary`, and the one registry.npmjs.org sends: requests-cache re-keys the stored request to check it."""


@pytest.mark.parametrize("vary", VARY)
def test_redirect_hops_are_stored_without_the_authorization_header(install_cache, httpserver, vary):
    cache_file = install_cache()
    # A renamed resource answers 301; requests follows it with the same Authorization header.
    httpserver.expect_request("/repos/a/old").respond_with_data(
        "", status=301, headers={"Location": httpserver.url_for("/repositories/1")}
    )
    httpserver.expect_request("/repositories/1").respond_with_json(
        {"full_name": "a/new"}, headers={"Vary": vary} if vary else None
    )
    headers = {"Authorization": "Bearer ghp_REDIRECTSECRET"}

    first = requests.get(httpserver.url_for("/repos/a/old"), headers=headers, timeout=5)
    again = requests.get(httpserver.url_for("/repos/a/old"), headers=headers, timeout=5)
    stored = cached_payloads(cache_file)

    assert first.history and not getattr(first, "from_cache", False)
    assert getattr(again, "from_cache", False)
    # Control: the hop itself is stored, so the scan looks where the token used to be.
    assert b"/repos/a/old" in stored
    assert b"ghp_REDIRECTSECRET" not in stored


def test_a_registry_token_never_reaches_the_cache_file_even_on_a_redirect_hop(install_cache, httpserver):
    cache_file = install_cache()
    # A same-host redirect keeps the Authorization header, so the hop is sent with the token.
    httpserver.expect_request("/repo/ok").respond_with_data(
        "", status=301, headers={"Location": httpserver.url_for("/repo/moved")}
    )
    httpserver.expect_request("/repo/moved").respond_with_json({"name": "ok", "dist-tags": {"latest": "1.0.0"}})
    credential = RegistryCredential("the line", "Bearer npm_REGISTRYSECRET")
    api = PackageRegistryApiNpm(
        Settings(npm_registry_url=httpserver.url_for("/repo")),
        {f"//{httpserver.host}:{httpserver.port}/": credential},
    )

    assert list(api.packages_info_batch(["ok"]).data) == ["ok"]
    stored = cached_payloads(cache_file)

    # Control: the hop itself is stored.
    assert b"/repo/ok" in stored
    assert b"npm_REGISTRYSECRET" not in stored


@pytest.mark.parametrize("vary", VARY)
def test_a_response_is_replayed_only_to_the_login_it_was_fetched_with(install_cache, httpserver, vary):
    install_cache()
    headers = {"Vary": vary} if vary else None
    httpserver.expect_ordered_request("/repo/pkg").respond_with_json({"name": "alice-sees-this"}, headers=headers)
    httpserver.expect_ordered_request("/repo/pkg").respond_with_json({"name": "bob-sees-this"}, headers=headers)
    httpserver.expect_ordered_request("/repo/pkg").respond_with_json({"name": "anonymous-sees-this"}, headers=headers)
    url = httpserver.url_for("/repo/pkg")

    alice = requests.get(url, headers={"Authorization": "Bearer alice"}, timeout=5)
    alice_again = requests.get(url, headers={"Authorization": "Bearer alice"}, timeout=5)
    bob = requests.get(url, headers={"Authorization": "Bearer bob"}, timeout=5)
    anonymous = requests.get(url, timeout=5)

    assert getattr(alice_again, "from_cache", False) and alice_again.json() == alice.json()
    assert bob.json() == {"name": "bob-sees-this"}
    assert anonymous.json() == {"name": "anonymous-sees-this"}


def test_the_key_tells_logins_apart():
    def key(url: str, token: str | None) -> str:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return login_scoped_key(requests.Request("GET", url, headers=headers).prepare())

    registry = "https://npm.corp.example/pkg"
    assert key(registry, "a") != key(registry, "b") != key(registry, None)
    assert key(registry, "a") == key(registry, "a")


def test_a_registry_response_stays_fresh_for_30_minutes_not_a_day(install_cache, httpserver):
    install_cache()
    httpserver.expect_request("/repo/pkg").respond_with_json({"name": "pkg"})

    response = requests.get(httpserver.url_for("/repo/pkg"), timeout=5)

    assert isinstance(response, requests_cache.OriginalResponse) and response.expires is not None
    assert (response.expires - response.created_at).total_seconds() == pytest.approx(REGISTRY_CACHE_TTL_SECONDS, abs=1)


@pytest.mark.parametrize(("item", "replayed"), [({"status": "ok"}, True), ({"status": "pending"}, False)])
def test_a_bulk_answer_is_replayed_only_once_no_name_is_pending(install_cache, httpserver, item, replayed):
    install_cache()
    path = "/v1/npm/bulk/packages/meta"
    httpserver.expect_request(path, method="POST").respond_with_json({"results": {"react": item}})

    for _ in range(2):
        requests.post(httpserver.url_for(path), json={"packages": ["react"]}, timeout=5)

    assert len(httpserver.log) == (1 if replayed else 2)


def test_stored_responses_are_compressed(install_cache, httpserver):
    cache_file = install_cache()
    httpserver.expect_request("/packument").respond_with_json({"versions": {f"1.0.{i}": {} for i in range(500)}})

    requests.get(httpserver.url_for("/packument"), timeout=5)
    requests_cache.uninstall_cache()
    with closing(sqlite3.connect(cache_file)) as con:
        (value,) = con.execute("SELECT value FROM responses").fetchone()

    assert requests_cache.pickle_serializer.loads(zlib.decompress(value)).url.endswith("/packument")


def test_a_row_written_before_compression_is_a_cache_miss_not_a_crash(tmp_path):
    cache = sqlite_cache(tmp_path)
    old_row = requests_cache.pickle_serializer.dumps(requests_cache.CachedResponse(url="https://example.org/a"))
    assert isinstance(old_row, bytes)
    put_rows(cache, {"old": None}, value=old_row)

    assert cache.get_response("old") is None


NOW = 2_000_000_000
DAY = 24 * 3600


def sqlite_cache(tmp_path) -> requests_cache.SQLiteCache:
    return requests_cache.SQLiteCache(tmp_path / "cache.sqlite3", serializer=CACHE_SERIALIZER)


def current_cache(tmp_path) -> requests_cache.SQLiteCache:
    """A cache already maintained once, so it is at CACHE_FORMAT_VERSION and only the purge applies."""
    cache = sqlite_cache(tmp_path)
    maintain_cache(cache, NOW)
    return cache


def put_rows(
    cache: requests_cache.SQLiteCache,
    expires: dict[str, int | None],
    redirects: dict[str, str] | None = None,
    value: bytes = b"x",
) -> None:
    with cache.responses.connection(commit=True) as con:
        con.executemany(
            "INSERT INTO responses (key, value, expires) VALUES (?, ?, ?)",
            [(key, value, when) for key, when in expires.items()],
        )
        con.executemany("INSERT INTO redirects (key, value) VALUES (?, ?)", list((redirects or {}).items()))


def stored(cache: requests_cache.SQLiteCache) -> tuple[set[str], dict[str, str]]:
    with cache.responses.connection() as con:
        keys = {key for (key,) in con.execute("SELECT key FROM responses")}
        aliases = dict(con.execute("SELECT key, value FROM redirects").fetchall())
    return keys, aliases


def user_version(cache: requests_cache.SQLiteCache) -> int:
    with cache.responses.connection() as con:
        return con.execute("PRAGMA user_version").fetchone()[0]


def test_maintain_cache_empties_a_file_written_by_an_older_format(tmp_path):
    cache = sqlite_cache(tmp_path)
    put_rows(cache, {"redirected": NOW + DAY, "plain": NOW + DAY}, redirects={"alias": "redirected"})

    maintain_cache(cache, NOW)

    assert stored(cache) == (set(), {})
    assert user_version(cache) == CACHE_FORMAT_VERSION


def test_maintain_cache_keeps_redirected_responses_written_by_the_current_format(tmp_path):
    cache = current_cache(tmp_path)
    put_rows(cache, {"redirected": NOW + DAY}, redirects={"alias": "redirected"})

    maintain_cache(cache, NOW)

    assert stored(cache) == ({"redirected"}, {"alias": "redirected"})


def test_maintain_cache_drops_responses_expired_beyond_the_retention(tmp_path):
    cache = current_cache(tmp_path)
    put_rows(
        cache,
        {
            "past_retention": NOW - CACHE_RETENTION_SECONDS,
            "within_retention": NOW - CACHE_RETENTION_SECONDS + 1,
            "fresh": NOW + DAY,
            "no_expiry": None,
        },
        redirects={"alias_gone": "past_retention", "alias_kept": "fresh"},
    )

    maintain_cache(cache, NOW)

    assert stored(cache) == ({"within_retention", "fresh", "no_expiry"}, {"alias_kept": "fresh"})


def test_maintain_cache_vacuums_once_enough_space_is_free(tmp_path, monkeypatch):
    monkeypatch.setattr(ossiq.clients, "VACUUM_MIN_FREE_BYTES", 0)
    cache = current_cache(tmp_path)
    put_rows(cache, {f"old{i}": NOW - 2 * CACHE_RETENTION_SECONDS for i in range(200)}, value=b"x" * 10_000)
    before = Path(cache.db_path).stat().st_size

    maintain_cache(cache, NOW)

    assert Path(cache.db_path).stat().st_size < before / 10


def test_maintain_cache_leaves_the_file_size_below_the_vacuum_threshold(tmp_path):
    cache = current_cache(tmp_path)
    put_rows(cache, {f"old{i}": NOW - 2 * CACHE_RETENTION_SECONDS for i in range(200)}, value=b"x" * 10_000)
    before = Path(cache.db_path).stat().st_size

    maintain_cache(cache, NOW)

    assert stored(cache) == (set(), {})
    assert Path(cache.db_path).stat().st_size == before


def test_maintain_cache_skips_a_file_another_process_is_writing(tmp_path, monkeypatch):
    monkeypatch.setattr(ossiq.clients, "UPKEEP_LOCK_TIMEOUT_SECONDS", 0.05)
    cache = current_cache(tmp_path)
    put_rows(cache, {"past_retention": NOW - 2 * CACHE_RETENTION_SECONDS})
    with closing(sqlite3.connect(cache.db_path, isolation_level=None)) as other:
        other.execute("BEGIN EXCLUSIVE")
        maintain_cache(cache, NOW)
        other.execute("ROLLBACK")

    assert stored(cache) == ({"past_retention"}, {})


def test_remove_legacy_cache_deletes_the_file_and_its_sqlite_siblings(tmp_path):
    legacy = tmp_path / "old" / "cache.sqlite3"
    legacy.parent.mkdir()
    legacy.write_bytes(b"x" * 100)
    (legacy.parent / "cache.sqlite3-wal").write_bytes(b"x" * 10)
    (legacy.parent / "calibrate-cache.sqlite3").write_bytes(b"x")
    (legacy.parent / "config").write_text("OSSIQ_COOLDOWN_PERIOD=3\n")

    freed = remove_legacy_cache(legacy, tmp_path / "new" / "cache.sqlite3")

    assert freed == 110
    assert sorted(path.name for path in legacy.parent.iterdir()) == ["calibrate-cache.sqlite3", "config"]


def test_remove_legacy_cache_keeps_the_file_in_use(tmp_path):
    legacy = tmp_path / "cache.sqlite3"
    legacy.write_bytes(b"x")

    assert remove_legacy_cache(legacy, tmp_path / "." / "cache.sqlite3") == 0
    assert legacy.exists()


def test_remove_legacy_cache_without_a_file_frees_nothing(tmp_path):
    assert remove_legacy_cache(tmp_path / "cache.sqlite3", tmp_path / "new.sqlite3") == 0
