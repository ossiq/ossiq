# pylint: disable=protected-access
"""
Strawman tests for BatchClient in ossiq.clients.batch.

These tests specify the desired behaviour of the batch client's:
  - chunking and parallelism
  - retry with exponential backoff + jitter
  - 429 rate-limit coordination (deadlock-safe Event Gate)
  - ChunkResult success/failure wrapping
  - shutdown / abort signal
  - result mapping and partial-failure resilience
"""

import threading
import time
from unittest.mock import MagicMock, call, patch

import pytest
import requests

from ossiq.clients.batch import (
    MAX_POLL_SECONDS,
    BatchClient,
    BatchRunSummary,
    BatchStrategy,
    BatchStrategySettings,
    ChunkResult,
    is_rate_limit_response,
)
from ossiq.domain.common import DataSourceStatus, DegradeReason, RateLimitBudget
from ossiq.domain.github_auth import RAISE_LIMIT_ADVICE

# Capture the real time.sleep before any test patches it on the shared module object.
# patch("ossiq.clients.batch.time.sleep") replaces sleep on the same module object
# that `time` refers to here, so calling time.sleep() inside a mock would recurse.
_real_sleep = time.sleep

# ---------------------------------------------------------------------------
# Test infrastructure
# ---------------------------------------------------------------------------

FAKE_URL = "https://fake.api/batch"


class FakeBatchStrategy(BatchStrategy):
    """
    Minimal concrete strategy used across all tests.

    The session is injected so individual tests can control HTTP responses
    via session.post.side_effect / session.post.return_value.
    """

    def __init__(
        self,
        session: MagicMock | None = None,
        chunk_size: int = 3,
        max_retries: int = 3,
        abort_on_unauthorized: bool = False,
        unauthorized_quorum: int = 0,
        max_workers: int = 3,
    ):
        self.session = session or MagicMock()
        self._config = BatchStrategySettings(
            chunk_size=chunk_size,
            max_retries=max_retries,
            max_workers=max_workers,
            request_timeout=10,
            abort_on_unauthorized=abort_on_unauthorized,
            unauthorized_quorum=unauthorized_quorum,
        )

    @property
    def config(self) -> BatchStrategySettings:
        return self._config

    def prepare_item(self, item):
        return item

    def perform_request(self, chunk: list) -> requests.Response:
        return self.session.post(FAKE_URL, json={"items": chunk}, timeout=self._config.request_timeout)

    def process_response(self, source_items: list, response: ChunkResult):
        # Unwrap so test assertions can use plain dicts, not ChunkResult objects.
        return response.data[0] if response.data else None


def make_response(status: int, body: dict, headers: dict | None = None) -> MagicMock:
    """Build a mock requests.Response with status, json body, and headers."""
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status
    resp.json.return_value = body
    resp.headers = headers or {}
    if status >= 400:
        resp.raise_for_status.side_effect = requests.HTTPError(response=resp)
    else:
        resp.raise_for_status.return_value = None
    return resp


def make_strategy(
    session: MagicMock | None = None,
    chunk_size: int = 3,
    max_retries: int = 3,
    abort_on_unauthorized: bool = False,
    unauthorized_quorum: int = 0,
    max_workers: int = 3,
) -> FakeBatchStrategy:
    return FakeBatchStrategy(
        session=session,
        chunk_size=chunk_size,
        max_retries=max_retries,
        abort_on_unauthorized=abort_on_unauthorized,
        unauthorized_quorum=unauthorized_quorum,
        max_workers=max_workers,
    )


def make_client(strategy: FakeBatchStrategy | None = None) -> BatchClient:
    return BatchClient(strategy or make_strategy())


def collect(generator) -> list:
    """Drain a generator into a list."""
    return list(generator)


# ---------------------------------------------------------------------------
# A. Chunking
# ---------------------------------------------------------------------------


class TestBatchClientChunking:
    def test_empty_input_yields_nothing_and_makes_no_requests(self):
        """run_batch on an empty list must be a no-op."""
        # Arrange
        strategy = make_strategy()
        client = make_client(strategy)

        # Act
        results = collect(client.run_batch([]))

        # Assert
        assert results == []
        strategy.session.post.assert_not_called()

    def test_items_smaller_than_chunk_size_sends_one_request(self):
        """2 items with chunk_size=3 → exactly 1 POST."""
        # Arrange
        session = MagicMock()
        session.post.return_value = make_response(200, {"ok": True})
        client = make_client(make_strategy(session, chunk_size=3))

        # Act
        collect(client.run_batch([1, 2]))

        # Assert
        assert session.post.call_count == 1

    def test_items_equal_to_chunk_size_sends_one_request(self):
        """3 items with chunk_size=3 → exactly 1 POST (no off-by-one)."""
        # Arrange
        session = MagicMock()
        session.post.return_value = make_response(200, {"ok": True})
        client = make_client(make_strategy(session, chunk_size=3))

        # Act
        collect(client.run_batch([1, 2, 3]))

        # Assert
        assert session.post.call_count == 1

    def test_items_larger_than_chunk_size_splits_into_multiple_chunks(self):
        """7 items with chunk_size=3 → 3 POSTs (chunks of 3, 3, 1)."""
        # Arrange
        session = MagicMock()
        session.post.return_value = make_response(200, {})
        client = make_client(make_strategy(session, chunk_size=3))

        # Act
        collect(client.run_batch(list(range(7))))

        # Assert
        assert session.post.call_count == 3

    def test_perform_request_receives_prepared_items(self):
        """prepare_item output (not the original item) must reach perform_request."""
        # Arrange
        session = MagicMock()
        session.post.return_value = make_response(200, {})

        class UpperStrategy(FakeBatchStrategy):
            def prepare_item(self, item):
                return item.upper()

        client = make_client(UpperStrategy(session=session, chunk_size=5))

        # Act
        collect(client.run_batch(["a", "b"]))

        # Assert
        called_body = session.post.call_args[1]["json"]
        assert called_body == {"items": ["A", "B"]}

    def test_original_chunk_passed_to_process_response_is_a_list(self):
        """
        original_chunk stored in future_to_chunk must be a list (not a tuple
        from batched()) so process_response implementors get a consistent type.
        """
        # Arrange
        session = MagicMock()
        session.post.return_value = make_response(200, {"x": 1})
        received_source_items = []

        class TrackingStrategy(FakeBatchStrategy):
            def process_response(self, source_items, response):
                received_source_items.append(type(source_items))
                return super().process_response(source_items, response)

        client = make_client(TrackingStrategy(session=session, chunk_size=10))

        # Act
        collect(client.run_batch([1, 2]))

        # Assert
        assert received_source_items == [list]


# ---------------------------------------------------------------------------
# B. Retry on transient errors
# ---------------------------------------------------------------------------


class TestBatchClientRetry:
    def test_retries_on_timeout_then_succeeds(self):
        """A single Timeout followed by a 200 → result is yielded."""
        # Arrange
        session = MagicMock()
        session.post.side_effect = [requests.Timeout, make_response(200, {"data": 1})]
        client = make_client(make_strategy(session))

        # Act
        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch([1]))

        # Assert
        assert results == [{"data": 1}]
        assert session.post.call_count == 2

    def test_retries_on_connection_error_then_succeeds(self):
        """ConnectionError on first attempt, success on second."""
        # Arrange
        session = MagicMock()
        session.post.side_effect = [requests.ConnectionError, make_response(200, {"data": 2})]
        client = make_client(make_strategy(session))

        # Act
        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch([1]))

        # Assert
        assert results == [{"data": 2}]

    def test_retries_on_5xx_then_succeeds(self):
        """A 500 response (raises HTTPError) retries and eventually succeeds."""
        # Arrange
        session = MagicMock()
        session.post.side_effect = [make_response(500, {}), make_response(200, {"data": 3})]
        client = make_client(make_strategy(session))

        # Act
        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch([1]))

        # Assert
        assert results == [{"data": 3}]

    def test_exhausts_retries_and_yields_nothing(self):
        """Permanent failure yields nothing and does not raise."""
        # Arrange
        session = MagicMock()
        session.post.side_effect = requests.Timeout
        client = make_client(make_strategy(session, max_retries=3))

        # Act
        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch([1]))

        # Assert
        assert results == []
        assert session.post.call_count == 3  # tried max_retries times

    def test_exponential_backoff_sleep_durations_with_jitter(self):
        """
        Sleep durations are 3^attempt + jitter(0..0.2*base).
        For max_retries=3 there are 2 sleeps (last attempt skips sleep).
        Assert ranges rather than exact values since jitter is random.
        """
        # Arrange
        session = MagicMock()
        session.post.side_effect = requests.Timeout
        client = make_client(make_strategy(session, max_retries=3))
        sleep_args = []

        def capture_sleep(duration):
            sleep_args.append(duration)

        # Act
        with patch("ossiq.clients.batch.time.sleep", side_effect=capture_sleep):
            collect(client.run_batch([1]))

        # Assert: 2 sleeps (attempt 0 and 1; attempt 2 is the last, no sleep)
        assert len(sleep_args) == 2
        assert 1.0 <= sleep_args[0] < 1.2  # base=3^0=1, jitter up to 0.2
        assert 3.0 <= sleep_args[1] < 3.6  # base=3^1=3, jitter up to 0.6

    def test_4xx_is_permanent_failure_no_retry(self):
        """A 4xx response (e.g. 422) must be treated as a permanent failure with no retry."""
        session = MagicMock()
        session.post.return_value = make_response(422, {"error": "unprocessable"})
        client = make_client(make_strategy(session, max_retries=3))

        results = collect(client.run_batch([1]))

        assert results == []
        assert session.post.call_count == 1  # no retry — permanent failure

    def test_401_is_permanent_failure_no_retry(self):
        """401 Unauthorized must be a permanent failure (not retried, not passed to process_response)."""
        session = MagicMock()
        session.post.return_value = make_response(401, {"error": "unauthorized"})
        client = make_client(make_strategy(session, max_retries=3))

        results = collect(client.run_batch([1]))

        assert results == []
        assert session.post.call_count == 1

    def test_401_stops_the_run_when_the_strategy_asks_for_it(self):
        """A refused token fails every request, so only the chunks already in flight (max_workers) are paid for."""
        session = MagicMock()
        session.post.return_value = make_response(401, {"error": "unauthorized"})
        client = make_client(make_strategy(session, chunk_size=1, abort_on_unauthorized=True))

        results = collect(client.run_batch(list(range(10))))

        assert results == []
        assert session.post.call_count <= 3
        assert client.last_summary.failures[0][0] == DegradeReason.UNAUTHORIZED

    def test_401_does_not_stop_the_run_by_default(self):
        """A registry can refuse one private package and serve the rest."""
        session = MagicMock()
        session.post.return_value = make_response(401, {"error": "unauthorized"})
        client = make_client(make_strategy(session, chunk_size=1))

        collect(client.run_batch(list(range(10))))

        assert session.post.call_count == 10

    def test_200_is_success(self):
        """200 OK must produce a successful ChunkResult."""
        session = MagicMock()
        session.post.return_value = make_response(200, {"data": 42})
        client = make_client(make_strategy(session))

        results = collect(client.run_batch([1]))

        assert results == [{"data": 42}]

    def test_201_is_success(self):
        """201 Created must also be treated as success."""
        session = MagicMock()
        resp = make_response(200, {"created": True})
        resp.status_code = 201
        session.post.return_value = resp
        client = make_client(make_strategy(session))

        results = collect(client.run_batch([1]))

        assert results == [{"created": True}]

    def test_failed_chunk_does_not_poison_successful_chunk(self):
        """When one chunk always fails, results from other chunks are still yielded."""

        # Arrange
        def post_side_effect(url, json, timeout):
            # The chunk containing item 99 always fails; others succeed.
            if 99 in json["items"]:
                raise requests.Timeout
            return make_response(200, {"items": json["items"]})

        session = MagicMock()
        session.post.side_effect = post_side_effect
        client = make_client(make_strategy(session, chunk_size=3))

        # Act — 7 items, chunk_size=3 → chunks [0,1,2], [3,4,5], [99]
        items = list(range(6)) + [99]
        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch(items))

        # Assert — two successful chunks yielded; the failing one did not
        assert len(results) == 2


# ---------------------------------------------------------------------------
# C. 429 Rate-limit coordination
# ---------------------------------------------------------------------------


class TestBatchClient429:
    def test_429_closes_gate_then_reopens_after_sleep(self):
        """
        After a 429, the gate must be closed (red) for all sleep(1) iterations
        and open (green) once the sleep loop completes.
        """
        # Arrange
        client = make_client()
        gate_during_sleep = []

        def fake_sleep(duration):
            gate_during_sleep.append(client._gate.is_set())

        resp_429 = make_response(429, {}, headers={"Retry-After": "3"})

        with patch("ossiq.clients.batch.time.sleep", side_effect=fake_sleep):
            client._handle_rate_limit(resp_429)

        # Assert: gate was closed throughout the sleep loop, open afterwards
        assert len(gate_during_sleep) == 3
        assert all(v is False for v in gate_during_sleep)
        assert client._gate.is_set()

    def test_retry_after_header_is_respected(self):
        """Retry-After: 45 header → 45 individual sleep(1) calls."""
        # Arrange
        client = make_client()
        resp_429 = make_response(429, {}, headers={"Retry-After": "45"})

        with patch("ossiq.clients.batch.time.sleep") as mock_sleep:
            client._handle_rate_limit(resp_429)

        assert mock_sleep.call_count == 45
        assert all(c == call(1) for c in mock_sleep.call_args_list)

    def test_default_backoff_when_no_retry_after_header(self):
        """No Retry-After header → 30 sleep(1) calls (default fallback)."""
        # Arrange
        client = make_client()
        resp_429 = make_response(429, {}, headers={})

        with patch("ossiq.clients.batch.time.sleep") as mock_sleep:
            client._handle_rate_limit(resp_429)

        assert mock_sleep.call_count == 30
        assert all(c == call(1) for c in mock_sleep.call_args_list)

    def test_lock_is_released_before_sleep(self):
        """
        _lock must NOT be held when time.sleep is called.
        Verifies the "no I/O while holding lock" principle.
        """
        # Arrange
        client = make_client()
        lock_held_during_sleep = []

        def fake_sleep(duration):
            lock_held_during_sleep.append(client._lock.locked())

        resp_429 = make_response(429, {}, headers={"Retry-After": "2"})

        with patch("ossiq.clients.batch.time.sleep", side_effect=fake_sleep):
            client._handle_rate_limit(resp_429)

        assert all(v is False for v in lock_held_during_sleep), "Lock was still held during sleep!"

    def test_only_one_thread_sleeps_on_concurrent_429s(self):
        """
        When two threads receive 429 at the same moment only ONE thread
        should call time.sleep (the election winner).  The loser waits at
        _gate.wait() instead.

        patch is applied at the test level (outside threads) because
        unittest.mock.patch is not thread-safe when used inside thread
        functions — concurrent __enter__/__exit__ calls can corrupt the
        patched attribute.
        """
        # Arrange
        client = make_client()
        sleep_count = []
        sleep_lock = threading.Lock()
        barrier = threading.Barrier(2)

        def fake_sleep(duration):
            # Real delay ensures Thread 1 is still inside the sleep loop when
            # Thread 2 acquires the lock and sees the gate is closed, preventing
            # Thread 2 from starting a second election cycle.
            _real_sleep(0.005)
            with sleep_lock:
                sleep_count.append(1)

        resp_429 = make_response(429, {}, headers={"Retry-After": "1"})

        def call_handle():
            barrier.wait()  # synchronise both threads at the same moment
            client._handle_rate_limit(resp_429)

        with patch("ossiq.clients.batch.time.sleep", side_effect=fake_sleep):
            t1 = threading.Thread(target=call_handle)
            t2 = threading.Thread(target=call_handle)
            t1.start()
            t2.start()
            t1.join(timeout=5)
            t2.join(timeout=5)

        # Assert: exactly one sleep happened
        assert sum(sleep_count) == 1

    def test_lock_timeout_falls_back_to_gate_wait(self):
        """
        If _lock.acquire times out (returns False), the thread must NOT sleep.
        Instead, it must wait on _gate.wait() for whoever holds the lock.

        CPython's _thread.lock.acquire is a C-level slot and cannot be
        patched via patch.object.  We replace client._lock with a pure-Python
        MagicMock that returns False from acquire(), which is equivalent.
        """
        # Arrange
        client = make_client()

        # Replace the real lock with a mock whose acquire always "times out".
        fake_lock = MagicMock()
        fake_lock.acquire.return_value = False
        client._lock = fake_lock

        # Gate is already closed — simulate another thread having won the election.
        client._gate.clear()

        gate_waited = []

        def fake_gate_wait(timeout=None):
            gate_waited.append(True)
            client._gate.set()  # unblock immediately so test doesn't hang
            return True

        resp_429 = make_response(429, {}, headers={})

        with (
            patch.object(client._gate, "wait", side_effect=fake_gate_wait),
            patch("ossiq.clients.batch.time.sleep") as mock_sleep,
        ):
            client._handle_rate_limit(resp_429)

        # Assert: no sleep, but gate was waited on
        mock_sleep.assert_not_called()
        assert gate_waited, "Expected _gate.wait() to be called when lock timed out"

    def test_requests_resume_after_gate_reopens(self):
        """
        After a 429 pause, the client must retry the chunk and yield
        the result once the gate is open again.
        """
        # Arrange
        session = MagicMock()
        resp_429 = make_response(429, {}, headers={"Retry-After": "1"})
        resp_ok = make_response(200, {"result": "ok"})
        session.post.side_effect = [resp_429, resp_ok]
        client = make_client(make_strategy(session))

        # Act
        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch([1]))

        # Assert
        assert results == [{"result": "ok"}]
        assert session.post.call_count == 2

    def test_zero_remaining_sets_abort_and_does_not_sleep(self):
        """x-ratelimit-remaining: 0 → abort set, gate open, no sleep.

        Unlike a normal 429 (which closes the gate and sleeps), the hard-limit
        path must open the gate immediately, set _abort, and skip sleep entirely.
        """
        # Arrange
        client = make_client()
        resp = make_response(429, {}, headers={"x-ratelimit-remaining": "0"})

        # Act
        with patch("ossiq.clients.batch.time.sleep") as mock_sleep:
            client._handle_rate_limit(resp)

        # Assert
        assert client._abort.is_set(), "_abort must be set on quota exhaustion"
        assert client._gate.is_set(), "_gate must be open (not left closed)"
        mock_sleep.assert_not_called()

    def test_zero_remaining_logs_how_to_raise_the_limit_for_any_machine(self, caplog):
        """A container cannot hold a login, so the advice leads with the token and offers `auth login` only
        where a keyring exists."""
        client = make_client()
        resp = make_response(429, {}, headers={"x-ratelimit-remaining": "0"})

        with patch("ossiq.clients.batch.time.sleep"), caplog.at_level("WARNING", logger="ossiq.clients.batch"):
            client._handle_rate_limit(resp)

        assert RAISE_LIMIT_ADVICE in caplog.text

    def test_zero_remaining_via_run_batch_yields_nothing(self):
        """429 with x-ratelimit-remaining: 0 during run_batch → empty results.

        The worker calls _handle_rate_limit which sets _abort; on the next
        retry-loop iteration the worker checks _abort and returns [] immediately.
        """
        # Arrange
        session = MagicMock()
        resp_zero = make_response(429, {}, headers={"x-ratelimit-remaining": "0"})
        session.post.return_value = resp_zero
        client = make_client(make_strategy(session, max_retries=3))

        # Act
        results = collect(client.run_batch([1]))

        # Assert
        assert results == []
        assert client._abort.is_set()
        # Only 1 HTTP call — the abort prevents any retry
        assert session.post.call_count == 1


# ---------------------------------------------------------------------------
# C2. 403 classification — only header-confirmed rate limits pause the batch
# ---------------------------------------------------------------------------


class TestIsRateLimitResponse:
    @pytest.mark.parametrize(
        "status,headers,expected",
        [
            (429, {}, True),
            (403, {"Retry-After": "60"}, True),
            (403, {"x-ratelimit-remaining": "0"}, True),
            (403, {}, False),  # org PAT restrictions, blocked repos: a plain failure
            (403, {"x-ratelimit-remaining": "4999"}, False),
            (200, {}, False),
        ],
        ids=[
            "429_is_rate_limit",
            "403_with_retry_after_is_rate_limit",
            "403_with_zero_remaining_is_rate_limit",
            "bare_403_is_not_rate_limit",
            "403_with_nonzero_remaining_is_not_rate_limit",
            "200_is_not_rate_limit",
        ],
    )
    def test_is_rate_limit_response(self, status: int, headers: dict, expected: bool):
        assert is_rate_limit_response(make_response(status, {}, headers=headers)) is expected


class TestBatchClient403:
    def test_bare_403_is_permanent_failure_no_retry_no_pause(self):
        """A 403 without rate-limit headers must not pause all threads or retry.

        Regression test: a single forbidden repo used to trigger a global
        30-second pause ('429 Rate Limit!') and two retries, stalling the scan.
        """
        session = MagicMock()
        session.post.return_value = make_response(403, {"message": "Forbidden"})
        client = make_client(make_strategy(session, max_retries=3))

        with patch("ossiq.clients.batch.time.sleep") as mock_sleep:
            results = collect(client.run_batch([1]))

        assert results == []
        assert session.post.call_count == 1  # no retry — permanent failure
        mock_sleep.assert_not_called()  # no global pause
        assert not client._abort.is_set()

    def test_403_with_retry_after_pauses_and_retries(self):
        """A 403 carrying Retry-After is a genuine rate limit: pause, retry, succeed."""
        session = MagicMock()
        session.post.side_effect = [
            make_response(403, {}, headers={"Retry-After": "1"}),
            make_response(200, {"result": "ok"}),
        ]
        client = make_client(make_strategy(session))

        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch([1]))

        assert results == [{"result": "ok"}]
        assert session.post.call_count == 2

    def test_403_with_zero_remaining_aborts(self):
        """A 403 with x-ratelimit-remaining: 0 is quota exhaustion → abort, no retry."""
        session = MagicMock()
        session.post.return_value = make_response(403, {}, headers={"x-ratelimit-remaining": "0"})
        client = make_client(make_strategy(session, max_retries=3))

        results = collect(client.run_batch([1]))

        assert results == []
        assert client._abort.is_set()
        assert session.post.call_count == 1


# ---------------------------------------------------------------------------
# D. ChunkResult wrapping
# ---------------------------------------------------------------------------


class TestChunkResult:
    def test_success_result_has_correct_fields(self):
        """A 200 response produces ChunkResult(success=True, data=[body])."""
        # Arrange
        session = MagicMock()
        session.post.return_value = make_response(200, {"key": "value"})
        strategy = make_strategy(session)
        client = make_client(strategy)

        # Act
        result = client._fetch_chunk([1], strategy)

        # Assert
        assert isinstance(result, ChunkResult)
        assert result.success is True
        assert result.data == [{"key": "value"}]
        assert result.error is None

    def test_failure_result_has_correct_fields(self):
        """Exhausted retries produce ChunkResult(success=False) with error and message."""
        # Arrange
        session = MagicMock()
        session.post.side_effect = requests.Timeout  # use class so MagicMock raises a fresh instance
        strategy = make_strategy(session, max_retries=2)
        client = make_client(strategy)

        # Act
        with patch("ossiq.clients.batch.time.sleep"):
            result = client._fetch_chunk([1], strategy)

        # Assert
        assert isinstance(result, ChunkResult)
        assert result.success is False
        assert isinstance(result.error, requests.Timeout)
        assert result.message is not None and "Max retries" in result.message

    def test_abort_before_first_attempt_returns_empty_list(self):
        """When _abort is set before _fetch_chunk runs, it returns [] immediately."""
        # Arrange
        strategy = make_strategy()
        client = make_client(strategy)
        client._abort.set()

        # Act
        result = client._fetch_chunk([1], strategy)

        # Assert
        assert result == []
        strategy.session.post.assert_not_called()

    def test_zero_max_retries_returns_failure_chunk_result(self):
        """max_retries=0 means the for-loop never executes; returns a failure ChunkResult."""
        # Arrange
        strategy = make_strategy(max_retries=0)
        client = make_client(strategy)

        # Act
        result = client._fetch_chunk([1], strategy)

        # Assert — not None, not [], a proper failure result
        assert isinstance(result, ChunkResult)
        assert result.success is False


# ---------------------------------------------------------------------------
# E. Shutdown / abort
# ---------------------------------------------------------------------------


class TestBatchClientShutdown:
    def test_shutdown_sets_abort_and_opens_gate(self):
        """shutdown() must set _abort and ensure _gate is open (unblocks waiters)."""
        # Arrange
        client = make_client()
        client._gate.clear()  # simulate a closed gate

        # Act
        client.shutdown()

        # Assert
        assert client._abort.is_set()
        assert client._gate.is_set()

    def test_shutdown_prevents_run_batch_from_consuming_source(self):
        strategy = make_strategy()
        client = make_client(strategy)
        consumed = []
        items = (consumed.append(item) or item for item in range(100))
        client.shutdown()

        assert collect(client.run_batch(items)) == []
        assert consumed == []
        strategy.session.post.assert_not_called()

    def test_abort_interrupts_rate_limit_sleep(self):
        """
        shutdown() called while the winner thread is sleeping during a rate-limit
        pause must break out of the sleep loop early (fewer than wait_time iterations).
        """
        # Arrange
        client = make_client()
        sleep_count = []
        sleep_started = threading.Event()

        def fake_sleep(duration):
            sleep_count.append(1)
            sleep_started.set()
            # Real delay gives the main thread time to call shutdown() between ticks,
            # since otherwise all 60 iterations complete before Python yields the GIL.
            _real_sleep(0.005)

        resp_429 = make_response(429, {}, headers={"Retry-After": "60"})

        def do_handle():
            client._handle_rate_limit(resp_429)

        with patch("ossiq.clients.batch.time.sleep", side_effect=fake_sleep):
            t = threading.Thread(target=do_handle)
            t.start()
            sleep_started.wait(timeout=2)  # wait until first tick fires
            client.shutdown()  # abort mid-sleep
            t.join(timeout=2)

        # Assert: far fewer than 60 sleep(1) calls happened
        assert len(sleep_count) < 60


# ---------------------------------------------------------------------------
# F. Strategy-controlled follow-up work
# ---------------------------------------------------------------------------


class FollowUpStrategy(FakeBatchStrategy):
    def next_items(self, source_items, response):  # noqa: ARG002
        return response.data[0].get("next_items", [])


class TestBatchClientPagination:
    def test_follows_next_page_token_until_exhausted(self):
        session = MagicMock()
        session.post.side_effect = [
            make_response(200, {"results": ["a"], "next_items": ["tok-1"]}),
            make_response(200, {"results": ["b"], "next_items": ["tok-2"]}),
            make_response(200, {"results": ["c"]}),
        ]
        client = make_client(FollowUpStrategy(session=session, chunk_size=1))

        results = collect(client.run_batch([1]))

        assert session.post.call_count == 3
        assert [result["results"] for result in results] == [["a"], ["b"], ["c"]]
        assert session.post.call_args_list[1].kwargs["json"] == {"items": ["tok-1"]}
        assert session.post.call_args_list[2].kwargs["json"] == {"items": ["tok-2"]}

    def test_chunks_multiple_follow_up_items(self):
        session = MagicMock()
        session.post.side_effect = [
            make_response(200, {"results": ["a"], "next_items": ["tok-1", "tok-2"]}),
            make_response(200, {"results": ["b"]}),
        ]
        client = make_client(FollowUpStrategy(session=session, chunk_size=2))

        results = collect(client.run_batch([1]))

        assert [result["results"] for result in results] == [["a"], ["b"]]
        assert session.post.call_args_list[1].kwargs["json"] == {"items": ["tok-1", "tok-2"]}


# ---------------------------------------------------------------------------
# G. Result mapping
# ---------------------------------------------------------------------------


class TestBatchClientResultMapping:
    def test_process_response_called_with_source_items_and_chunk_result(self):
        """process_response must receive the original_chunk list and a ChunkResult."""
        # Arrange
        session = MagicMock()
        session.post.return_value = make_response(200, {"raw": True})
        received_calls = []

        class TrackingStrategy(FakeBatchStrategy):
            def process_response(self, source_items, response: ChunkResult):
                received_calls.append((source_items, response))
                return response.data[0] if response.data else None

        strategy = TrackingStrategy(session=session, chunk_size=10)
        client = make_client(strategy)

        # Act
        collect(client.run_batch([1, 2]))

        # Assert
        assert len(received_calls) == 1
        source, resp = received_calls[0]
        assert source == [1, 2]
        assert isinstance(resp, ChunkResult)
        assert resp.success is True
        assert resp.data == [{"raw": True}]

    def test_results_from_multiple_chunks_are_all_yielded(self):
        """Results from every chunk must appear in the final output."""
        # Arrange
        session = MagicMock()
        session.post.return_value = make_response(200, {"chunk": True})
        client = make_client(make_strategy(session, chunk_size=2))

        # Act — 6 items with chunk_size=2 → 3 chunks → 3 results
        results = collect(client.run_batch(list(range(6))))

        # Assert
        assert len(results) == 3
        assert all(r == {"chunk": True} for r in results)

    def test_failed_chunks_are_not_passed_to_process_response(self):
        """
        process_response must only be called for successful chunks.
        A permanently failing chunk must produce no output entry.
        """
        # Arrange
        session = MagicMock()
        session.post.side_effect = requests.Timeout
        process_called = []

        class TrackingStrategy(FakeBatchStrategy):
            def process_response(self, source_items, response):
                process_called.append(True)
                return super().process_response(source_items, response)

        client = make_client(TrackingStrategy(session=session, max_retries=2))

        # Act
        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch([1]))

        # Assert
        assert results == []
        assert process_called == []


class TestBatchStrategyDecodeResponse:
    """`decode_response` is how a strategy reads a body that is not JSON."""

    def test_defaults_to_the_json_body(self):
        resp = make_response(200, {"raw": True})

        assert make_strategy().decode_response(resp) == {"raw": True}

    def test_an_override_replaces_the_json_decode(self):
        session = MagicMock()
        resp = make_response(200, {"unused": True})
        resp.content = b"<html>head</html>"
        session.post.return_value = resp

        class TextStrategy(FakeBatchStrategy):
            def decode_response(self, resp: requests.Response) -> str:
                return resp.content.decode()

        results = collect(make_client(TextStrategy(session=session)).run_batch([1]))

        assert results == ["<html>head</html>"]
        resp.json.assert_not_called()

    def test_an_override_that_raises_value_error_drops_the_chunk_as_an_empty_response(self):
        session = MagicMock()
        session.post.return_value = make_response(200, {})

        class UnreadableStrategy(FakeBatchStrategy):
            def decode_response(self, resp: requests.Response) -> str:
                raise ValueError("not what was asked for")

        client = make_client(UnreadableStrategy(session=session))

        assert collect(client.run_batch([1])) == []
        assert client.last_summary.failures == ((DegradeReason.EMPTY_RESPONSE, 1),)


class TestBatchStrategyRetryAfter:
    """`retry_after` sets aside one item that is not ready, unlike a rate limit, which pauses everyone."""

    class WaitingStrategy(FakeBatchStrategy):
        def __init__(self, session: MagicMock, wait_budget: float, delay: float = 2.0, max_workers: int = 3):
            super().__init__(session=session, chunk_size=1)
            self._config.wait_budget = wait_budget
            self._config.max_workers = max_workers
            self.delay = delay

        def retry_after(self, resp: requests.Response) -> float | None:
            return self.delay if resp.status_code == 202 else None

    def test_a_not_ready_item_is_asked_again_after_its_delay_and_the_gate_stays_open(self):
        session = MagicMock()
        session.post.side_effect = [make_response(202, {}), make_response(200, {"ready": True})]
        client = make_client(self.WaitingStrategy(session, wait_budget=10.0))

        with patch("ossiq.clients.batch.time.sleep") as sleep:
            results = collect(client.run_batch([1]))

        assert results == [{"ready": True}]
        (slept,) = [c.args[0] for c in sleep.call_args_list]
        assert slept == pytest.approx(2.0, abs=0.5)
        assert client._gate.is_set()
        assert not client.last_summary.rate_limited

    def test_a_waiting_item_frees_its_worker_for_the_next_one(self):
        answers = {
            "slow": [make_response(202, {}), make_response(200, {"slow": True})],
            "fast": [make_response(200, {"fast": True})],
        }
        session = MagicMock()
        session.post.side_effect = lambda url, json, timeout: answers[json["items"][0]].pop(0)
        client = make_client(self.WaitingStrategy(session, wait_budget=10.0, max_workers=1))

        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch(["slow", "fast"]))

        # One worker: "fast" is asked while "slow" waits, not after it.
        assert [c.kwargs["json"]["items"][0] for c in session.post.call_args_list] == ["slow", "fast", "slow"]
        assert results == [{"fast": True}, {"slow": True}]

    def test_a_long_estimate_inside_the_budget_is_polled_at_most_a_minute_apart(self):
        session = MagicMock()
        session.post.side_effect = [make_response(202, {}), make_response(200, {"ready": True})]
        client = make_client(self.WaitingStrategy(session, wait_budget=1000.0, delay=600.0))

        with patch("ossiq.clients.batch.time.sleep") as sleep:
            collect(client.run_batch([1]))

        assert sleep.call_args.args[0] == pytest.approx(MAX_POLL_SECONDS, abs=0.5)

    def test_an_estimate_past_the_budget_is_not_waited_on_and_the_response_is_decoded_as_it_is(self):
        session = MagicMock()
        session.post.return_value = make_response(202, {"pending": True})
        # Past the budget even though one poll interval would fit inside it: the estimate decides.
        client = make_client(self.WaitingStrategy(session, wait_budget=100.0, delay=600.0))

        with patch("ossiq.clients.batch.time.sleep") as sleep:
            results = collect(client.run_batch([1]))

        assert results == [{"pending": True}]
        sleep.assert_not_called()


# ---------------------------------------------------------------------------
# G. BatchRunSummary.status classification (B4)
# ---------------------------------------------------------------------------


class TestBatchRunSummaryStatus:
    """Pure classification logic — no I/O, no BatchClient involved."""

    def test_nothing_attempted_is_ok(self):
        assert BatchRunSummary().status == DataSourceStatus.OK

    def test_all_chunks_succeeded_is_ok(self):
        assert BatchRunSummary(chunks_ok=3).status == DataSourceStatus.OK

    def test_some_failed_alongside_successes_is_partial(self):
        assert BatchRunSummary(chunks_ok=2, chunks_failed=1).status == DataSourceStatus.PARTIAL

    def test_some_aborted_alongside_successes_is_partial(self):
        assert BatchRunSummary(chunks_ok=2, chunks_aborted=1).status == DataSourceStatus.PARTIAL

    def test_every_chunk_failed_with_none_succeeding_is_unreachable(self):
        """The B4 scenario: an OSV/GitHub host that's firewalled. Every attempt fails, nothing
        comes back — this must not be indistinguishable from "genuinely found nothing".
        """
        assert BatchRunSummary(chunks_failed=3).status == DataSourceStatus.UNREACHABLE

    def test_every_chunk_aborted_with_none_succeeding_is_unreachable(self):
        assert BatchRunSummary(chunks_aborted=3).status == DataSourceStatus.UNREACHABLE

    def test_rate_limited_wins_over_everything_else(self):
        assert BatchRunSummary(chunks_ok=5, chunks_failed=0, rate_limited=True).status == DataSourceStatus.RATE_LIMITED

    def test_combine_keeps_the_failed_items_of_both_runs(self):
        first = BatchRunSummary(chunks_failed=1, failed_items=((1, DegradeReason.NOT_FOUND),))
        second = BatchRunSummary(chunks_failed=1, failed_items=((2, DegradeReason.REJECTED),))

        assert first.combine(second).failed_items == ((1, DegradeReason.NOT_FOUND), (2, DegradeReason.REJECTED))

    def test_combine_is_worst_of_both(self):
        ok = BatchRunSummary(chunks_ok=3)
        limited = BatchRunSummary(chunks_ok=1, rate_limited=True)
        combined = ok.combine(limited)
        assert combined.chunks_ok == 4
        assert combined.status == DataSourceStatus.RATE_LIMITED


# ---------------------------------------------------------------------------
# H. BatchClient.last_summary through real run_batch() calls (B4)
# ---------------------------------------------------------------------------


class TestBatchClientLastSummary:
    def test_empty_items_is_ok(self):
        client = make_client()
        collect(client.run_batch([]))
        assert client.last_summary.status == DataSourceStatus.OK

    def test_all_succeed_is_ok(self):
        session = MagicMock()
        session.post.return_value = make_response(200, {"result": "ok"})
        client = make_client(make_strategy(session, chunk_size=3))

        collect(client.run_batch([1, 2, 3]))

        assert client.last_summary.status == DataSourceStatus.OK
        assert client.last_summary.chunks_ok == 1
        assert client.last_summary.chunks_failed == 0

    def test_host_unreachable_every_retry_is_unreachable_not_ok(self):
        """The report's literal B4 scenario: api.osv.dev firewalled. Every request raises
        ConnectionError, every retry is exhausted — this must surface as unreachable, not read
        as a clean "nothing found" result the way it silently did before.
        """
        session = MagicMock()
        session.post.side_effect = requests.ConnectionError("host unreachable")
        client = make_client(make_strategy(session, max_retries=2))

        with patch("ossiq.clients.batch.time.sleep"):
            results = collect(client.run_batch([1]))

        assert results == []
        assert client.last_summary.status == DataSourceStatus.UNREACHABLE
        assert client.last_summary.chunks_ok == 0

    def test_quota_exhausted_is_rate_limited_not_ok(self):
        """The report's rate-limit scenario: x-ratelimit-remaining: 0 aborts the whole batch.
        Previously indistinguishable, via the returned data alone, from a clean empty result.
        """
        session = MagicMock()
        session.post.return_value = make_response(429, {}, headers={"x-ratelimit-remaining": "0"})
        client = make_client(make_strategy(session, max_retries=3))

        results = collect(client.run_batch([1]))

        assert results == []
        assert client.last_summary.status == DataSourceStatus.RATE_LIMITED

    def test_mixed_success_and_failure_is_partial(self):
        """Some chunks succeed, some fail permanently — real data came back, but it's incomplete."""
        session = MagicMock()
        responses = [make_response(200, {"result": "ok"}), make_response(404, {})]
        session.post.side_effect = responses
        client = make_client(make_strategy(session, chunk_size=1, max_retries=1))

        results = collect(client.run_batch([1, 2]))

        assert results == [{"result": "ok"}]
        assert client.last_summary.status == DataSourceStatus.PARTIAL

    def test_last_summary_reflects_only_the_most_recent_run(self):
        """A BatchClient instance reused across multiple run_batch() calls (the pattern used by
        several adapters) must not accumulate stale state from a prior call.
        """
        session = MagicMock()
        client = make_client(make_strategy(session, max_retries=1))

        session.post.side_effect = requests.ConnectionError("down")
        with patch("ossiq.clients.batch.time.sleep"):
            collect(client.run_batch([1]))
        assert client.last_summary.status == DataSourceStatus.UNREACHABLE

        session.post.side_effect = None
        session.post.return_value = make_response(200, {"result": "ok"})
        collect(client.run_batch([2]))
        assert client.last_summary.status == DataSourceStatus.OK


# ---------------------------------------------------------------------------
# H2. Why a run degraded, and what the quota looked like while it did
# ---------------------------------------------------------------------------


class TestBatchRunDiagnostics:
    """A bare `partial` can't tell a renamed repository from an exhausted quota, and the two
    call for completely different responses from whoever reads the warning."""

    def test_404s_are_reported_as_not_found(self):
        session = MagicMock()
        session.post.return_value = make_response(404, {})
        client = make_client(make_strategy(session, chunk_size=1))

        collect(client.run_batch([1, 2]))

        assert client.last_summary.failures == ((DegradeReason.NOT_FOUND, 2),)

    def test_401_is_reported_as_unauthorized(self):
        session = MagicMock()
        session.post.return_value = make_response(401, {})
        client = make_client(make_strategy(session, chunk_size=1))

        collect(client.run_batch([1]))

        assert client.last_summary.failures == ((DegradeReason.UNAUTHORIZED, 1),)

    def test_other_4xx_is_reported_as_rejected(self):
        session = MagicMock()
        session.post.return_value = make_response(403, {})
        client = make_client(make_strategy(session, chunk_size=1))

        collect(client.run_batch([1]))

        assert client.last_summary.failures == ((DegradeReason.REJECTED, 1),)

    def test_exhausted_retries_are_reported_as_unavailable(self):
        session = MagicMock()
        session.post.side_effect = requests.ConnectionError("down")
        client = make_client(make_strategy(session, max_retries=1))

        with patch("ossiq.clients.batch.time.sleep"):
            collect(client.run_batch([1]))

        assert client.last_summary.failures == ((DegradeReason.UNAVAILABLE, 1),)

    def test_rate_limit_headers_are_captured_from_live_responses(self):
        session = MagicMock()
        session.post.return_value = make_response(
            200,
            {"result": "ok"},
            headers={
                "x-ratelimit-resource": "graphql",
                "x-ratelimit-limit": "5000",
                "x-ratelimit-remaining": "4987",
                "x-ratelimit-reset": "1700000000",
            },
        )
        client = make_client(make_strategy(session))

        collect(client.run_batch([1]))

        assert client.last_summary.budgets == (
            RateLimitBudget(resource="graphql", limit=5000, remaining=4987, reset_at=1700000000.0),
        )

    def test_the_tightest_reading_per_resource_wins(self):
        session = MagicMock()
        session.post.side_effect = [
            make_response(200, {}, headers={"x-ratelimit-resource": "core", "x-ratelimit-remaining": "40"}),
            make_response(200, {}, headers={"x-ratelimit-resource": "core", "x-ratelimit-remaining": "12"}),
        ]
        client = make_client(make_strategy(session, chunk_size=1))

        collect(client.run_batch([1, 2]))

        assert client.last_summary.budgets == (RateLimitBudget(resource="core", remaining=12),)

    def test_a_cached_response_reports_no_budget(self):
        """requests-cache replays the headers of the call that filled the cache - a week-old
        quota reading is not evidence of anything."""
        response = make_response(200, {}, headers={"x-ratelimit-remaining": "3"})
        response.from_cache = True
        session = MagicMock()
        session.post.return_value = response
        client = make_client(make_strategy(session))

        collect(client.run_batch([1]))

        assert client.last_summary.budgets == ()

    def test_diagnostics_do_not_leak_between_runs(self):
        session = MagicMock()
        session.post.return_value = make_response(404, {})
        client = make_client(make_strategy(session, chunk_size=1))
        collect(client.run_batch([1]))

        session.post.return_value = make_response(200, {"result": "ok"}, headers={"x-ratelimit-remaining": "9"})
        collect(client.run_batch([2]))

        assert client.last_summary.failures == ()
        assert client.last_summary.budgets == (RateLimitBudget(resource="core", remaining=9),)


# ---------------------------------------------------------------------------
# H2. Which items failed, and the 401 quorum
# ---------------------------------------------------------------------------


def respond_by_item(statuses: dict[int, int]):
    """A `session.post` that answers each one-item chunk with the status its item is mapped to."""

    def post(url, json, timeout):  # noqa: ARG001
        status = statuses[json["items"][0]]
        return make_response(status, {"item": json["items"][0]} if status < 400 else {})

    return post


class TestBatchRunFailedItems:
    def test_each_failed_item_is_named_with_its_cause(self):
        session = MagicMock()
        session.post.side_effect = respond_by_item({1: 200, 2: 404, 3: 403})
        client = make_client(make_strategy(session, chunk_size=1))

        collect(client.run_batch([1, 2, 3]))

        assert set(client.last_summary.failed_items) == {(2, DegradeReason.NOT_FOUND), (3, DegradeReason.REJECTED)}

    def test_a_clean_run_names_nothing(self):
        session = MagicMock()
        session.post.side_effect = respond_by_item({1: 200, 2: 200})
        client = make_client(make_strategy(session, chunk_size=1))

        collect(client.run_batch([1, 2]))

        assert client.last_summary.failed_items == ()


class TestBatchClientUnauthorizedQuorum:
    def test_a_host_that_refuses_the_first_wave_stops_the_run(self):
        session = MagicMock()
        session.post.return_value = make_response(401, {})
        client = make_client(make_strategy(session, chunk_size=1, unauthorized_quorum=2))

        collect(client.run_batch(list(range(20))))

        # Only what was already in flight (max_workers) is paid for.
        assert session.post.call_count <= 3
        assert client.last_summary.failures[0][0] == DegradeReason.UNAUTHORIZED

    def test_a_401_after_a_success_is_one_private_package_not_a_dead_credential(self):
        session = MagicMock()
        session.post.side_effect = respond_by_item({1: 200, 2: 401, 3: 401, 4: 401, 5: 401, 6: 401})
        client = make_client(make_strategy(session, chunk_size=1, unauthorized_quorum=2, max_workers=1))

        collect(client.run_batch([1, 2, 3, 4, 5, 6]))

        assert session.post.call_count == 6

    def test_no_quorum_means_the_run_never_stops_on_401(self):
        session = MagicMock()
        session.post.return_value = make_response(401, {})
        client = make_client(make_strategy(session, chunk_size=1, max_workers=1))

        collect(client.run_batch(list(range(8))))

        assert session.post.call_count == 8


# ---------------------------------------------------------------------------
# I. BatchStrategy.__str__ (B4 point 5)
# ---------------------------------------------------------------------------


class TestBatchStrategyStr:
    def test_str_is_not_the_default_object_repr(self):
        """This is what the rate-limit warning interpolates via %s — must read like a name,
        not "<ossiq.clients.client_github.GithubRepoBatchStrategy object at 0x...>".
        """
        strategy = make_strategy()
        text = str(strategy)
        assert "object at 0x" not in text
        assert "<" not in text

    def test_strips_the_batchstrategy_suffix(self):
        class GithubRepoBatchStrategy(FakeBatchStrategy):
            pass

        assert str(GithubRepoBatchStrategy()) == "GithubRepo"
