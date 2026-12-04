"""
Abstraction to perform batched HTTP requests with
correct reporting and handling edge cases like rate limits,
network interruptions etc.
"""

import logging
import random
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from collections.abc import Generator, Iterable, Sequence
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

import requests

from ossiq.domain.common import DataSourceStatus, DegradeReason, FetchDiagnostics, RateLimitBudget
from ossiq.domain.github_auth import RAISE_LIMIT_ADVICE


def _chunked(items: Iterable, n: int) -> Generator:
    """Yield successive n-sized chunks from items. Backport of itertools.batched (3.12+)."""
    it = iter(items)
    while True:
        chunk: list = []
        try:
            for _ in range(n):
                chunk.append(next(it))
        except StopIteration:
            if chunk:
                yield chunk
            return
        yield chunk


logger = logging.getLogger(__name__)

MAX_RATE_LIMIT_PAUSES = 8
"""How many times one chunk may wait out a rate-limit pause before it gives up. Bounds a
pathological chunk (a huge repo that keeps tripping GitHub's secondary limit) without letting it
block a worker forever - the caller then sees that item as absent."""


def is_rate_limit_response(response: requests.Response) -> bool:
    """429 is always a rate limit; 403 only when rate-limit headers say so.

    GitHub returns 403 for non-rate-limit reasons too (org PAT restrictions,
    blocked repos) — those must not pause the whole batch.
    """
    if response.status_code == 429:
        return True
    if response.status_code != 403:
        return False
    return "Retry-After" in response.headers or response.headers.get("x-ratelimit-remaining") == "0"


DEFAULT_RETRY_SECONDS = 10.0
# A long estimate is still re-read this often, which also gives a waiting user a fresh progress line.
MAX_POLL_SECONDS = 60.0


def retry_delay(response: requests.Response) -> float:
    """Seconds a `Retry-After` header asks to wait, at least 1 s; 10 s when it is missing or not a number."""
    try:
        seconds = float(response.headers.get("Retry-After", DEFAULT_RETRY_SECONDS))
    except ValueError:
        seconds = DEFAULT_RETRY_SECONDS
    return max(seconds, 1.0)


def observed_budget(response: requests.Response) -> RateLimitBudget | None:
    """The quota snapshot a response's `x-ratelimit-*` headers carry, or None if it carries none.

    A cached response replays the headers of the call that filled the cache, so only a live one
    is evidence of anything - a warm scan would otherwise "observe" a week-old quota. Sources that
    don't meter (npm, PyPI) send no such headers and yield None.
    """
    if getattr(response, "from_cache", False):
        return None
    headers = response.headers
    remaining = headers.get("x-ratelimit-remaining")
    if remaining is None:
        return None

    def as_int(value: str | None) -> int | None:
        return int(value) if value is not None and value.lstrip("-").isdigit() else None

    reset = as_int(headers.get("x-ratelimit-reset"))
    return RateLimitBudget(
        resource=headers.get("x-ratelimit-resource") or "core",
        limit=as_int(headers.get("x-ratelimit-limit")),
        remaining=as_int(remaining),
        reset_at=float(reset) if reset is not None else None,
    )


@dataclass
class BatchStrategySettings:
    chunk_size: int
    max_retries: int
    max_workers: int
    request_timeout: float
    # A 401 stops the whole run. Right for one host and one credential (GitHub); wrong for a registry
    # that can refuse a single private package.
    abort_on_unauthorized: bool = False
    # Stop the run once this many 401s arrive before anything has succeeded: a host that refuses the whole
    # first wave refuses the credential, not one private package. 0 never stops.
    unauthorized_quorum: int = 0
    # Non-2xx statuses the strategy reads as an answer (through decode_response) instead of having them
    # dropped: changelog IQ's 422 carries the reason a range was refused, which the caller shows.
    decoded_statuses: tuple[int, ...] = ()
    # Seconds one run may spend waiting on items a strategy says are not ready yet (BatchStrategy.retry_after).
    wait_budget: float = 0.0


@dataclass
class ChunkResult:
    data: list[Any]
    success: bool
    error: Exception | None = None
    message: str | None = None
    reason: DegradeReason | None = None
    """Why this chunk failed, for the caller's diagnostics. None on success."""
    retry_after: float | None = None
    """Seconds until this chunk is asked again, because the server said it is not ready yet."""
    status_code: int | None = None
    """The HTTP status of a refused (4xx) request; the run reads it to spot a host that refuses everything."""


@dataclass(frozen=True)
class BatchRunSummary:
    """What actually happened during one run_batch() call.

    B4: the old code already tracked chunks_ok/chunks_failed internally (see run_batch below) but
    only ever logged them at debug level - a caller had no way to tell "checked, found nothing"
    apart from "couldn't check at all". This is that signal, made available to callers.

    Counts *chunks*, not items - a coarser but good-enough proxy for completeness without tracking
    every individual item's fate.
    """

    chunks_ok: int = 0
    chunks_failed: int = 0
    chunks_aborted: int = 0  # dropped with no attempt at all, because the global abort flag was set
    rate_limited: bool = False  # the quota-exhausted path in _handle_rate_limit fired at least once
    failures: tuple[tuple[DegradeReason, int], ...] = ()  # why those chunks failed, counted by cause
    budgets: tuple[RateLimitBudget, ...] = ()  # quota this run observed, tightest reading per resource
    failed_items: tuple[tuple[Any, DegradeReason], ...] = ()  # each item of a failed or dropped chunk, with its cause

    @property
    def status(self) -> DataSourceStatus:
        if self.rate_limited:
            return DataSourceStatus.RATE_LIMITED
        attempted = self.chunks_ok + self.chunks_failed
        if attempted == 0 and self.chunks_aborted == 0:
            return DataSourceStatus.OK  # nothing was ever attempted - an empty batch, not a failure
        if self.chunks_ok == 0 and (self.chunks_failed > 0 or self.chunks_aborted > 0):
            return DataSourceStatus.UNREACHABLE
        if self.chunks_failed > 0 or self.chunks_aborted > 0:
            return DataSourceStatus.PARTIAL
        return DataSourceStatus.OK

    @property
    def diagnostics(self) -> FetchDiagnostics:
        """This run's causes and quota readings, as the value type callers above `clients/` speak."""
        return FetchDiagnostics(failures=self.failures, budgets=self.budgets)

    def combine(self, other: "BatchRunSummary") -> "BatchRunSummary":
        """Worst-of merge, for a data source whose fetch is made of more than one batch call."""
        merged = self.diagnostics.merge(other.diagnostics)
        return BatchRunSummary(
            chunks_ok=self.chunks_ok + other.chunks_ok,
            chunks_failed=self.chunks_failed + other.chunks_failed,
            chunks_aborted=self.chunks_aborted + other.chunks_aborted,
            rate_limited=self.rate_limited or other.rate_limited,
            failures=merged.failures,
            budgets=merged.budgets,
            failed_items=self.failed_items + other.failed_items,
        )


class BatchStrategy(ABC):
    """
    Abstract base for a batching strategy.

    Concrete implementations own the API endpoint, request shape,
    and response mapping.  BatchClient handles concurrency, retries,
    and rate-limit coordination.
    """

    @property
    @abstractmethod
    def config(self) -> BatchStrategySettings:
        """Return settings that control chunking and retry behaviour."""

    @abstractmethod
    def prepare_item(self, item: Any) -> Any:
        """
        Transform a single source item into its request-ready form.
        Called once per item before chunking.
        """

    @abstractmethod
    def perform_request(self, chunk: list) -> requests.Response:
        """
        Perform the HTTP request for this chunk and return the raw response.
        Owns the session, URL, and request body.  Must NOT catch exceptions —
        BatchClient handles retry logic for Timeout, ConnectionError, HTTPError.
        """

    @abstractmethod
    def process_response(self, source_items: list, response: ChunkResult) -> Any:
        """
        Map a ChunkResult back to caller-meaningful results.
        source_items is the prepared chunk for this request, i.e. the output of
        prepare_item for each item in the chunk passed to perform_request.
        Only called for successful chunks (response.success is True).
        """

    def decode_response(self, resp: requests.Response) -> Any:
        """
        Turn a 2xx response, or one in `config.decoded_statuses`, into the payload `process_response` receives.

        JSON by default. A strategy that reads a non-JSON body overrides this and raises
        ValueError when the body is unusable, which BatchClient reports as an empty response.
        """
        return resp.json()

    def retry_after(self, resp: requests.Response) -> float | None:  # noqa: ARG002
        """
        Seconds to wait before asking for this one item again, or None if the response is final.

        For an item that is not ready yet (changelog IQ's 429), unlike a rate limit, which pauses every
        worker. The item is set aside and asked again when due, while the other items carry on. An
        estimate that would end past `config.wait_budget` is not waited on: the response is decoded as is.
        """
        return None

    def next_items(self, source_items: list, response: ChunkResult) -> Sequence[Any]:  # noqa: ARG002
        """
        Return request-ready follow-up items to enqueue after a successful response.

        Follow-up items bypass prepare_item and are chunked using config.chunk_size.
        """
        return ()

    def __str__(self) -> str:
        """A short, human-readable name for log/warning messages.

        B4 point 5: without this, str(self) on a strategy instance falls back to the default
        object repr ("<ossiq.clients.client_github.GithubRepoBatchStrategy object at 0x...>"),
        which is what the rate-limit warning was leaking verbatim.
        """
        return type(self).__name__.removesuffix("BatchStrategy") or type(self).__name__


class BatchClient:
    """
    Generic batch HTTP client.

    Splits items into chunks, dispatches them concurrently, retries on
    transient errors, and coordinates a global pause when any thread
    receives a 429 (rate-limit) response.

    Thread-safety contract
    ----------------------
    _gate  - threading.Event used as a traffic light.
             set   = green (threads may send requests)
             clear = red   (rate-limit pause in progress)
    _lock  - threading.Lock that guards the gate state transition.
             Held only for microseconds (no I/O inside the lock).
    _abort - threading.Event that signals all threads to exit early.
             Set by shutdown(); checked at the top of each retry loop
             and inside the rate-limit sleep loop.
    """

    def __init__(self, strategy: BatchStrategy):
        self.strategy = strategy

        # Gate starts open (green light).
        self._gate = threading.Event()
        self._gate.set()

        # Protects the gate-close/wait_time election (see _handle_rate_limit).
        self._lock = threading.Lock()

        # Signals worker threads to stop processing and exit.
        self._abort = threading.Event()

        # Set by _handle_rate_limit's quota-exhausted branch; read into last_summary below.
        self._rate_limited = False

        # Quota readings from worker threads, guarded because every worker writes them.
        self._budget_lock = threading.Lock()
        self._budgets: dict[str, RateLimitBudget] = {}

        # When this run stops waiting on items that are not ready; set per run in run_batch.
        self._wait_deadline = 0.0

        # B4: completeness signal for the most recent run_batch() call. Defaults to "nothing
        # attempted yet", which BatchRunSummary().status correctly reports as ok.
        self.last_summary = BatchRunSummary()

    def record_budget(self, response: requests.Response) -> None:
        """Keep the tightest quota reading each metered resource reported during this run.

        Called from worker threads, so the (lock-free, I/O-free) merge happens under its own lock
        rather than the rate-limit gate's - a reading is never worth blocking a pause election for.
        """
        budget = observed_budget(response)
        if budget is None:
            return
        with self._budget_lock:
            known = self._budgets.get(budget.resource)
            self._budgets[budget.resource] = known.worse_of(budget) if known else budget

    def run_batch(self, items: Iterable[Any]) -> Generator:
        """
        Yield results for all items, processing them in parallel chunks.
        Before putting into batch, checking for `None`. Skip if `prepare_item` returns None.
        Items that fail permanently after all retries are silently dropped
        (logged at INFO level) so a bad chunk never blocks good ones.

        Sets self.last_summary before returning - callers that fully drain this generator (the
        normal usage pattern everywhere in this codebase) can read it immediately afterward to
        find out whether the data they just received is complete.
        """

        chunk_size = self.strategy.config.chunk_size

        prepared_items = (prepared for item in items if (prepared := self.strategy.prepare_item(item)) is not None)

        # 2. Turn the chunking into an iterator, not a fully realized deque
        chunk_iterator = iter(_chunked(prepared_items, chunk_size))

        # 3. Use a deque ONLY for dynamic follow-up items
        pending_follow_ups = deque()
        # Chunks the server said are not ready, as (when to ask again, chunk). They hold no worker meanwhile.
        parked: list[tuple[float, list]] = []

        def release(until: float) -> None:
            pending_follow_ups.extend(chunk for due, chunk in parked if due <= until)
            parked[:] = [(due, chunk) for due, chunk in parked if due > until]

        t0 = time.perf_counter()
        chunks_ok = chunks_failed = chunks_aborted = items_yielded = 0
        self._rate_limited = False  # this run's own state, not a prior call's
        self._budgets = {}  # likewise: quota observed by this run, not a prior one
        self._wait_deadline = time.monotonic() + self.strategy.config.wait_budget
        failures: dict[DegradeReason, int] = {}
        failed_items: list[tuple[Any, DegradeReason]] = []
        refused = 0

        def count_failure(reason: DegradeReason, chunk: list) -> None:
            failures[reason] = failures.get(reason, 0) + 1
            failed_items.extend((item, reason) for item in chunk)

        with ThreadPoolExecutor(max_workers=self.strategy.config.max_workers) as pool:
            future_to_chunk: dict = {}

            while not self._abort.is_set():
                release(time.monotonic())
                # Fill worker pool lazily
                while not self._abort.is_set() and len(future_to_chunk) < self.strategy.config.max_workers:
                    chunk = None
                    # Prioritize follow-up items first
                    if pending_follow_ups:
                        chunk = pending_follow_ups.popleft()
                    else:
                        # Lazily pull the next chunk from the source generator
                        try:
                            chunk = list(next(chunk_iterator))
                        except StopIteration:
                            break

                    if chunk:
                        future = pool.submit(self._fetch_chunk, chunk, self.strategy)
                        future_to_chunk[future] = chunk

                if not future_to_chunk:
                    # If no tasks are running and no chunks left, we're done
                    if not parked:
                        break
                    # Only parked chunks are left: sleep until the first one is due.
                    first_due = min(due for due, _ in parked)
                    time.sleep(max(0.0, first_due - time.monotonic()))
                    release(first_due)
                    continue

                # Wake when a parked chunk falls due, even if no request has finished by then.
                first_due = min((due for due, _ in parked), default=None)
                timeout = None if first_due is None else max(0.0, first_due - time.monotonic())
                done, _ = wait(future_to_chunk, timeout=timeout, return_when=FIRST_COMPLETED)

                for future in done:
                    original_chunk = future_to_chunk.pop(future)

                    try:
                        response = future.result()

                        if not response:  # [] — dropped with no attempt: the abort flag was set
                            chunks_aborted += 1
                            count_failure(DegradeReason.ABORTED, original_chunk)
                            continue

                        if response.retry_after is not None:
                            parked.append((time.monotonic() + response.retry_after, original_chunk))
                            continue

                        if not response.success:
                            logger.info("Permanent failure for chunk: %s", response.message)
                            chunks_failed += 1
                            count_failure(response.reason or DegradeReason.UNKNOWN, original_chunk)
                            quorum = self.strategy.config.unauthorized_quorum
                            if quorum and response.status_code == 401 and chunks_ok == 0:
                                refused += 1
                                if refused >= quorum:
                                    self._abort.set()
                            continue

                        # Add follow-up items to the dedicated deque
                        follow_ups = self.strategy.next_items(original_chunk, response)
                        if follow_ups:
                            pending_follow_ups.extend(list(c) for c in _chunked(follow_ups, chunk_size))

                        chunks_ok += 1
                        items_yielded += 1

                        # Yielding blocks the loop until the consumer is ready!
                        yield self.strategy.process_response(original_chunk, response)
                    except Exception as exc:  # noqa
                        logger.info("Chunk of %d items failed: %s", len(original_chunk), exc)
                        chunks_failed += 1
                        count_failure(DegradeReason.UNKNOWN, original_chunk)

        with self._budget_lock:
            budgets = tuple(self._budgets[resource] for resource in sorted(self._budgets))
        self.last_summary = BatchRunSummary(
            chunks_ok=chunks_ok,
            chunks_failed=chunks_failed,
            chunks_aborted=chunks_aborted,
            rate_limited=self._rate_limited,
            failures=tuple(sorted(failures.items())),
            budgets=budgets,
            failed_items=tuple(failed_items),
        )
        logger.debug(
            "[%s] batch done: chunks_ok=%d chunks_failed=%d chunks_aborted=%d items=%d status=%s total_time=%.3fs",
            type(self.strategy).__name__,
            chunks_ok,
            chunks_failed,
            chunks_aborted,
            items_yielded,
            self.last_summary.status,
            time.perf_counter() - t0,
        )

    def _fetch_chunk(self, chunk: list, strategy: BatchStrategy) -> ChunkResult | list:
        """
        Worker thread: POST one chunk, retry on transient errors.

        Returns a list containing one ChunkResult on success or permanent failure.
        Returns an empty list if aborted before any attempt.

        A rate-limit pause is backpressure, not a failure: it does not consume the
        transient-error retry budget, only its own (MAX_RATE_LIMIT_PAUSES) so a repeatedly
        throttled chunk still eventually gives up instead of blocking a worker forever.
        """

        error = None
        error_attempts = 0
        rate_limit_pauses = 0

        while error_attempts < strategy.config.max_retries:
            if self._abort.is_set():
                return []  # Graceful exit — no result for this chunk.

            # Block here if the global gate is closed (rate-limit pause).
            self._gate.wait()

            try:
                t0 = time.perf_counter()
                resp = strategy.perform_request(chunk)
                elapsed = time.perf_counter() - t0
                self.record_budget(resp)
                logger.debug(
                    "[%s] chunk=%d attempt=%d status=%d latency=%.3fs",
                    type(strategy).__name__,
                    len(chunk),
                    error_attempts + 1,
                    resp.status_code,
                    elapsed,
                )

                # Asked once, as a strategy may report progress from it; an item it waits on is no rate limit.
                delay = strategy.retry_after(resp)
                if delay is None and is_rate_limit_response(resp):
                    rate_limit_pauses += 1
                    if rate_limit_pauses > MAX_RATE_LIMIT_PAUSES:
                        self._rate_limited = True
                        return ChunkResult(
                            data=[],
                            success=False,
                            message=f"rate limited {rate_limit_pauses}x, giving up on chunk",
                            error=requests.HTTPError(response=resp),
                            reason=DegradeReason.RATE_LIMITED,
                        )
                    self._handle_rate_limit(resp)
                    continue  # Retry after the pause — does not count as an error attempt.

                # The raw estimate decides whether to wait at all; only the poll interval is capped.
                if delay is not None and time.monotonic() + delay <= self._wait_deadline:
                    # Handed back to run_batch to be parked, so this worker takes the next item.
                    return ChunkResult(
                        data=[],
                        success=False,
                        message=f"not ready, asked again in {delay:.0f}s",
                        retry_after=min(delay, MAX_POLL_SECONDS),
                    )

                code = resp.status_code
                if code is not None and (200 <= code < 300 or code in strategy.config.decoded_statuses):
                    try:
                        return ChunkResult(data=[strategy.decode_response(resp)], success=True)
                    except ValueError as exc:
                        # A bodyless 2xx: 204 No Content, or GitHub's 202 while it computes
                        # statistics in the background. Not an error and not retryable, but there
                        # is nothing to map — report it as unsuccessful so process_response is
                        # skipped and the caller sees the item as absent rather than empty.
                        return ChunkResult(
                            data=[],
                            success=False,
                            message=f"HTTP {resp.status_code} with no usable body",
                            error=exc,
                            reason=DegradeReason.EMPTY_RESPONSE,
                        )

                # short-circuit for 404 Not Found
                if resp.status_code == 404:
                    return ChunkResult(
                        data=[],
                        success=False,
                        message="404 Not Found",
                        error=Exception("404 Page Not Found"),
                        reason=DegradeReason.NOT_FOUND,
                    )

                # Retry on 5xx server errors
                if resp.status_code is None or resp.status_code >= 500:
                    resp.raise_for_status()

                # A refused token fails every request alike; going on would only pay for each one.
                if resp.status_code == 401 and strategy.config.abort_on_unauthorized:
                    self._abort.set()

                # Other 4xx (400, 401, 422, …) — permanent failure, no retry
                return ChunkResult(
                    data=[],
                    success=False,
                    message=f"HTTP {resp.status_code}",
                    error=requests.HTTPError(response=resp),
                    reason=DegradeReason.UNAUTHORIZED if resp.status_code == 401 else DegradeReason.REJECTED,
                    status_code=resp.status_code,
                )

            except (requests.Timeout, requests.ConnectionError, requests.HTTPError) as exc:
                error_attempts += 1
                error = exc
                if error_attempts < strategy.config.max_retries:
                    # Base 3 math: 3^0=1, 3^1=3, 3^2=9, 3^3=27
                    base_wait = 3 ** (error_attempts - 1)
                    # Adding 10-20% jitter to prevent "thundering herd"
                    wait = base_wait + random.uniform(0, 0.2 * base_wait)
                    logger.warning("Error: %s. Retrying in %.1fs...", exc, wait)
                    time.sleep(wait)
                else:
                    logger.info("Max retries reached. Final error: %s", exc)

        return ChunkResult(
            data=[],
            success=False,
            message=f"Max retries ({strategy.config.max_retries}) exceeded",
            error=error,
            reason=DegradeReason.UNAVAILABLE,
        )

    def _handle_rate_limit(self, response: requests.Response) -> None:
        """
        Coordinate a global pause across all worker threads on a 429.

        Design (deadlock-prevention):
        - Lock scope is minimised: _lock is held only to swap gate state
          and read the wait duration.  It is released BEFORE sleeping.
        - Lock has a timeout: if acquire fails within 5 s the thread falls
          back to _gate.wait(), trusting the winner to reopen the gate.
        - Only ONE thread (the "winner" of the election) sleeps and reopens
          the gate.  All others wait at _gate.wait().
        - No I/O of any kind happens while _lock is held.
        """
        # Fast path: gate is already closed — another thread won the election.
        if not self._gate.is_set():
            self._gate.wait()
            return

        # Try to become the sleeping thread.  Timeout avoids indefinite block.
        acquired = self._lock.acquire(timeout=5)
        if not acquired:
            # Someone else holds the lock and will handle the pause.
            self._gate.wait()
            return

        wait_time = None
        try:
            # Double-check inside the lock: did another thread close the gate
            # while we were waiting to acquire _lock?
            if self._gate.is_set():
                self._gate.clear()  # Close the gate (Red Light).
                retry_after = response.headers.get("Retry-After")
                ratelimit_remaining_requests = response.headers.get("x-ratelimit-remaining")

                if ratelimit_remaining_requests and int(ratelimit_remaining_requests) == 0:
                    logger.warning(
                        "Rate limit quota exhausted for %s, shutting down. %s",
                        str(self.strategy),
                        RAISE_LIMIT_ADVICE,
                    )
                    self._rate_limited = True
                    self._gate.set()
                    self._abort.set()
                    return

                wait_time = int(retry_after) if retry_after and retry_after.isdigit() else 30
        finally:
            self._lock.release()  # Always release BEFORE sleeping.

        if wait_time is not None:
            # We won the election — sleep outside the lock, then reopen.
            logger.warning("HTTP %d rate limit! Pausing all threads for %ds", response.status_code, wait_time)

            # Sleep in 1-second increments to allow graceful abort (Ctrl+C / shutdown()).
            for _ in range(wait_time):
                if self._abort.is_set():
                    break
                time.sleep(1)

            self._gate.set()  # Open the gate (Green Light).
            logger.info("Rate limit period over. Resuming...")
        else:
            # Another thread closed the gate while we waited for the lock.
            self._gate.wait()

    def shutdown(self) -> None:
        """Signal all worker threads to stop processing and exit cleanly."""
        self._abort.set()
        self._gate.set()  # Unblock any threads waiting at the gate.
