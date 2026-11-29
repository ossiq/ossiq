"""
Common tools for network clients
"""

from typing import Any

import pydantic_core
import requests
from requests.adapters import HTTPAdapter

from ossiq.domain.common import get_version


def get_user_agent():
    """
    Get HTTP User-Agent
    """
    return f"ossiq-research-tool {get_version()}"


def make_session(pool_size: int) -> requests.Session:
    """A session with OSS IQ's User-Agent that keeps up to *pool_size* connections open per host.

    Past that many concurrent requests to one host, urllib3 opens extra connections and drops them
    after use, so the size must cover the workers of every batch that runs on the session.

    Args:
        pool_size: Connections kept per host; `Settings.http_pool_size`.

    Returns:
        A session, cached when the HTTP cache is installed.
    """
    session = requests.Session()
    # No retries in the adapter: BatchClient owns them, and its rate-limit gate must see every 429.
    adapter = HTTPAdapter(pool_maxsize=pool_size)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers["User-Agent"] = get_user_agent()
    return session


def decode_registry_json(resp: requests.Response) -> Any:
    """Parse a registry document faster and smaller than `resp.json()`.

    A packument runs to tens of MB. pydantic_core parses it about twice as fast and, because it
    shares strings of 64 characters or fewer, leaves a third less of it on the heap.

    Raises:
        ValueError: The body is not JSON, which BatchClient reports as an empty response.
    """
    return pydantic_core.from_json(resp.content)
