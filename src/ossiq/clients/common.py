"""
Common tools for network clients
"""

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

import pydantic_core
import requests
from requests.adapters import HTTPAdapter
from requests.auth import AuthBase

from ossiq.domain.common import RegistryCredential, get_version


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


def nerf_dart(url: str) -> str:
    """The `//host[:port]/path` npm keys a registry's credentials by, without userinfo, query or trailing slash.

    shortcut: an explicit default port (`:443`) is kept as written, where npm drops it; an `.npmrc` that
    spells the port out for a default-port registry would not match. Normalise both if users hit it.
    """
    parts = urlsplit(url)
    return f"//{parts.netloc.rpartition('@')[2]}{parts.path}".rstrip("/")


def credential_for(url: str, credentials: Mapping[str, RegistryCredential]) -> RegistryCredential | None:
    """The credential whose prefix is the longest one *url* sits under, as npm walks up a URL's path.

    A prefix matches on a path boundary, so `//npm.corp/repo` covers `//npm.corp/repo/left-pad` and not
    `//npm.corp/repository`.

    Args:
        url: The request URL.
        credentials: Credentials by `//host[:port]/path/` prefix.
    """
    target = nerf_dart(url)
    best: tuple[str, RegistryCredential] | None = None
    for prefix, credential in credentials.items():
        bare = prefix.rstrip("/")
        if (target == bare or target.startswith(f"{bare}/")) and (best is None or len(bare) > len(best[0])):
            best = (bare, credential)
    return best[1] if best else None


class PrefixAuth(AuthBase):
    """Attach the credential whose prefix a request's URL sits under, and nothing to any other URL.

    `requests` strips `Authorization` when a redirect leaves the host and does not run this hook again
    for the hop, so a token never follows a registry's redirect to a CDN. Setting it on a session turns
    `.netrc` off for that session, so a caller sets it only when it has a credential to send.
    """

    def __init__(self, credentials: Mapping[str, RegistryCredential]):
        self.credentials = dict(credentials)

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        credential = credential_for(r.url or "", self.credentials)
        if credential is not None and credential.authorization:
            r.headers["Authorization"] = credential.authorization
        return r
