"""
Pre-configured HTTP session and batch strategy for the NPM registry API.
"""

from typing import Any

import requests

from ossiq.clients.batch import BatchClient, BatchStrategy, BatchStrategySettings, ChunkResult
from ossiq.clients.common import decode_registry_json

NPM_REGISTRY = "https://registry.npmjs.org"


class NpmBatchStrategy(BatchStrategy):
    """
    BatchStrategy implementation for the NPM registry.

    Since NPM has no bulk info endpoint, chunk_size=1 fetches packages
    individually but in parallel across max_workers threads.

    prepare_item  : package name string (identity — used as key in process_response)
    perform_request: GET /{name}
    process_response: returns {name: raw_registry_json}
    """

    def __init__(self, session: requests.Session, base_url: str = NPM_REGISTRY):
        self.session = session
        self.base_url = base_url

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(
            chunk_size=1,
            max_retries=3,
            max_workers=5,
            request_timeout=15.0,
        )

    def prepare_item(self, item: str) -> str:
        return item

    def perform_request(self, chunk: list) -> requests.Response:
        name = chunk[0]
        return self.session.get(f"{self.base_url}/{name}", timeout=self.config.request_timeout)

    def decode_response(self, resp: requests.Response) -> Any:
        return decode_registry_json(resp)

    def process_response(self, source_items: list, response: ChunkResult) -> dict[str, dict]:  # noqa: ARG002
        return {source_items[0]: response.data[0]}


__all__ = ("BatchClient", "NpmBatchStrategy")
