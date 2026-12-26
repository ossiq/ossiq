"""
Pre-configured HTTP session and batch strategy for the OSV.dev CVE API.
"""

import requests

from ossiq.clients.batch import BatchClient, BatchStrategy, BatchStrategySettings, ChunkResult
from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.package import Package

OSV_API = "https://api.osv.dev/v1"

ECOSYSTEM_MAPPING = {
    ProjectPackagesRegistry.NPM: "npm",
    ProjectPackagesRegistry.PYPI: "PyPI",
}


class OsvBatchStrategy(BatchStrategy):
    """
    BatchStrategy implementation for the OSV.dev /v1/querybatch endpoint.

    prepare_item  : (Package, version or None for every version) -> OSV query dict
    perform_request: POST /querybatch with a list of query dicts
    process_response: returns (pkg_name, version or None) -> list of lightweight OSV records
    next_items: enqueues only queries that have another page
    """

    def __init__(self, session: requests.Session, base_url: str = OSV_API):
        self.session = session
        self.base_url = base_url

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(
            chunk_size=50,
            max_retries=3,
            max_workers=3,
            request_timeout=30.0,
        )

    def prepare_item(self, item: tuple[Package, str | None]) -> dict:
        pkg, version = item
        query: dict = {"package": {"name": pkg.name, "ecosystem": ECOSYSTEM_MAPPING[pkg.registry]}}
        if version is not None:
            query["version"] = version
        return query

    def perform_request(self, chunk: list) -> requests.Response:
        return self.session.post(
            f"{self.base_url}/querybatch",
            json={"queries": chunk},
            timeout=self.config.request_timeout,
        )

    def process_response(
        self, source_items: list[dict], response: ChunkResult
    ) -> dict[tuple[str, str | None], list[dict]]:
        return {
            (query["package"]["name"], query.get("version")): list(result.get("vulns", []))
            for query, result in zip(source_items, response.data[0].get("results", []), strict=True)
        }

    def next_items(self, source_items: list[dict], response: ChunkResult) -> list[dict]:
        return [
            {**query, "page_token": page_token}
            for query, result in zip(source_items, response.data[0].get("results", []), strict=True)
            if (page_token := result.get("next_page_token"))
        ]


class OsvQueryBatchStrategy(BatchStrategy):
    """Fetch every advisory of one package, in full, from /v1/query."""

    def __init__(self, session: requests.Session, base_url: str = OSV_API):
        self.session = session
        self.base_url = base_url

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(chunk_size=1, max_retries=3, max_workers=5, request_timeout=30.0)

    def prepare_item(self, item: Package) -> dict:
        return {"package": {"name": item.name, "ecosystem": ECOSYSTEM_MAPPING[item.registry]}}

    def perform_request(self, chunk: list[dict]) -> requests.Response:
        return self.session.post(f"{self.base_url}/query", json=chunk[0], timeout=self.config.request_timeout)

    def process_response(self, source_items: list[dict], response: ChunkResult) -> dict[str, list[dict]]:
        return {source_items[0]["package"]["name"]: list(response.data[0].get("vulns", []))}

    def next_items(self, source_items: list[dict], response: ChunkResult) -> list[dict]:
        page_token = response.data[0].get("next_page_token")
        return [{**source_items[0], "page_token": page_token}] if page_token else []


class OsvDetailsBatchStrategy(BatchStrategy):
    """Fetch full OSV records individually by vulnerability ID."""

    def __init__(self, session: requests.Session, base_url: str = OSV_API):
        self.session = session
        self.base_url = base_url

    @property
    def config(self) -> BatchStrategySettings:
        return BatchStrategySettings(
            chunk_size=1,
            max_retries=3,
            max_workers=5,
            request_timeout=30.0,
        )

    def prepare_item(self, item: str) -> str:
        return item

    def perform_request(self, chunk: list[str]) -> requests.Response:
        return self.session.get(
            f"{self.base_url}/vulns/{chunk[0]}",
            timeout=self.config.request_timeout,
        )

    def process_response(self, source_items: list[str], response: ChunkResult) -> dict[str, dict]:
        return {source_items[0]: response.data[0]}


__all__ = (
    "BatchClient",
    "OsvBatchStrategy",
    "OsvDetailsBatchStrategy",
    "OsvQueryBatchStrategy",
)
