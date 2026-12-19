"""ossiq — dependency health and security scanner."""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ossiq.domain.cve import CVE
    from ossiq.domain.package import Package
    from ossiq.domain.version import VersionsDifference
    from ossiq.service.project.models import ScanRecord, ScanResult
    from ossiq.service.project.scan import scan
    from ossiq.settings import Settings
    from ossiq.sources.core import AbstractProjectSources

# Loaded on first use: `ossiq hook` runs before every agent command and must not import the scan pipeline.
EXPORTS = {
    "scan": "ossiq.service.project.scan",
    "ScanResult": "ossiq.service.project.models",
    "ScanRecord": "ossiq.service.project.models",
    "Settings": "ossiq.settings",
    "CVE": "ossiq.domain.cve",
    "Package": "ossiq.domain.package",
    "VersionsDifference": "ossiq.domain.version",
    "AbstractProjectSources": "ossiq.sources.core",
}

__all__ = [
    "scan",
    "ScanResult",
    "ScanRecord",
    "Settings",
    "CVE",
    "Package",
    "VersionsDifference",
    "AbstractProjectSources",
]

__author__ = "Maksym Klymyshyn"
__email__ = "klymyshyn@gmail.com"


def __getattr__(name: str) -> Any:
    if name not in EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = globals()[name] = getattr(import_module(EXPORTS[name]), name)
    return value
