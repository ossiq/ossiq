"""
A package manager's own limit on how recent a release it will install.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatchcase

from ossiq.domain.common import normalize_dist_name


@dataclass(frozen=True)
class ReleaseCutoff:
    """Latest publish instant a package manager will resolve to, globally and per package.

    The package manager enforces it on every version it moves to, whatever OSS IQ recommends. uv
    and npm leave an already-locked version alone even when it postdates the cutoff; pnpm 11 and
    later re-check locked entries too.

    Attributes:
        source: The setting that imposes the cutoff, as messages name it (e.g. "uv exclude-newer").
        default: Cutoff for every package without its own entry; None when there is none.
        per_package: Overrides keyed by `normalize_dist_name`, or by a lowercase glob when the key
            contains `*` (pnpm's `minimumReleaseAgeExclude: ["@org/*"]`). A None value lifts the
            cutoff for that package (uv's `exclude-newer-package = { name = false }`).
        exempt_versions: Releases admitted whatever their publish time, keyed like `per_package`
            (pnpm's `minimumReleaseAgeExclude: ["nx@21.6.5"]`).
        exception_setting: Where OSS IQ writes a per-release exception, as messages name it (e.g.
            "[tool.uv] exclude-newer-package"); None when the package manager has no such setting.
        admits_undated: Whether a release with no publish time passes where a cutoff applies. False
            for uv and pip, which refuse a file whose index sends no upload time (uv drops it, pip
            fails the install); npm and pnpm read the registry's own `time`, so they keep True.
    """

    source: str
    default: datetime | None = None
    per_package: Mapping[str, datetime | None] = field(default_factory=dict)
    exempt_versions: Mapping[str, frozenset[str]] = field(default_factory=dict)
    exception_setting: str | None = None
    admits_undated: bool = True

    def cutoff_for(self, package_name: str) -> datetime | None:
        """Return the cutoff that applies to `package_name`, or None when it is unrestricted."""
        key = normalize_dist_name(package_name)
        if key in self.per_package:
            return self.per_package[key]
        # Globs match the raw lowercase name: normalize_dist_name("react-*") would cut it to "react".
        name = package_name.lower()
        for pattern, cutoff in self.per_package.items():
            if "*" in pattern and fnmatchcase(name, pattern):
                return cutoff
        return self.default

    def exempt_for(self, package_name: str) -> frozenset[str]:
        """Return the releases of `package_name` admitted whatever their publish time."""
        return self.exempt_versions.get(normalize_dist_name(package_name), frozenset())

    def admits(self, package_name: str, published_at: datetime | None, version: str | None = None) -> bool:
        """Return whether the package manager would move `package_name` to a release published then.

        An unknown publish time is admitted unless the package manager refuses it (`admits_undated`),
        which is the one place OSS IQ's "missing data never withholds" gives way to the installer.
        Pass `version` wherever it is known, so an exempt release is admitted.
        """
        if version is not None and version in self.exempt_for(package_name):
            return True
        cutoff = self.cutoff_for(package_name)
        if cutoff is None:
            return True
        return self.admits_undated if published_at is None else published_at <= cutoff
