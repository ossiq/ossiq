"""Which packages the user lets move to a pre-release."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Prereleases:
    """`--allow-prerelease` (everywhere) and `--allow-prerelease-package` (by name)."""

    everywhere: bool = False
    packages: frozenset[str] = frozenset()

    def allowed(self, package_name: str) -> bool:
        """Return True when *package_name* may take a pre-release."""
        return self.everywhere or package_name in self.packages


NO_PRERELEASES = Prereleases()
