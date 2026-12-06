"""A routed scope stays private unless every installed tarball of a package is a public release."""

from unittest.mock import MagicMock

from ossiq.domain.common import ConstraintType
from ossiq.domain.privacy import PrivateNames
from ossiq.domain.project import ConstraintSource, InstalledCopy
from ossiq.service.project.mirrors import confirm_mirrored, with_served_routes
from ossiq.service.project.models import DependencyDescriptor

ROUTED = PrivateNames(patterns=("@declared/*",), routed=("@corp/*", "@declared/*"))
INFO = ConstraintSource(type=ConstraintType.DECLARED, source_file="package.json")


def dep(name: str, *copies: tuple[str, str | None]) -> DependencyDescriptor:
    return DependencyDescriptor(
        name=name,
        canonical_name=name,
        version=copies[0][0],
        is_optional=False,
        dependency_path=None,
        version_constraint=None,
        constraint_info=INFO,
        installed_copies=[InstalledCopy(version, (), INFO, integrity) for version, integrity in copies],
    )


def registry(*signed: tuple[str, str, str]) -> MagicMock:
    """A registry holding npm's signature for each (name, version, integrity) in *signed*."""
    api = MagicMock()
    api.is_public_release.side_effect = lambda name, version, integrity: (name, version, integrity) in signed
    return api


def test_a_package_whose_tarball_is_a_public_release_is_cleared():
    api = registry(("@corp/lib", "1.0.0", "sha512-a"))

    names = confirm_mirrored(ROUTED, [dep("@corp/lib", ("1.0.0", "sha512-a"))], api)

    assert not names.covers("@corp/lib")


def test_the_same_tarball_under_another_name_or_version_is_not_a_match():
    api = registry(("lodash", "1.0.0", "sha512-a"), ("@corp/other", "2.0.0", "sha512-b"))

    names = confirm_mirrored(
        ROUTED, [dep("@corp/lib", ("1.0.0", "sha512-a")), dep("@corp/other", ("1.0.0", "sha512-b"))], api
    )

    assert names.covers("@corp/lib") and names.covers("@corp/other")


def test_one_private_copy_keeps_the_whole_package_private():
    api = registry(("@corp/lib", "1.0.0", "sha512-a"))

    names = confirm_mirrored(ROUTED, [dep("@corp/lib", ("1.0.0", "sha512-a"), ("2.0.0", "sha512-b"))], api)

    assert names.covers("@corp/lib")


def test_a_copy_with_no_recorded_hash_stays_private():
    api = registry()

    assert confirm_mirrored(ROUTED, [dep("@corp/lib", ("1.0.0", None))], api).covers("@corp/lib")
    api.is_public_release.assert_not_called()


def test_a_package_with_no_copies_stays_private():
    descriptor = dep("@corp/lib", ("1.0.0", "sha512-a"))
    descriptor.installed_copies.clear()

    assert confirm_mirrored(ROUTED, [descriptor], registry()).covers("@corp/lib")


def test_a_registry_without_npm_signatures_leaves_every_name_private():
    names = confirm_mirrored(ROUTED, [dep("@corp/lib", ("1.0.0", "sha512-a"))], registry())

    assert names.covers("@corp/lib")


def test_a_declared_private_name_is_not_asked_about_and_never_cleared():
    api = registry(("@declared/lib", "1.0.0", "sha512-a"))

    names = confirm_mirrored(ROUTED, [dep("@declared/lib", ("1.0.0", "sha512-a"))], api)

    assert names.covers("@declared/lib")
    api.is_public_release.assert_not_called()


def test_a_project_with_nothing_routed_asks_nobody():
    api = registry()

    assert confirm_mirrored(PrivateNames(), [dep("lodash", ("1.0.0", "sha512-a"))], api) == PrivateNames()
    api.is_public_release.assert_not_called()


class TestWithServedRoutes:
    """A package an extra index served is private from the scan on, though no config line names it."""

    @staticmethod
    def registry(default: str, served: dict[str, str]) -> MagicMock:
        api = MagicMock()
        api.registry_url = default
        api.registry_url_for.side_effect = lambda name: served.get(name, default)
        return api

    def test_a_package_a_non_default_index_served_becomes_private(self):
        api = self.registry("https://pypi.org/simple", {"acme-lib": "https://pkgs.test/simple"})

        names = with_served_routes(PrivateNames(), api, ["acme-lib", "requests"])

        assert names.covers("acme-lib") and names.inferred("acme-lib")
        assert not names.covers("requests")

    def test_nothing_served_elsewhere_returns_the_same_object(self):
        names = PrivateNames()

        assert with_served_routes(names, self.registry("https://pypi.org/simple", {}), ["requests"]) is names

    def test_public_packages_still_clear_it(self):
        api = self.registry("https://pypi.org/simple", {"torch": "https://download.pytorch.org/whl/simple"})

        names = with_served_routes(PrivateNames(public=("torch*",)), api, ["torch"])

        assert not names.covers("torch")

    def test_a_listed_name_stays_private_whatever_serves_it(self):
        api = self.registry("https://pypi.org/simple", {"torch": "https://download.pytorch.org/whl/simple"})

        names = with_served_routes(PrivateNames(patterns=("torch",), public=("torch*",)), api, ["torch"])

        assert names.covers("torch")
