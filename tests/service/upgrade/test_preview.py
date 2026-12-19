"""Which packages an upgrade preview asks changelog IQ about."""

from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.service.upgrade.models import StepPackage
from ossiq.service.upgrade.preview import changelog_withheld


class TestChangelogWithheld:
    """A package is kept off changelog IQ by the config's say-so or by the scan's."""

    @staticmethod
    def package(*, private: bool) -> StepPackage:
        return StepPackage(
            move_key="acme-lib", name="acme-lib", registry_name="acme-lib", is_direct=True,
            current="1.0.0", target="2.0.0", is_private=private,
        )  # fmt: skip

    def test_the_scans_verdict_alone_withholds_it(self):
        assert changelog_withheld(PrivateNames(), self.package(private=True))

    def test_the_configs_listing_alone_withholds_it(self):
        assert changelog_withheld(PrivateNames(patterns=("acme-*",)), self.package(private=False))

    def test_a_package_neither_calls_private_is_asked_about(self):
        assert not changelog_withheld(PrivateNames(), self.package(private=False))

    def test_sharing_with_changelog_iq_lifts_both(self):
        shared = PrivateNames(patterns=("acme-*",), shared_with=frozenset({EgressService.CHANGELOG_IQ}))

        assert not changelog_withheld(shared, self.package(private=True))
