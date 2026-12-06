"""The changelog lookups behind an upgrade preview: changelog IQ, or a pointer when it is switched off."""

import pytest

from ossiq.domain.changelog import ChangelogStatus
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.service.upgrade.models import StepPackage
from ossiq.service.upgrade.preview import changelog_withheld, release_history_fetcher, release_history_url


def move(registry_name: str) -> StepPackage:
    return StepPackage(
        move_key=registry_name,
        name=registry_name,
        registry_name=registry_name,
        is_direct=True,
        current="1.0.0",
        target="2.0.0",
    )


@pytest.mark.parametrize(
    ("ecosystem", "name", "url"),
    [
        ("npm", "zod", "https://www.npmjs.com/package/zod?activeTab=versions"),
        ("npm", "@types/node", "https://www.npmjs.com/package/@types/node?activeTab=versions"),
        ("pypi", "requests", "https://pypi.org/project/requests/#history"),
    ],
)
def test_the_release_history_is_the_registrys_own_page(ecosystem: str, name: str, url: str) -> None:
    assert release_history_url(ecosystem, name) == url


def test_the_offline_fetcher_answers_off_with_the_link_and_asks_nobody() -> None:
    changelog = release_history_fetcher()("pypi", move("requests"))

    assert changelog.status is ChangelogStatus.OFF
    assert changelog.web_url == "https://pypi.org/project/requests/#history"
    assert changelog.source_url == ""
    assert changelog.items == ()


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
