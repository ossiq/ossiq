"""The changelog lookups behind an upgrade preview: changelog IQ, or a pointer when it is switched off."""

import pytest

from ossiq.domain.changelog import ChangelogStatus
from ossiq.service.upgrade.models import StepPackage
from ossiq.service.upgrade.preview import release_history_fetcher, release_history_url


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
