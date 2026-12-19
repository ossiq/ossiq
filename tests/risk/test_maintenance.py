"""Tests for the deprecation-evidence collector."""

import pytest

from ossiq.risk.maintenance import (
    DEPRECATION_NONE,
    DEPRECATION_STRONG,
    DEPRECATION_WEAK,
    INACTIVE_CLASSIFIER,
    DeprecationEvidence,
    DeprecationSignal,
    deprecation_evidence,
    named_successor,
)


def evidence(
    *,
    archived: bool | None = None,
    classifiers: list[str] | None = None,
    all_releases_yanked: bool = False,
    registry_deprecated: bool = False,
    deprecation_message: str | None = None,
    repo_description: str | None = None,
    summary: str | None = None,
    topics: list[str] | None = None,
    readme_head: str | None = None,
    pinned_titles: list[str] | None = None,
) -> DeprecationEvidence:
    return deprecation_evidence(
        archived=archived,
        classifiers=classifiers or [],
        all_releases_yanked=all_releases_yanked,
        registry_deprecated=registry_deprecated,
        deprecation_message=deprecation_message,
        repo_description=repo_description,
        summary=summary,
        topics=topics or [],
        readme_head=readme_head,
        pinned_titles=pinned_titles or [],
    )


class TestDeprecationSignals:
    def test_clean_package_has_no_signals(self) -> None:
        result = evidence()
        assert result.signals == frozenset()
        assert result.strength == DEPRECATION_NONE

    def test_archived_repo(self) -> None:
        assert DeprecationSignal.ARCHIVED in evidence(archived=True).signals

    def test_registry_deprecation_and_all_yanked_both_set_the_signal(self) -> None:
        assert DeprecationSignal.REGISTRY_DEPRECATED in evidence(registry_deprecated=True).signals
        assert DeprecationSignal.REGISTRY_DEPRECATED in evidence(all_releases_yanked=True).signals

    def test_inactive_classifier(self) -> None:
        result = evidence(classifiers=["Programming Language :: Python", INACTIVE_CLASSIFIER])
        assert DeprecationSignal.INACTIVE_CLASSIFIER in result.signals

    def test_deprecation_topic(self) -> None:
        assert DeprecationSignal.TOPIC_TAGGED in evidence(topics=["python", "deprecated"]).signals

    def test_description_phrase(self) -> None:
        result = evidence(repo_description="[DEPRECATED] no longer maintained, use foo instead")
        assert DeprecationSignal.DESCRIPTION_MARKED in result.signals

    def test_readme_banner(self) -> None:
        result = evidence(readme_head="# my-lib\n\n> This project is deprecated.\n")
        assert DeprecationSignal.README_MARKED in result.signals

    def test_pinned_migration_notice(self) -> None:
        result = evidence(pinned_titles=["Roadmap", "Notice: Project Deprecation & Migration Guide"])
        assert DeprecationSignal.PINNED_NOTICE in result.signals

    def test_successor_named_from_deprecation_message(self) -> None:
        result = evidence(registry_deprecated=True, deprecation_message="This package is deprecated. Use got instead.")
        assert result.successor == "got"
        assert DeprecationSignal.SUCCESSOR_NAMED in result.signals

    def test_a_call_expression_in_the_message_is_not_a_successor(self) -> None:
        # left-pad's own message: the dot inside String.prototype.padStart() is not a sentence end.
        result = evidence(registry_deprecated=True, deprecation_message="use String.prototype.padStart()")
        assert result.successor is None
        assert DeprecationSignal.SUCCESSOR_NAMED not in result.signals


class TestDeprecationStrength:
    def test_one_strong_signal_is_strong(self) -> None:
        assert evidence(archived=True).strength == DEPRECATION_STRONG

    def test_one_soft_signal_is_weak(self) -> None:
        assert evidence(topics=["deprecated"]).strength == DEPRECATION_WEAK

    def test_two_soft_signals_are_strong(self) -> None:
        result = evidence(topics=["deprecated"], repo_description="no longer maintained")
        assert result.strength == DEPRECATION_STRONG


class TestNamedSuccessor:
    def test_extracts_replacement(self) -> None:
        assert named_successor("Deprecated - please migrate to `urllib3` for new code") == "urllib3"

    def test_none_when_absent(self) -> None:
        assert named_successor("just a normal summary") is None
        assert named_successor(None) is None

    @pytest.mark.parametrize(
        ("message", "expected"),
        [
            ("Use got instead.", "got"),
            ("deprecated, use lodash.", "lodash"),
            ("Switch to `undici`", "undici"),
            ("use @scope/pkg.", "@scope/pkg"),
            ("Please use lodash.merge instead", "lodash.merge"),
        ],
    )
    def test_survives_sentence_punctuation(self, message: str, expected: str) -> None:
        assert named_successor(message) == expected

    def test_call_expression_is_not_a_package(self) -> None:
        assert named_successor("use String.prototype.padStart()") is None
