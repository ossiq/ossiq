# pylint: disable=redefined-outer-name,unused-variable,protected-access,unused-argument
"""
Tests for PackageRegistryApiPypi adapter.

Tests focus on:
1. API sanity checks (methods work after refactoring)
2. Edge cases (legacy versions, invalid PEP 440)
3. Yanked packages handling
"""

import base64
from contextlib import contextmanager
from dataclasses import dataclass
from unittest.mock import patch
from urllib.parse import urlsplit

import pytest
from packaging.version import InvalidVersion

from ossiq.adapters.api_pypi import (
    PackageRegistryApiPypi,
    earliest_upload_iso,
    get_repo_url,
    is_valid_pep440_version,
    latest_release,
    pypi_registry_status,
    pypi_trust_tier,
)
from ossiq.adapters.package_managers.api_pypi import pypi_credentials
from ossiq.clients.client_pypi import WHEEL_TAIL_BYTES, SimpleIndex
from ossiq.domain.common import CapReach, ConstraintType, ProjectPackagesRegistry, PypiIndex, RegistryStatus
from ossiq.domain.diagnostics import DataSourceStatus, DegradeReason
from ossiq.domain.exceptions import RegistryAuthError, UnableLoadPackage
from ossiq.domain.provenance import TrustTier
from ossiq.domain.requirement_scope import RequirementScope
from ossiq.domain.version import (
    VERSION_DIFF_BUILD,
    VERSION_DIFF_MAJOR,
    VERSION_DIFF_MINOR,
    VERSION_DIFF_PATCH,
    VERSION_DIFF_PRERELEASE,
    VERSION_LATEST,
    VERSION_NO_DIFF,
)
from ossiq.service.project.prefetch import prefetch_packages_info
from ossiq.settings import Settings
from tests.clients.wheels import METADATA, build_wheel, serve_file

# ============================================================================
# Fixtures
# ============================================================================


@pytest.fixture
def pypi_api():
    """A PyPI API instance whose Simple API page comes back empty unless a test patches it, so no test goes online."""
    api = PackageRegistryApiPypi(Settings())
    with patch.object(api._index_batch_client, "run_batch", side_effect=lambda names: iter([])):
        yield api


@pytest.fixture
def mock_pypi_response(pypi_api):
    """
    Fixture to mock PyPI registry API responses.

    Stores the document directly, bypassing HTTP, so packages_info_batch
    and package_versions answer without network calls.
    """

    class MockHelper:
        def set_response(self, name: str, data: dict):
            pypi_api.store_project(name, data)

        def clear(self):
            pypi_api.packages.clear()
            pypi_api.releases.clear()

    return MockHelper()


@contextmanager
def serve(pypi_api, *documents: dict, status: dict | None = None, provenance: dict | None = None):
    """Make the Simple API list these legacy-shaped documents' releases, and the JSON API return their `info`."""
    names = {document["info"]["name"]: document for document in documents}
    pages = {
        name: SimpleIndex(status=status or {}, provenance=provenance or {}, releases=document["releases"])
        for name, document in names.items()
    }
    with (
        patch.object(
            pypi_api._index_batch_client,
            "run_batch",
            side_effect=lambda wanted: iter([{n: pages[n] for n in wanted if n in pages}]),
        ) as index_batch,
        patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            side_effect=lambda pairs, *_: {(n, v): names[n]["info"] for n, v in pairs},
        ),
    ):
        yield index_batch


# ============================================================================
# Test is_valid_pep440_version helper
# ============================================================================


class TestIsValidPEP440Version:
    """Test the PEP 440 version validation helper."""

    def test_valid_simple_version(self):
        """Valid simple version should return True."""
        assert is_valid_pep440_version("1.2.3") is True

    def test_valid_two_part_version(self):
        """Valid two-part version should return True."""
        assert is_valid_pep440_version("3.11") is True

    def test_valid_prerelease_alpha(self):
        """Valid alpha prerelease should return True."""
        assert is_valid_pep440_version("1.0.0a1") is True

    def test_valid_prerelease_beta(self):
        """Valid beta prerelease should return True."""
        assert is_valid_pep440_version("1.0.0b2") is True

    def test_valid_prerelease_rc(self):
        """Valid release candidate should return True."""
        assert is_valid_pep440_version("1.0.0rc1") is True

    def test_valid_dev_version(self):
        """Valid dev version should return True."""
        assert is_valid_pep440_version("1.0.0.dev0") is True

    def test_valid_post_version(self):
        """Valid post version should return True."""
        assert is_valid_pep440_version("1.0.0.post1") is True

    def test_invalid_legacy_dev_r(self):
        """Legacy 'dev-r' format should return False."""
        assert is_valid_pep440_version("0.1dev-r1716") is False

    def test_invalid_with_spaces(self):
        """Version with spaces should return False."""
        assert is_valid_pep440_version("1.0 alpha") is False

    def test_invalid_random_string(self):
        """Random string should return False."""
        assert is_valid_pep440_version("not-a-version") is False

    def test_invalid_empty_string(self):
        """Empty string should return False."""
        assert is_valid_pep440_version("") is False


# ============================================================================
# Test compare_versions (API sanity)
# ============================================================================


class TestCompareVersions:
    """Test version comparison using PEP 440 semantics."""

    def test_compare_less_than(self, pypi_api):
        """Lower version should return -1."""
        result = pypi_api.compare_versions("1.0.0", "2.0.0")
        assert result == -1

    def test_compare_greater_than(self, pypi_api):
        """Higher version should return 1."""
        result = pypi_api.compare_versions("2.0.0", "1.0.0")
        assert result == 1

    def test_compare_equal(self, pypi_api):
        """Equal versions should return 0."""
        result = pypi_api.compare_versions("1.0.0", "1.0.0")
        assert result == 0

    def test_compare_prerelease_vs_release(self, pypi_api):
        """Prerelease should be less than release."""
        result = pypi_api.compare_versions("1.0.0a1", "1.0.0")
        assert result == -1

    def test_compare_two_part_versions(self, pypi_api):
        """Should handle two-part versions like Python versions."""
        result = pypi_api.compare_versions("3.10", "3.11")
        assert result == -1

    def test_compare_raises_on_invalid_version(self, pypi_api):
        """Should raise InvalidVersion for legacy versions."""
        with pytest.raises(InvalidVersion):
            pypi_api.compare_versions("0.1dev-r1716", "1.0.0")


# ============================================================================
# Test difference_versions (API sanity + edge cases)
# ============================================================================


class TestDifferenceVersions:
    """Test version difference calculation."""

    def test_difference_major(self, pypi_api):
        """Major version difference should be detected."""
        diff = pypi_api.difference_versions("1.0.0", "2.0.0")
        assert diff.diff_index == VERSION_DIFF_MAJOR
        assert diff.version1 == "1.0.0"
        assert diff.version2 == "2.0.0"

    def test_difference_minor(self, pypi_api):
        """Minor version difference should be detected."""
        diff = pypi_api.difference_versions("1.0.0", "1.1.0")
        assert diff.diff_index == VERSION_DIFF_MINOR

    def test_difference_patch(self, pypi_api):
        """Patch version difference should be detected."""
        diff = pypi_api.difference_versions("1.0.0", "1.0.1")
        assert diff.diff_index == VERSION_DIFF_PATCH

    def test_difference_prerelease(self, pypi_api):
        """Prerelease difference should be detected."""
        diff = pypi_api.difference_versions("1.0.0a1", "1.0.0a2")
        assert diff.diff_index == VERSION_DIFF_PRERELEASE

    def test_difference_dev(self, pypi_api):
        """Dev version difference should be detected as build."""
        diff = pypi_api.difference_versions("1.0.0.dev0", "1.0.0.dev1")
        assert diff.diff_index == VERSION_DIFF_BUILD

    def test_difference_post(self, pypi_api):
        """Post version difference should be detected as build."""
        diff = pypi_api.difference_versions("1.0.0.post1", "1.0.0.post2")
        assert diff.diff_index == VERSION_DIFF_BUILD

    def test_difference_identical(self, pypi_api):
        """Identical versions should return LATEST."""
        diff = pypi_api.difference_versions("1.0.0", "1.0.0")
        assert diff.diff_index == VERSION_LATEST

    def test_difference_none_first(self, pypi_api):
        """None as first version should return NO_DIFF."""
        diff = pypi_api.difference_versions(None, "1.0.0")
        assert diff.diff_index == VERSION_NO_DIFF
        assert diff.version1 == "N/A"

    def test_difference_none_second(self, pypi_api):
        """None as second version should return NO_DIFF."""
        diff = pypi_api.difference_versions("1.0.0", None)
        assert diff.diff_index == VERSION_NO_DIFF
        assert diff.version2 == "N/A"

    def test_difference_empty_string(self, pypi_api):
        """Empty string should return NO_DIFF."""
        diff = pypi_api.difference_versions("", "1.0.0")
        assert diff.diff_index == VERSION_NO_DIFF

    def test_difference_two_part_python_versions(self, pypi_api):
        """Should handle Python-style two-part versions."""
        diff = pypi_api.difference_versions("3.10", "3.11")
        assert diff.diff_index == VERSION_DIFF_MINOR

    def test_difference_string_equality_optimization(self, pypi_api):
        """String equality should be checked before parsing (optimization)."""
        # This should not call Version() constructor
        diff = pypi_api.difference_versions("1.0.0", "1.0.0")
        assert diff.diff_index == VERSION_LATEST

    def test_difference_raises_on_invalid_version(self, pypi_api):
        """Should raise InvalidVersion for legacy versions (not filtered)."""
        with pytest.raises(InvalidVersion):
            pypi_api.difference_versions("0.1dev-r1716", "1.0.0")


# ============================================================================
# Test packages_info_batch
# ============================================================================


class TestPackageInfosBatch:
    """Test packages_info_batch() method."""

    def test_returns_mapping_of_name_to_package(self, pypi_api):
        """Batch result maps each name to a Package instance."""
        raw = {
            "requests": {
                "info": {
                    "name": "requests",
                    "version": "2.31.0",
                    "project_urls": {},
                    "author": "Kenneth Reitz",
                    "home_page": "https://requests.readthedocs.io",
                    "summary": "HTTP for Humans",
                    "package_url": "https://pypi.org/project/requests/",
                    "license": "Apache 2.0",
                },
                "releases": {"2.31.0": [{}]},
            }
        }
        with serve(pypi_api, raw["requests"]):
            result = pypi_api.packages_info_batch(["requests"]).data

        assert "requests" in result
        assert result["requests"].name == "requests"
        assert result["requests"].latest_version == "2.31.0"

    def test_a_package_the_registry_did_not_return_is_reported_not_raised(self, pypi_api):
        fetch = pypi_api.packages_info_batch(["missing-pkg"])
        assert fetch.data == {}
        assert list(fetch.failed) == ["missing-pkg"]

    def test_package_info_still_raises_for_a_package_the_registry_did_not_return(self, pypi_api):
        with pytest.raises(UnableLoadPackage):
            pypi_api.package_info("missing-pkg")

    def test_a_stored_package_is_not_refetched(self, pypi_api):
        """Names already stored are not asked for again."""
        pypi_api.store_project(
            "cached-pkg",
            {
                "info": {
                    "name": "cached-pkg",
                    "version": "1.0.0",
                    "project_urls": {},
                    "author": None,
                    "home_page": None,
                    "summary": None,
                    "package_url": None,
                    "license": None,
                },
                "releases": {},
            },
        )
        with patch.object(pypi_api._index_batch_client, "run_batch", return_value=iter([])) as mock_run:
            result = pypi_api.packages_info_batch(["cached-pkg"]).data

        mock_run.assert_not_called()
        assert result["cached-pkg"].latest_version == "1.0.0"

    def test_latest_version_corrected_away_from_a_prerelease(self, pypi_api):
        """The reported issue: PyPI's own info.version is simply the most recent upload, with no
        stability filtering - pydantic 2.14.0b2 as 'latest' even though pip install pydantic
        (without --pre) would resolve to the last stable 2.13.x release.
        """
        raw = {
            "pydantic": {
                "info": {
                    "name": "pydantic",
                    "version": "2.14.0b2",
                    "project_urls": {},
                    "author": None,
                    "home_page": None,
                    "summary": None,
                    "package_url": None,
                    "license": None,
                },
                "releases": {
                    "2.13.4": [{}],
                    "2.13.5": [{}],
                    "2.14.0b1": [{}],
                    "2.14.0b2": [{}],
                },
            }
        }
        with serve(pypi_api, raw["pydantic"]):
            result = pypi_api.packages_info_batch(["pydantic"]).data

        assert result["pydantic"].latest_version == "2.13.5"

    def test_latest_version_unchanged_when_already_stable(self, pypi_api):
        raw = {
            "requests": {
                "info": {
                    "name": "requests",
                    "version": "2.31.0",
                    "project_urls": {},
                    "author": None,
                    "home_page": None,
                    "summary": None,
                    "package_url": None,
                    "license": None,
                },
                "releases": {"2.30.0": [{}], "2.31.0": [{}]},
            }
        }
        with serve(pypi_api, raw["requests"]):
            result = pypi_api.packages_info_batch(["requests"]).data

        assert result["requests"].latest_version == "2.31.0"


def raw_project(name: str = "demo") -> dict:
    return {
        "info": {"name": name, "version": "1.0.0", "project_urls": {}, "classifiers": []},
        "releases": {"1.0.0": [{"yanked": False}]},
    }


class TestRegistryStatus:
    """PEP 792 project status: the legacy JSON API has none, so it comes from the Simple API page."""

    @staticmethod
    def load(pypi_api, name: str, status: dict):
        """Run packages_info_batch against a Simple page that declares *status*."""
        with serve(pypi_api, raw_project(name), status=status) as index_batch:
            package = pypi_api.packages_info_batch([name]).data[name]
        return package, index_batch

    def test_an_archived_project_is_archived_and_counts_as_deprecated(self, pypi_api):
        package, _ = self.load(pypi_api, "typed-ast", {"status": "archived"})

        assert package.registry_status == RegistryStatus.ARCHIVED
        assert package.is_deprecated is True

    def test_a_deprecated_project_carries_the_indexs_reason(self, pypi_api):
        package, _ = self.load(pypi_api, "old-lib", {"status": "deprecated", "reason": "Use new-lib instead"})

        assert package.registry_status == RegistryStatus.DEPRECATED
        assert package.deprecation_message == "Use new-lib instead"

    def test_a_quarantined_project_is_not_deprecated(self, pypi_api):
        package, _ = self.load(pypi_api, "evil", {"status": "quarantined"})

        assert package.registry_status == RegistryStatus.QUARANTINED
        assert package.is_deprecated is False

    def test_a_page_with_no_status_means_active(self, pypi_api):
        # PEP 792 lets the index omit the status for an active project.
        package, _ = self.load(pypi_api, "demo", {})

        assert package.registry_status == RegistryStatus.ACTIVE
        assert package.deprecation_message is None

    def test_a_status_this_code_does_not_know_is_unjudged_not_active(self, pypi_api):
        package, _ = self.load(pypi_api, "demo", {"status": "frozen"})

        assert package.registry_status is None

    def test_only_newly_fetched_packages_are_asked_for_their_status(self, pypi_api):
        _, status_batch = self.load(pypi_api, "demo", {"status": "active"})
        status_batch.assert_called_once_with(["demo"])

        with patch.object(pypi_api._index_batch_client, "run_batch", return_value=iter([])) as again:
            package = pypi_api.packages_info_batch(["demo"]).data["demo"]

        again.assert_not_called()
        # The first answer is remembered, not asked for again.
        assert package.registry_status == RegistryStatus.ACTIVE

    def test_a_package_the_index_did_not_return_is_reported_and_is_not_stored(self, pypi_api):
        fetch = pypi_api.packages_info_batch(["missing"])

        assert list(fetch.failed) == ["missing"]

        assert "missing" not in pypi_api.packages


class TestPypiTrustTier:
    ATTESTED = "https://pypi.org/integrity/demo/1.0.0/demo-1.0.0.tar.gz/provenance"
    TWO_FILES = [{"filename": "demo-1.0.0.tar.gz"}, {"filename": "demo-1.0.0-py3-none-any.whl"}]

    def test_a_release_with_every_file_attested_is_a_trusted_publisher_release(self):
        provenance = {"demo-1.0.0.tar.gz": self.ATTESTED, "demo-1.0.0-py3-none-any.whl": self.ATTESTED}

        assert pypi_trust_tier(self.TWO_FILES, provenance) == TrustTier.TRUSTED_PUBLISHER

    def test_one_unattested_file_makes_the_whole_release_unattested(self):
        # A file added later with a stolen token carries no attestation.
        provenance = {"demo-1.0.0.tar.gz": self.ATTESTED, "demo-1.0.0-py3-none-any.whl": None}

        assert pypi_trust_tier(self.TWO_FILES, provenance) == TrustTier.NONE

    def test_a_release_published_before_attestations_existed_is_none(self):
        provenance = {"demo-1.0.0.tar.gz": None, "demo-1.0.0-py3-none-any.whl": None}

        assert pypi_trust_tier(self.TWO_FILES, provenance) == TrustTier.NONE

    def test_a_page_that_could_not_be_read_leaves_the_release_unjudged(self):
        assert pypi_trust_tier(self.TWO_FILES, None) is None

    def test_a_file_the_page_does_not_list_leaves_the_release_unjudged(self):
        # The legacy JSON and the Simple API are cached separately, so one can be a release ahead.
        assert pypi_trust_tier(self.TWO_FILES, {"demo-1.0.0.tar.gz": self.ATTESTED}) is None

    def test_a_release_with_no_files_is_unjudged(self):
        assert pypi_trust_tier([], {}) is None


class TestReleaseTrustTier:
    """The tier reaches PackageVersion through the Simple API page fetched next to the JSON metadata."""

    @staticmethod
    def releases(pypi_api, provenance: dict | None):
        raw = raw_project("demo")
        raw["releases"] = {"1.0.0": [{"filename": "demo-1.0.0.tar.gz", "yanked": False}]}
        if provenance is None:
            pypi_api.store_project("demo", raw)  # stored without its page: nothing says anything about attestations
        else:
            with serve(pypi_api, raw, provenance=provenance):
                pypi_api.packages_info_batch(["demo"])
        return {pv.version: pv for pv in pypi_api.package_versions("demo")}

    def test_an_attested_release_is_a_trusted_publisher_release(self, pypi_api):
        provenance = {"demo-1.0.0.tar.gz": "https://x/provenance"}

        assert self.releases(pypi_api, provenance)["1.0.0"].trust_tier == TrustTier.TRUSTED_PUBLISHER

    def test_an_unattested_release_is_none(self, pypi_api):
        provenance = {"demo-1.0.0.tar.gz": None}

        assert self.releases(pypi_api, provenance)["1.0.0"].trust_tier == TrustTier.NONE

    def test_a_package_stored_without_its_page_leaves_the_tier_unknown_not_none(self, pypi_api):
        assert self.releases(pypi_api, None)["1.0.0"].trust_tier is None


class TestPypiRegistryStatus:
    @pytest.mark.parametrize(
        ("project_status", "expected"),
        [
            (None, None),
            ({}, RegistryStatus.ACTIVE),
            ({"status": "active"}, RegistryStatus.ACTIVE),
            ({"status": "deprecated"}, RegistryStatus.DEPRECATED),
            ({"status": "archived", "reason": "done"}, RegistryStatus.ARCHIVED),
            ({"status": "quarantined"}, RegistryStatus.QUARANTINED),
            ({"status": "something-new"}, None),
        ],
    )
    def test_maps_the_parsed_status(self, project_status, expected):
        assert pypi_registry_status(project_status) == expected


class TestLatestRelease:
    """The Simple API names no `info.version`, so the latest release is derived from the files it lists."""

    def test_is_the_highest_release_that_is_not_yanked(self):
        releases = {"1.0": [{}], "1.5": [{}], "2.0": [{"yanked": True}]}

        assert latest_release(releases) == "1.5"

    def test_falls_back_from_a_prerelease_to_the_newest_stable_one(self):
        assert latest_release({"1.0": [{}], "2.0rc1": [{}]}) == "1.0"

    def test_still_names_a_release_when_every_one_is_yanked(self):
        assert latest_release({"1.0": [{"yanked": True}], "2.0": [{"yanked": True}]}) == "2.0"

    def test_skips_a_version_that_is_not_pep_440_and_one_without_files(self):
        assert latest_release({"1.0": [{}], "2.0": [], "banana": [{}]}) == "1.0"

    def test_is_none_without_a_usable_release(self):
        assert latest_release({"1.0": []}) is None


class TestJsonApiRoot:
    """The JSON API asked about a package; never pypi.org's for a private index set on its own."""

    @pytest.mark.parametrize(
        ("simple_url", "root"),
        [
            ("https://pypi.org/simple", "https://pypi.org/pypi"),
            ("https://nexus.test/repository/pypi-group/simple", "https://nexus.test/repository/pypi-group/pypi"),
            ("http://devpi.test/root/pypi/+simple", None),
        ],
    )
    def test_a_simple_url_set_alone_implies_its_own_json_api(self, simple_url, root):
        assert PackageRegistryApiPypi(Settings(pypi_simple_url=simple_url)).json_root_for("demo") == root

    def test_an_explicit_json_url_wins_for_the_default_index(self):
        settings = Settings(pypi_simple_url="http://devpi.test/root/+simple", pypi_json_url="http://json.test/pypi")

        assert PackageRegistryApiPypi(settings).json_root_for("demo") == "http://json.test/pypi"


class TestIndexWithoutJsonApi:
    def test_releases_and_latest_come_from_the_simple_page_alone(self):
        api = PackageRegistryApiPypi(Settings(pypi_json_url=None))
        files = {"1.0.0": [{"filename": "demo-1.0.0.tar.gz", "upload_time_iso_8601": None, "requires_python": ">=3.9"}]}
        page = SimpleIndex(status={}, provenance={}, releases=files)

        with patch.object(api._index_batch_client, "run_batch", return_value=iter([{"demo": page}])):
            package = api.packages_info_batch(["demo"]).data["demo"]

        assert (package.latest_version, package.repo_url) == ("1.0.0", None)
        (release,) = api.package_versions("demo")
        assert (release.version, release.published_date_iso) == ("1.0.0", None)
        assert release.runtime_requirements == {"python": ">=3.9"}


class TestMetadataFromTheIndexItself:
    """What a release depends on, for an index with no JSON API, against real HTTP.

    Three layouts: a JSON page whose files have `.metadata` beside them (Nexus 3.93+, Artifactory with PEP 658
    on), an HTML page with nothing but wheels (GitLab), and an index that has a JSON API too.
    """

    WHEEL = "demo-1.0.0-py3-none-any.whl"

    @staticmethod
    def registry(httpserver, *, json_api: bool = False) -> PackageRegistryApiPypi:
        return PackageRegistryApiPypi(
            Settings(
                pypi_simple_url=httpserver.url_for("/simple"),
                pypi_json_url=httpserver.url_for("/pypi") if json_api else None,
            )
        )

    def json_page(self, httpserver, *, core_metadata: bool) -> None:
        page = {
            "meta": {"api-version": "1.1"},
            "name": "demo",
            "versions": ["1.0.0"],
            "files": [
                {
                    "filename": self.WHEEL,
                    "url": httpserver.url_for(f"/files/{self.WHEEL}"),
                    "hashes": {},
                    "core-metadata": core_metadata,
                    "upload-time": "2026-01-01T00:00:00Z",
                }
            ],
        }
        httpserver.expect_request("/simple/demo/").respond_with_json(
            page, content_type="application/vnd.pypi.simple.v1+json"
        )

    @staticmethod
    def requested(httpserver) -> list[str]:
        return [request.path for request, _ in httpserver.log]

    def test_dependencies_come_from_the_metadata_file_the_page_advertises(self, httpserver):
        self.json_page(httpserver, core_metadata=True)
        httpserver.expect_request(f"/files/{self.WHEEL}.metadata").respond_with_data(METADATA)
        api = self.registry(httpserver)

        package = api.packages_info_batch(["demo"]).data["demo"]

        assert package.repo_url == "https://github.com/acme/demo"
        assert api.package_version_requires("demo", "1.0.0")["idna"] == ">=2"
        assert f"/files/{self.WHEEL}" not in self.requested(httpserver)

    def test_dependencies_come_from_the_wheel_when_the_index_has_no_metadata_files(self, httpserver):
        url = httpserver.url_for(f"/files/{self.WHEEL}")
        html = f'<html><body><a href="{url}#sha256=00">{self.WHEEL}</a></body></html>'
        httpserver.expect_request("/simple/demo/").respond_with_data(html, content_type="text/html")
        serve_file(httpserver, f"/files/{self.WHEEL}", build_wheel())
        api = self.registry(httpserver)

        package = api.packages_info_batch(["demo"]).data["demo"]

        assert package.repo_url == "https://github.com/acme/demo"
        assert api.package_version_requires("demo", "1.0.0")["idna"] == ">=2"

    def test_the_json_api_goes_first_and_the_files_are_left_alone(self, httpserver):
        self.json_page(httpserver, core_metadata=True)
        httpserver.expect_request("/pypi/demo/1.0.0/json").respond_with_json({"info": {"requires_dist": ["six>=1"]}})
        api = self.registry(httpserver, json_api=True)

        api.packages_info_batch(["demo"])

        assert api.package_version_requires("demo", "1.0.0") == {"six": ">=1"}
        assert not any(path.startswith("/files/") for path in self.requested(httpserver))

    def test_a_release_the_json_api_does_not_know_falls_back_to_its_files(self, httpserver):
        self.json_page(httpserver, core_metadata=True)
        httpserver.expect_request("/pypi/demo/1.0.0/json").respond_with_data("Not Found", status=404)
        httpserver.expect_request(f"/files/{self.WHEEL}.metadata").respond_with_data(METADATA)
        api = self.registry(httpserver, json_api=True)

        assert api.fetch_requires_dist([("demo", "1.0.0")])[("demo", "1.0.0")][0] == "idna>=2"

    def test_a_package_never_listed_has_its_page_read_for_the_files(self, httpserver):
        self.json_page(httpserver, core_metadata=True)
        httpserver.expect_request(f"/files/{self.WHEEL}.metadata").respond_with_data(METADATA)
        api = self.registry(httpserver)

        assert ("demo", "1.0.0") in api.fetch_requires_dist([("demo", "1.0.0")])

    def test_a_release_with_nothing_to_read_it_from_has_no_dependencies_but_is_still_listed(self, httpserver):
        page = {"meta": {"api-version": "1.1"}, "files": [{"filename": "demo-1.0.0.tar.gz", "url": "/f/demo.tgz"}]}
        httpserver.expect_request("/simple/demo/").respond_with_json(
            page, content_type="application/vnd.pypi.simple.v1+json"
        )
        api = self.registry(httpserver)

        package = api.packages_info_batch(["demo"]).data["demo"]

        assert package.latest_version == "1.0.0"
        assert api.package_version_requires("demo", "1.0.0") == {}
        assert api.unread_requirements() == {("demo", "1.0.0")}

    def test_a_release_whose_dependencies_were_read_is_not_reported_unread(self, httpserver):
        self.json_page(httpserver, core_metadata=True)
        httpserver.expect_request(f"/files/{self.WHEEL}.metadata").respond_with_data(METADATA)
        api = self.registry(httpserver)

        api.package_version_requires("demo", "1.0.0")

        assert api.unread_requirements() == frozenset()

    def test_a_large_wheel_on_a_server_that_ignores_range_is_reported_unread(self, httpserver):
        url = httpserver.url_for(f"/files/{self.WHEEL}")
        html = f'<html><body><a href="{url}">{self.WHEEL}</a></body></html>'
        httpserver.expect_request("/simple/demo/").respond_with_data(html, content_type="text/html")
        serve_file(httpserver, f"/files/{self.WHEEL}", build_wheel(padding=3 * WHEEL_TAIL_BYTES), honour_range=False)
        api = self.registry(httpserver)

        assert api.package_version_requires("demo", "1.0.0") == {}
        assert api.unread_requirements() == {("demo", "1.0.0")}


@dataclass(frozen=True)
class Layout:
    """Where a private index puts its pages and files."""

    simple: str
    files: str
    json_page: bool
    """PEP 691 JSON with `.metadata` files (Nexus 3.93+); else PEP 503 HTML and wheels read by Range."""


LAYOUTS = {
    # Artifactory's files live beside the repository, outside `/api/pypi/<repo>`, so the page's path doesn't cover them.
    "artifactory": Layout("/artifactory/api/pypi/py/simple", "/artifactory/py/packages", json_page=False),
    "nexus": Layout("/repository/pypi-group/simple", "/repository/pypi-group/packages", json_page=True),
    "gitlab": Layout("/api/v4/projects/7/packages/pypi/simple", "/api/v4/projects/7/packages/pypi/files/abc", False),
}


@pytest.mark.parametrize("layout", LAYOUTS.values(), ids=LAYOUTS.keys())
class TestPrivateIndexWithALogin:
    """An index that answers 401 to a request without its login, laid out the way each product lays it out."""

    WHEEL = "demo-1.0.0-py3-none-any.whl"
    LOGIN = "Basic " + base64.b64encode(b"ci:tok").decode()

    def serve(self, httpserver, layout: Layout) -> str:
        """Serve the project to the one login; returns the index URL as a project's config writes it."""
        httpserver.no_handler_status_code = 401
        host = urlsplit(httpserver.url_for("/")).netloc
        needs = {"Authorization": self.LOGIN}
        wheel = f"{layout.files}/{self.WHEEL}"
        url = httpserver.url_for(wheel)
        if layout.json_page:
            page = {
                "meta": {"api-version": "1.1"},
                "versions": ["1.0.0"],
                "files": [{"filename": self.WHEEL, "url": url, "hashes": {}, "core-metadata": True}],
            }
            httpserver.expect_request(f"{layout.simple}/demo/", headers=needs).respond_with_json(
                page, content_type="application/vnd.pypi.simple.v1+json"
            )
            httpserver.expect_request(f"{wheel}.metadata", headers=needs).respond_with_data(METADATA)
        else:
            html = f'<html><body><a href="{url}#sha256=00">{self.WHEEL}</a></body></html>'
            httpserver.expect_request(f"{layout.simple}/demo/", headers=needs).respond_with_data(
                html, content_type="text/html"
            )
            serve_file(httpserver, wheel, build_wheel(), headers=needs)
        return f"http://ci:tok@{host}{layout.simple}"

    @staticmethod
    def registry(httpserver, layout: Layout, index: str, *, login: bool) -> PackageRegistryApiPypi:
        credentials = pypi_credentials([PypiIndex(index, "`PIP_INDEX_URL`")], {}, lambda url: None) if login else {}
        settings = Settings(pypi_simple_url=httpserver.url_for(layout.simple), pypi_json_url=None)
        return PackageRegistryApiPypi(settings, credentials)

    def test_a_scan_with_the_login_reads_the_package_and_what_it_depends_on(self, httpserver, layout):
        index = self.serve(httpserver, layout)
        api = self.registry(httpserver, layout, index, login=True)

        package = api.packages_info_batch(["demo"]).data["demo"]

        assert package.latest_version == "1.0.0"
        assert api.package_version_requires("demo", "1.0.0")["idna"] == ">=2"

    def test_a_scan_without_it_stops_naming_the_host_and_where_to_put_a_login(self, httpserver, layout):
        index = self.serve(httpserver, layout)
        api = self.registry(httpserver, layout, index, login=False)

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(api, ["demo"])

        assert raised.value.host == urlsplit(httpserver.url_for("/")).hostname
        assert "PIP_INDEX_URL" in str(raised.value.hint)

    def test_a_login_the_index_refuses_names_where_it_came_from(self, httpserver, layout):
        index = self.serve(httpserver, layout).replace("ci:tok", "ci:wrong")
        api = self.registry(httpserver, layout, index, login=True)

        with pytest.raises(RegistryAuthError) as raised:
            prefetch_packages_info(api, ["demo"])

        assert "refused the login from the userinfo of `PIP_INDEX_URL`" in str(raised.value.hint)
        assert "wrong" not in str(raised.value.hint)


class TestIndexRouting:
    """Which index serves a package: its pin alone, else the extra indexes in order and then the default."""

    @staticmethod
    def page(name: str = "demo", version: str = "1.0.0") -> dict:
        return {
            "meta": {"api-version": "1.1"},
            "versions": [version],
            "files": [{"filename": f"{name}-{version}.tar.gz", "url": f"/files/{name}-{version}.tar.gz"}],
        }

    def serve(self, httpserver, prefix: str, *names: str, status: int = 200) -> None:
        # What a real index answers for an endpoint it does not have, which the derived JSON API root may be.
        httpserver.no_handler_status_code = 404
        for name in names:
            handler = httpserver.expect_request(f"{prefix}/simple/{name}/")
            if status == 200:
                handler.respond_with_json(self.page(name), content_type="application/vnd.pypi.simple.v1+json")
            else:
                handler.respond_with_data("no", status=status)

    @staticmethod
    def registry(httpserver, *, extras: tuple[str, ...] = (), pins: dict[str, str] | None = None):
        return PackageRegistryApiPypi(
            Settings(
                pypi_simple_url=httpserver.url_for("/main/simple"),
                pypi_json_url=None,
                pypi_extra_index_urls=[httpserver.url_for(f"/{extra}/simple") for extra in extras],
                pypi_package_indexes={n: httpserver.url_for(f"/{p}/simple") for n, p in (pins or {}).items()},
            )
        )

    @staticmethod
    def asked(httpserver) -> list[str]:
        """The Simple pages requested; the JSON API guesses that 404 beside them are not the point."""
        return [request.path for request, _ in httpserver.log if "/simple/" in request.path]

    def test_an_extra_index_that_has_the_package_serves_it_and_the_default_is_not_asked(self, httpserver):
        self.serve(httpserver, "/extra", "demo")
        api = self.registry(httpserver, extras=("extra",))

        fetch = api.packages_info_batch(["demo"])

        assert list(fetch.data) == ["demo"]
        assert api.registry_url_for("demo") == httpserver.url_for("/extra/simple")
        assert self.asked(httpserver) == ["/extra/simple/demo/"]

    def test_a_package_the_extra_index_lacks_falls_through_to_the_default(self, httpserver):
        self.serve(httpserver, "/extra", "demo", status=404)
        self.serve(httpserver, "/main", "demo")
        api = self.registry(httpserver, extras=("extra",))

        fetch = api.packages_info_batch(["demo"])

        assert list(fetch.data) == ["demo"] and not fetch.failed
        assert fetch.status == DataSourceStatus.OK
        assert api.registry_url_for("demo") == httpserver.url_for("/main/simple")

    def test_extras_are_asked_in_order(self, httpserver):
        self.serve(httpserver, "/one", "demo", status=404)
        self.serve(httpserver, "/two", "demo")
        self.serve(httpserver, "/main", "demo")
        api = self.registry(httpserver, extras=("one", "two"))

        api.packages_info_batch(["demo"])

        assert self.asked(httpserver) == ["/one/simple/demo/", "/two/simple/demo/"]

    def test_a_refusal_does_not_fall_through_to_another_index(self, httpserver):
        # Asking the default would read whatever another publisher put under the same name.
        self.serve(httpserver, "/extra", "demo", status=401)
        self.serve(httpserver, "/main", "demo")
        api = self.registry(httpserver, extras=("extra",))

        fetch = api.packages_info_batch(["demo"])

        assert fetch.failed == {"demo": DegradeReason.UNAUTHORIZED}
        assert api.registry_url_for("demo") == httpserver.url_for("/extra/simple")
        assert "/main/simple/demo/" not in self.asked(httpserver)

    def test_a_pinned_package_is_asked_at_its_index_alone(self, httpserver):
        self.serve(httpserver, "/pinned", "demo")
        self.serve(httpserver, "/extra", "demo")
        api = self.registry(httpserver, extras=("extra",), pins={"demo": "pinned"})

        api.packages_info_batch(["demo"])

        assert self.asked(httpserver) == ["/pinned/simple/demo/"]

    def test_a_pinned_package_the_index_lacks_is_reported_not_taken_from_the_default(self, httpserver):
        self.serve(httpserver, "/pinned", "demo", status=404)
        self.serve(httpserver, "/main", "demo")
        api = self.registry(httpserver, pins={"demo": "pinned"})

        fetch = api.packages_info_batch(["demo"])

        assert fetch.failed == {"demo": DegradeReason.NOT_FOUND}
        assert fetch.status == DataSourceStatus.UNREACHABLE

    def test_packages_are_routed_one_by_one_and_the_run_counts_each_once(self, httpserver):
        self.serve(httpserver, "/extra", "private-lib")
        self.serve(httpserver, "/extra", "public-lib", status=404)
        self.serve(httpserver, "/main", "public-lib")
        api = self.registry(httpserver, extras=("extra",))

        fetch = api.packages_info_batch(["private-lib", "public-lib"])

        assert sorted(fetch.data) == ["private-lib", "public-lib"]
        assert fetch.status == DataSourceStatus.OK
        assert api.registry_url_for("private-lib") != api.registry_url_for("public-lib")

    def test_the_json_api_of_a_package_is_the_one_under_the_index_that_served_it(self, httpserver):
        self.serve(httpserver, "/extra", "demo")
        httpserver.expect_request("/extra/pypi/demo/1.0.0/json").respond_with_json(
            {"info": {"summary": "from the extra index"}}
        )
        api = PackageRegistryApiPypi(
            Settings(
                pypi_simple_url=httpserver.url_for("/main/simple"),
                pypi_json_url=httpserver.url_for("/main/pypi"),
                pypi_extra_index_urls=[httpserver.url_for("/extra/simple")],
            )
        )

        package = api.packages_info_batch(["demo"]).data["demo"]

        assert package.description == "from the extra index"
        assert not any(request.path.startswith("/main/") for request, _ in httpserver.log)

    def test_requirements_read_before_any_page_are_not_asked_about_at_the_default(self, httpserver):
        # What pip's adapter does first on a fresh registry: a name only the extra serves must not reach the default.
        self.serve(httpserver, "/extra", "demo")
        httpserver.expect_request("/extra/pypi/demo/1.0.0/json").respond_with_json({"info": {"requires_dist": ["six"]}})
        api = PackageRegistryApiPypi(
            Settings(
                pypi_simple_url=httpserver.url_for("/main/simple"),
                pypi_json_url=httpserver.url_for("/main/pypi"),
                pypi_extra_index_urls=[httpserver.url_for("/extra/simple")],
            )
        )

        assert api.fetch_requires_dist([("demo", "1.0.0")]) == {("demo", "1.0.0"): ["six"]}
        assert not any(request.path.startswith("/main/") for request, _ in httpserver.log)


class TestLatestStableVersion:
    """Unit tests for the pure helper behind the fix above."""

    def test_falls_back_to_newest_stable_when_info_version_is_a_prerelease(self):
        releases = {"2.13.4": [{}], "2.13.5": [{}], "2.14.0b1": [{}], "2.14.0b2": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.14.0b2", releases) == "2.13.5"

    def test_already_stable_is_returned_unchanged(self):
        releases = {"2.13.4": [{}], "2.13.5": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.13.5", releases) == "2.13.5"

    def test_no_stable_release_exists_returns_the_prerelease_as_is(self):
        """A package that has never had a stable release yet - showing the prerelease is more
        informative than an empty/None result, and nothing safer exists to fall back to.
        """
        releases = {"0.1.0a1": [{}], "0.1.0a2": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("0.1.0a2", releases) == "0.1.0a2"

    def test_unparseable_info_version_is_returned_unchanged(self):
        assert PackageRegistryApiPypi.latest_stable_version("not-a-version", {"1.0.0": [{}]}) == "not-a-version"

    def test_unparseable_entries_in_releases_are_skipped_not_fatal(self):
        releases = {"2.13.5": [{}], "not-a-version": [{}], "2.14.0b1": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.14.0b1", releases) == "2.13.5"

    def test_release_candidates_and_alphas_are_also_prereleases(self):
        releases = {"1.0.0": [{}], "2.0.0rc1": [{}], "2.0.0a1": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.0.0rc1", releases) == "1.0.0"

    def test_empty_releases_dict_returns_the_prerelease_as_is(self):
        assert PackageRegistryApiPypi.latest_stable_version("2.14.0b2", {}) == "2.14.0b2"

    def test_returns_the_raw_release_key_not_a_packaging_normalized_rewrite(self):
        """2.13.4-1 parses fine but str(Version(...)) rewrites it to "2.13.4.post1" - callers
        match latest_version against raw release keys by string equality, so this must come back
        exactly as PyPI published it, not the packaging library's normalized form.
        """
        releases = {"2.13.4-1": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.14.0b1", releases) == "2.13.4-1"

    def test_versions_with_no_files_are_not_candidates(self):
        """An empty file list is a removed/traceless release - package_versions() skips these too,
        so latest_stable_version must not pick one, or it'd return a version no other surface
        can find.
        """
        releases = {"2.13.5": [], "2.13.4": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.14.0b1", releases) == "2.13.4"

    def test_fully_yanked_stable_release_is_not_a_candidate(self):
        releases = {"2.13.5": [{"yanked": True}], "2.13.4": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.14.0b1", releases) == "2.13.4"

    def test_partially_yanked_release_is_still_a_candidate(self):
        """Yanked is per-file; a release with at least one non-yanked file is still installable."""
        releases = {"2.13.5": [{"yanked": True}, {"yanked": False}], "2.13.4": [{}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.14.0b1", releases) == "2.13.5"

    def test_falls_back_to_prerelease_when_every_stable_release_is_yanked(self):
        releases = {"2.13.5": [{"yanked": True}]}
        assert PackageRegistryApiPypi.latest_stable_version("2.14.0b1", releases) == "2.14.0b1"


# ============================================================================
# Test package_versions (integration + yanked + legacy filtering)
# ============================================================================


class TestPackageVersions:
    """Test package versions retrieval with filtering."""

    def test_filters_legacy_versions(self, pypi_api, mock_pypi_response):
        """Legacy versions should be filtered out silently."""
        mock_pypi_response.set_response(
            "test-package",
            {
                "info": {
                    "name": "test-package",
                    "version": "1.0.0",
                    "requires_dist": [],
                    "license": None,
                    "summary": None,
                },
                "releases": {
                    "1.0.0": [{"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": False}],
                    "0.1dev-r1716": [{"upload_time_iso_8601": "2011-01-01T00:00:00Z", "yanked": False}],
                },
            },
        )

        versions = list(pypi_api.package_versions("test-package"))

        # Should only include valid version, not legacy
        assert len(versions) == 1
        assert versions[0].version == "1.0.0"

    def test_handles_yanked_versions(self, pypi_api, mock_pypi_response):
        """Yanked versions should be marked as not published."""
        mock_pypi_response.set_response(
            "test-package",
            {
                "info": {
                    "name": "test-package",
                    "version": "2.0.0",
                    "requires_dist": [],
                    "license": None,
                    "summary": None,
                },
                "releases": {
                    "2.0.0": [{"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": False}],
                    "1.0.0": [{"upload_time_iso_8601": "2022-01-01T00:00:00Z", "yanked": True}],
                },
            },
        )

        versions = list(pypi_api.package_versions("test-package"))

        # Both versions should be included
        assert len(versions) == 2

        # Find the yanked version
        yanked_version = next(v for v in versions if v.version == "1.0.0")
        assert yanked_version.is_yanked is True

        # Find the non-yanked version
        published_version = next(v for v in versions if v.version == "2.0.0")
        assert published_version.is_yanked is False

    def test_skips_empty_release_files(self, pypi_api, mock_pypi_response):
        """Versions with no files should be skipped."""
        mock_pypi_response.set_response(
            "test-package",
            {
                "info": {
                    "name": "test-package",
                    "version": "1.0.0",
                    "requires_dist": [],
                    "license": None,
                    "summary": None,
                },
                "releases": {
                    "1.0.0": [{"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": False}],
                    "0.9.0": [],  # No files
                },
            },
        )

        versions = list(pypi_api.package_versions("test-package"))

        # Should only include version with files
        assert len(versions) == 1
        assert versions[0].version == "1.0.0"

    def test_includes_dependencies_for_latest_version(self, pypi_api, mock_pypi_response):
        """Latest version should have dependencies populated."""
        mock_pypi_response.set_response(
            "test-package",
            {
                "info": {
                    "name": "test-package",
                    "version": "2.0.0",
                    "requires_dist": ["requests>=2.0.0", "urllib3"],
                    "license": None,
                    "summary": None,
                },
                "releases": {
                    "2.0.0": [{"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": False}],
                    "1.0.0": [{"upload_time_iso_8601": "2022-01-01T00:00:00Z", "yanked": False}],
                },
            },
        )

        versions = list(pypi_api.package_versions("test-package"))

        latest = next(v for v in versions if v.version == "2.0.0")
        assert "requests>=2.0.0" in latest.declared_dependencies
        assert "urllib3" in latest.declared_dependencies

        # Older versions don't have dependencies (PyPI API limitation)
        older = next(v for v in versions if v.version == "1.0.0")
        assert len(older.declared_dependencies) == 0

    def test_all_files_yanked_marks_version_unpublished(self, pypi_api, mock_pypi_response):
        """If all files are yanked, version should be unpublished."""
        mock_pypi_response.set_response(
            "test-package",
            {
                "info": {
                    "name": "test-package",
                    "version": "1.0.0",
                    "requires_dist": [],
                    "license": None,
                    "summary": None,
                },
                "releases": {
                    "1.0.0": [
                        {"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": True},
                        {"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": True},
                    ]
                },
            },
        )

        versions = list(pypi_api.package_versions("test-package"))

        assert len(versions) == 1
        assert versions[0].is_yanked is True

    @pytest.mark.parametrize(
        "version_str, expected",
        [
            ("1.2.3", False),
            ("1.2.3rc1", True),
            ("1.2.3a1", True),
            ("1.2.3b2", True),
            ("1.2.3.dev1", True),
            ("1.2.3.post1", False),
        ],
    )
    def test_prerelease_flag(self, pypi_api, mock_pypi_response, version_str, expected):
        """is_prerelease is set correctly for PEP 440 prerelease and stable versions."""
        mock_pypi_response.set_response(
            "test-pkg",
            {
                "info": {
                    "name": "test-pkg",
                    "version": version_str,
                    "requires_dist": [],
                    "license": None,
                    "summary": None,
                },
                "releases": {
                    version_str: [{"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": False}],
                },
            },
        )

        versions = list(pypi_api.package_versions("test-pkg"))
        assert len(versions) == 1
        assert versions[0].is_prerelease is expected

    def test_partial_yanked_files_keeps_version_published(self, pypi_api, mock_pypi_response):
        """If some files are not yanked, version should remain published."""
        mock_pypi_response.set_response(
            "test-package",
            {
                "info": {
                    "name": "test-package",
                    "version": "1.0.0",
                    "requires_dist": [],
                    "license": None,
                    "summary": None,
                },
                "releases": {
                    "1.0.0": [
                        {"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": True},
                        {"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": False},
                    ]
                },
            },
        )

        versions = list(pypi_api.package_versions("test-package"))

        assert len(versions) == 1
        assert versions[0].is_yanked is False


# ============================================================================
# Test install execution detection (runs_code_at_install / install_execution_reason)
# ============================================================================


def straddling_registry() -> PackageRegistryApiPypi:
    """A registry holding one package whose 2.0.0 files were uploaded on different days."""
    api = PackageRegistryApiPypi(Settings())
    api.store_project(
        "Plat_Dirs",
        {
            "info": {"name": "plat-dirs", "version": "3.0.0", "requires_dist": [], "license": None, "summary": None},
            "releases": {
                "1.0.0": [{"upload_time_iso_8601": "2026-09-01T00:00:00Z", "yanked": False}],
                # Listed newest-first: the wheel was added after the sdist.
                "2.0.0": [
                    {"upload_time_iso_8601": "2026-09-20T00:00:00Z", "yanked": False},
                    {"upload_time_iso_8601": "2026-09-10T00:00:00Z", "yanked": False},
                ],
                "3.0.0": [{"upload_time_iso_8601": "2026-09-22T01:02:35Z", "yanked": False}],
            },
        },
    )
    return api


class TestPackageVersionsPublishedDate:
    """package_versions reports every release, dated by its earliest file."""

    def test_every_release_is_listed(self):
        versions = sorted(pv.version for pv in straddling_registry().package_versions("Plat_Dirs"))
        assert versions == ["1.0.0", "2.0.0", "3.0.0"]

    def test_published_date_is_the_earliest_file(self):
        by_version = {pv.version: pv for pv in straddling_registry().package_versions("Plat_Dirs")}
        assert by_version["2.0.0"].published_date_iso == "2026-09-10T00:00:00Z"


class TestEarliestUploadIso:
    def test_picks_minimum_regardless_of_order(self):
        files = [{"upload_time_iso_8601": "2026-09-20T00:00:00Z"}, {"upload_time_iso_8601": "2026-09-10T00:00:00Z"}]
        assert earliest_upload_iso(files) == "2026-09-10T00:00:00Z"

    def test_skips_undated_files(self):
        assert earliest_upload_iso([{}, {"upload_time_iso_8601": "2026-09-10T00:00:00Z"}]) == "2026-09-10T00:00:00Z"

    def test_undated_release_has_no_date(self):
        assert earliest_upload_iso([{}]) is None


class TestInstallExecutionDetection:
    def _set_release_files(self, mock_pypi_response, release_files: list[dict]):
        mock_pypi_response.set_response(
            "test-package",
            {
                "info": {
                    "name": "test-package",
                    "version": "1.0.0",
                    "requires_dist": [],
                    "license": None,
                    "summary": None,
                },
                "releases": {
                    "1.0.0": [
                        {"upload_time_iso_8601": "2023-01-01T00:00:00Z", "yanked": False, **f} for f in release_files
                    ],
                },
            },
        )

    def test_sdist_only_flags_source_build(self, pypi_api, mock_pypi_response):
        self._set_release_files(mock_pypi_response, [{"packagetype": "sdist"}])

        version = next(iter(pypi_api.package_versions("test-package")))

        assert version.runs_code_at_install is True
        assert version.install_execution_reason == "PyPI source distribution build"

    def test_wheel_only_does_not_flag_execution(self, pypi_api, mock_pypi_response):
        self._set_release_files(mock_pypi_response, [{"packagetype": "bdist_wheel"}])

        version = next(iter(pypi_api.package_versions("test-package")))

        assert version.runs_code_at_install is False
        assert version.install_execution_reason is None

    def test_sdist_and_wheel_together_is_unknown(self, pypi_api, mock_pypi_response):
        self._set_release_files(mock_pypi_response, [{"packagetype": "sdist"}, {"packagetype": "bdist_wheel"}])

        version = next(iter(pypi_api.package_versions("test-package")))

        assert version.runs_code_at_install is None
        assert version.install_execution_reason is None

    def test_neither_sdist_nor_wheel_is_unknown(self, pypi_api, mock_pypi_response):
        self._set_release_files(mock_pypi_response, [{"packagetype": "bdist_egg"}])

        version = next(iter(pypi_api.package_versions("test-package")))

        assert version.runs_code_at_install is None
        assert version.install_execution_reason is None


# ============================================================================
# Test edge cases for _calculate_pep440_diff_index (internal method)
# ============================================================================


class TestCalculatePEP440DiffIndex:
    """Test the internal diff calculation logic."""

    def test_handles_four_part_versions(self, pypi_api):
        """Should handle versions with 4+ segments."""
        diff = pypi_api.difference_versions("1.2.3.4", "1.2.3.5")
        assert diff.diff_index == VERSION_DIFF_PATCH

    def test_handles_mismatched_segment_lengths(self, pypi_api):
        """Should handle different length release tuples."""
        # 3.11 vs 3.11.1
        diff = pypi_api.difference_versions("3.11", "3.11.1")
        assert diff.diff_index == VERSION_DIFF_PATCH

    def test_prerelease_vs_no_prerelease(self, pypi_api):
        """Prerelease should differ from no prerelease."""
        diff = pypi_api.difference_versions("1.0.0", "1.0.0a1")
        assert diff.diff_index == VERSION_DIFF_PRERELEASE


# ============================================================================
# Test API attributes and initialization
# ============================================================================


class TestPackageRegistryApiPypiInit:
    """Test API initialization and attributes."""

    def test_has_correct_registry_type(self, pypi_api):
        """Should have PYPI as package registry."""
        assert pypi_api.package_registry == ProjectPackagesRegistry.PYPI

    def test_repr(self, pypi_api):
        """Should have a readable repr."""
        assert repr(pypi_api) == "<PackageRegistryApiPypi instance>"

    def test_stores_settings(self):
        """Should store settings instance."""
        settings = Settings()
        api = PackageRegistryApiPypi(settings)
        assert api.settings is settings


class TestPackageVersionRequiresPypi:
    """Test package_version_requires for PyPI."""

    def test_returns_parsed_requires_for_known_version(self, pypi_api):
        from packaging.specifiers import SpecifierSet

        requires = [
            "urllib3>=1.21.1,<3",
            "certifi>=2017.4.17",
            "charset-normalizer<4,>=2",
            "idna<4,>=2.5",
            "extra-dep; extra == 'security'",
        ]
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={("requests", "2.32.3"): {"requires_dist": requires}},
        ):
            result = pypi_api.package_version_requires("requests", "2.32.3")
        assert set(result.keys()) == {"urllib3", "certifi", "charset-normalizer", "idna"}
        assert "extra-dep" not in result
        assert SpecifierSet(result["urllib3"]) == SpecifierSet(">=1.21.1,<3")
        assert SpecifierSet(result["certifi"]) == SpecifierSet(">=2017.4.17")
        assert SpecifierSet(result["charset-normalizer"]) == SpecifierSet("<4,>=2")
        assert SpecifierSet(result["idna"]) == SpecifierSet("<4,>=2.5")

    def test_caches_result_avoids_second_http_call(self, pypi_api):
        requires = ["certifi>=2017.4.17"]
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={("requests", "2.32.3"): {"requires_dist": requires}},
        ) as mock_fetch:
            pypi_api.package_version_requires("requests", "2.32.3")
            pypi_api.package_version_requires("requests", "2.32.3")
        assert mock_fetch.call_count == 1

    def test_returns_empty_dict_for_unknown_version(self, pypi_api):
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={},
        ):
            result = pypi_api.package_version_requires("requests", "0.0.0")
        assert result == {}

    ALLAUTH = [
        "asgiref>=3.8.1",
        'oauthlib<4,>=3.3.0; extra == "socialaccount"',
        'requests<3,>=2.0.0; extra == "socialaccount"',
        'tomli>=1.1; python_version < "3.11"',
    ]

    def test_a_requirement_gated_on_an_extra_the_package_enables_is_returned(self, pypi_api):
        pypi_api.use_requirement_scope(RequirementScope({"django-allauth": frozenset({"socialaccount"})}))
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={("django-allauth", "65.19.4"): {"requires_dist": self.ALLAUTH}},
        ):
            result = pypi_api.package_version_requires("django-allauth", "65.19.4")

        assert result["oauthlib"] == "<4,>=3.3.0"
        assert "requests" in result

    def test_a_requirement_gated_on_an_extra_that_is_off_is_left_out(self, pypi_api):
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={("django-allauth", "65.19.4"): {"requires_dist": self.ALLAUTH}},
        ):
            result = pypi_api.package_version_requires("django-allauth", "65.19.4")

        assert "oauthlib" not in result

    def test_the_python_floor_drops_a_requirement_for_older_pythons(self, pypi_api):
        pypi_api.use_requirement_scope(RequirementScope(python_floor="3.12"))
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={("pylint", "4.0.9"): {"requires_dist": self.ALLAUTH}},
        ):
            result = pypi_api.package_version_requires("pylint", "4.0.9")

        assert "tomli" not in result

    def test_a_scope_set_after_the_fetch_re_filters_without_fetching_again(self, pypi_api):
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={("django-allauth", "65.19.4"): {"requires_dist": self.ALLAUTH}},
        ) as mock_fetch:
            before = pypi_api.package_version_requires("django-allauth", "65.19.4")
            pypi_api.use_requirement_scope(RequirementScope({"django-allauth": frozenset({"socialaccount"})}))
            after = pypi_api.package_version_requires("django-allauth", "65.19.4")

        assert "oauthlib" not in before
        assert "oauthlib" in after
        assert mock_fetch.call_count == 1

    def test_a_warm_up_stores_the_raw_requirements_for_the_scope_to_judge_later(self, pypi_api):
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={("django-allauth", "65.19.4"): {"requires_dist": self.ALLAUTH}},
        ) as mock_fetch:
            pypi_api.warmup_version_requires([("django-allauth", "65.19.4")])
            pypi_api.use_requirement_scope(RequirementScope({"django-allauth": frozenset({"socialaccount"})}))
            result = pypi_api.package_version_requires("django-allauth", "65.19.4")

        assert "oauthlib" in result
        assert mock_fetch.call_count == 1

    def test_a_warm_up_skips_pairs_already_fetched(self, pypi_api):
        with patch(
            "ossiq.adapters.api_pypi.batch_fetch_info",
            return_value={("requests", "2.32.3"): {"requires_dist": ["certifi>=2017.4.17"]}},
        ) as mock_fetch:
            pypi_api.package_version_requires("requests", "2.32.3")
            pypi_api.warmup_version_requires([("requests", "2.32.3")])

        assert mock_fetch.call_count == 1


class TestRewriteSpecifier:
    def test_declared_specifier_is_unchanged(self):
        result = PackageRegistryApiPypi.rewrite_specifier(">=8.0.0", "9.0.4", ConstraintType.DECLARED)
        assert result == ">=8.0.0"

    def test_declared_none_specifier_is_unchanged(self):
        result = PackageRegistryApiPypi.rewrite_specifier(None, "9.0.4", ConstraintType.DECLARED)
        assert result is None

    def test_pinned_rewrites_to_exact_version(self):
        result = PackageRegistryApiPypi.rewrite_specifier("==8.0.0", "9.0.4", ConstraintType.PINNED)
        assert result == "==9.0.4"

    def test_narrowed_tilde_three_parts(self):
        result = PackageRegistryApiPypi.rewrite_specifier("~=8.0.0", "9.0.4", ConstraintType.NARROWED)
        assert result == "~=9.0.4"

    def test_narrowed_tilde_two_parts(self):
        result = PackageRegistryApiPypi.rewrite_specifier("~=8.0", "9.0.4", ConstraintType.NARROWED)
        assert result == "~=9.0"

    def test_narrowed_tilde_one_part(self):
        result = PackageRegistryApiPypi.rewrite_specifier("~=8", "9.0.4", ConstraintType.NARROWED)
        assert result == "~=9"

    def test_narrowed_tilde_four_parts_pads(self):
        result = PackageRegistryApiPypi.rewrite_specifier("~=8.0.0.0", "9.0.4", ConstraintType.NARROWED)
        assert result == "~=9.0.4.0"

    @pytest.mark.parametrize(
        "specifier, expected",
        [
            (">=8.0,<9.0", ">=8.0,<10.0"),
            ("==8.*", "==9.*"),
            ("~=8.0.0,!=8.0.3", "~=9.0.4,!=8.0.3"),  # not read as one long ~=, which lost the exclusion
        ],
    )
    def test_narrowed_range_that_excludes_the_version_is_widened(self, specifier, expected):
        assert PackageRegistryApiPypi.rewrite_specifier(specifier, "9.0.4", ConstraintType.NARROWED) == expected

    @pytest.mark.parametrize("specifier, expected", [("~=8.0.0", "~=9.0.4,<=9.0.4"), ("<=8.5", "<=9.0.4")])
    def test_a_range_never_names_a_local_version(self, specifier, expected):
        """PEP 440 allows `+cu118` in `==` only, so pip and uv refuse a range that ends in it."""
        rewritten = PackageRegistryApiPypi.rewrite_specifier(
            specifier, "9.0.4+cu118", ConstraintType.NARROWED, reach=CapReach.VERSION
        )
        assert rewritten == expected

    @pytest.mark.parametrize("specifier, version", [("!=9.0.4", "9.0.4"), (">=8.0,<9.0", "9.1rc1"), (None, "9.0.4")])
    def test_narrowed_range_that_cannot_be_widened_falls_back_to_pin(self, specifier, version):
        assert PackageRegistryApiPypi.rewrite_specifier(specifier, version, ConstraintType.NARROWED) == f"=={version}"

    @pytest.mark.parametrize("specifier", [">=8.0,<10", "==9.*", "!=8.0.0", "<10", " >=8.0, <10 "])
    def test_narrowed_range_that_admits_the_version_is_unchanged(self, specifier):
        """An exact pin here would freeze the package out of every later in-range update."""
        assert PackageRegistryApiPypi.rewrite_specifier(specifier, "9.0.4", ConstraintType.NARROWED) == specifier

    def test_additive_is_unchanged(self):
        result = PackageRegistryApiPypi.rewrite_specifier(">=8.0.0", "9.0.4", ConstraintType.ADDITIVE)
        assert result == ">=8.0.0"

    def test_override_is_unchanged(self):
        result = PackageRegistryApiPypi.rewrite_specifier("==8.0.0", "9.0.4", ConstraintType.OVERRIDE)
        assert result == "==8.0.0"


class TestGetRepoUrl:
    """PyPI has no required key for the repository, so discovery has to cope with what projects
    actually publish. Each case here is a real package whose repository the exact-case
    "Repository"/"Source"/"Source Code" lookup used to miss entirely — and a miss costs that
    package every maintenance and activity signal, because nothing is ever fetched for it."""

    def test_explicit_repository_key(self) -> None:
        urls = {"Repository": "https://github.com/owner/repo", "Homepage": "https://example.com"}
        assert get_repo_url(urls) == "https://github.com/owner/repo"

    def test_lowercase_repository_key(self) -> None:
        # pandas
        urls = {"homepage": "https://pandas.pydata.org", "repository": "https://github.com/pandas-dev/pandas"}
        assert get_repo_url(urls) == "https://github.com/pandas-dev/pandas"

    def test_homepage_pointing_at_a_repository(self) -> None:
        # rich
        urls = {
            "Documentation": "https://rich.readthedocs.io/en/latest/",
            "Homepage": "https://github.com/Textualize/rich",
        }
        assert get_repo_url(urls) == "https://github.com/Textualize/rich"

    def test_named_key_wins_over_a_repository_shaped_homepage(self) -> None:
        urls = {"Homepage": "https://github.com/mirror/repo", "Source": "https://github.com/owner/repo"}
        assert get_repo_url(urls) == "https://github.com/owner/repo"

    def test_sub_pages_are_not_mistaken_for_the_repository(self) -> None:
        # semver: every entry but one is a sub-page of the repo, and the one that is not is
        # called "GitHub Homepage".
        urls = {
            "Bug Tracker": "https://github.com/python-semver/python-semver/issues",
            "Changelog": "https://python-semver.readthedocs.io/en/latest/changelog.html",
            "GitHub Homepage": "https://github.com/python-semver/python-semver",
            "Releases": "https://github.com/python-semver/python-semver/releases",
        }
        assert get_repo_url(urls) == "https://github.com/python-semver/python-semver"

    def test_only_sub_pages_finds_nothing(self) -> None:
        urls = {"Bug Tracker": "https://github.com/owner/repo/issues"}
        assert get_repo_url(urls) is None

    def test_no_repository_anywhere(self) -> None:
        assert get_repo_url({"Documentation": "https://example.readthedocs.io"}) is None

    def test_empty_and_missing(self) -> None:
        assert get_repo_url({}) is None
        assert get_repo_url(None) is None

    def test_blank_values_are_skipped(self) -> None:
        urls = {"Repository": "", "Homepage": "https://github.com/owner/repo"}
        assert get_repo_url(urls) == "https://github.com/owner/repo"
