# pylint: disable=redefined-outer-name,unused-variable,protected-access,unused-argument
"""
Tests for PackageRegistryApiNpm in ossiq.adapters.api_npm module.
"""

import base64
import logging
import re
from datetime import UTC, datetime
from unittest.mock import patch

import pytest
from werkzeug import Request, Response

from ossiq.adapters.api_npm import (
    NPM_EXPORTS_MAX_NODES,
    PackageRegistryApiNpm,
    detect_npm_module_system,
    exports_conditions,
    is_npm_prerelease,
    npm_peer_dependencies,
    npm_signed,
    npm_trust_tier,
)
from ossiq.clients.batch import BatchClient
from ossiq.domain.common import CapReach, ProjectPackagesRegistry, RegistryCredential, RegistryStatus
from ossiq.domain.diagnostics import DataSourceStatus, DegradeReason
from ossiq.domain.exceptions import UnableLoadPackage
from ossiq.domain.provenance import TrustTier
from ossiq.domain.runtime import ModuleSystem
from ossiq.domain.version import (
    VERSION_DIFF_BUILD,
    VERSION_DIFF_MAJOR,
    VERSION_DIFF_MINOR,
    VERSION_DIFF_PATCH,
    VERSION_DIFF_PRERELEASE,
    VERSION_LATEST,
    VERSION_NO_DIFF,
    PeerDependency,
)
from ossiq.settings import Settings


@pytest.fixture
def npm_api():
    return PackageRegistryApiNpm(Settings())


@pytest.fixture
def mock_npm_response(npm_api):
    class MockHelper:
        def set_response(self, name: str, data: dict):
            npm_api.store_packument(name, data)

    return MockHelper()


# ============================================================================
# difference_versions
# ============================================================================


class TestDifferenceVersions:
    @pytest.mark.parametrize(
        "v1, v2, expected_diff",
        [
            (None, None, VERSION_NO_DIFF),
            ("1.2.3", None, VERSION_NO_DIFF),
            ("1.2.3", "1.2.3", VERSION_LATEST),
            ("1.0.0", "2.0.0", VERSION_DIFF_MAJOR),
            ("1.1.0", "1.2.0", VERSION_DIFF_MINOR),
            ("1.0.1", "1.0.2", VERSION_DIFF_PATCH),
            ("1.0.0-alpha", "1.0.0-beta", VERSION_DIFF_PRERELEASE),
            ("1.0.0+build1", "1.0.0+build2", VERSION_DIFF_BUILD),
        ],
    )
    def test_diff_index(self, v1, v2, expected_diff):
        result = PackageRegistryApiNpm.difference_versions(v1, v2)
        assert result.diff_index == expected_diff


# ============================================================================
# packages_info_batch / package_info
# ============================================================================


class TestPackageInfosBatch:
    def test_returns_mapping_of_name_to_package(self, npm_api):
        raw = {"pkg": {"name": "pkg", "dist-tags": {"latest": "1.0.0"}}}
        with patch.object(BatchClient, "run_batch", return_value=iter([raw])):
            result = npm_api.packages_info_batch(["pkg"]).data
        assert result["pkg"].latest_version == "1.0.0"
        assert result["pkg"].registry == ProjectPackagesRegistry.NPM

    def test_a_package_the_registry_did_not_return_is_reported_not_raised(self, npm_api):
        with patch.object(BatchClient, "run_batch", return_value=iter([])):
            fetch = npm_api.packages_info_batch(["missing"])
        assert fetch.data == {}
        assert list(fetch.failed) == ["missing"]
        assert fetch.status != DataSourceStatus.OK

    def test_package_info_still_raises_for_a_package_the_registry_did_not_return(self, npm_api):
        with patch.object(BatchClient, "run_batch", return_value=iter([])):
            with pytest.raises(UnableLoadPackage):
                npm_api.package_info("missing")

    def test_a_stored_package_is_not_refetched(self, npm_api):
        npm_api.store_packument("cached", {"name": "cached", "dist-tags": {"latest": "2.0.0"}})
        with patch.object(BatchClient, "run_batch", return_value=iter([])) as mock_run:
            result = npm_api.packages_info_batch(["cached"]).data
        mock_run.assert_called_once_with([])
        assert result["cached"].latest_version == "2.0.0"

    def test_a_package_the_caller_adjusts_does_not_change_the_next_answer(self, npm_api):
        npm_api.store_packument("pkg", {"name": "pkg", "dist-tags": {"latest": "2.0.0"}})
        npm_api.packages_info_batch(["pkg"]).data["pkg"].latest_version = "9.9.9"

        assert npm_api.packages_info_batch(["pkg"]).data["pkg"].latest_version == "2.0.0"

    def test_the_registry_document_is_not_kept(self, npm_api):
        raw = {"pkg": {"name": "pkg", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {}}}}
        with patch.object(BatchClient, "run_batch", return_value=iter([raw])):
            npm_api.packages_info_batch(["pkg"])

        assert [pv.version for pv in npm_api.package_versions("pkg")] == ["1.0.0"]
        assert not hasattr(npm_api, "_raw_cache")


class TestPackagesTheRegistryRefuses:
    """A real HTTP registry that answers 200, 404 and 403 for three packages."""

    @pytest.fixture
    def served(self, httpserver):
        httpserver.expect_request("/ok").respond_with_json({"name": "ok", "dist-tags": {"latest": "1.0.0"}})
        httpserver.expect_request("/gone").respond_with_data("missing", status=404)
        httpserver.expect_request("/blocked").respond_with_data("forbidden", status=403)
        return PackageRegistryApiNpm(Settings(npm_registry_url=httpserver.url_for("/").rstrip("/")))

    def test_the_delivered_package_comes_back_and_each_failure_has_its_cause(self, served):
        fetch = served.packages_info_batch(["ok", "gone", "blocked"])

        assert list(fetch.data) == ["ok"]
        assert fetch.failed == {"gone": DegradeReason.NOT_FOUND, "blocked": DegradeReason.REJECTED}
        assert fetch.status == DataSourceStatus.PARTIAL
        assert dict(fetch.diagnostics.failures) == {DegradeReason.NOT_FOUND: 1, DegradeReason.REJECTED: 1}

    def test_a_failed_package_has_no_releases_and_is_not_asked_for_twice(self, served, httpserver):
        served.packages_info_batch(["gone"])
        requests_before = len(httpserver.log)

        assert served.package_versions("gone") == []
        assert served.packages_info_batch(["gone"]).failed == {"gone": DegradeReason.NOT_FOUND}
        assert len(httpserver.log) == requests_before

    def test_a_second_call_still_reports_what_the_first_lost(self, served):
        served.packages_info_batch(["ok", "gone"])

        again = served.packages_info_batch(["ok", "gone"])

        assert again.failed == {"gone": DegradeReason.NOT_FOUND}
        assert again.status == DataSourceStatus.PARTIAL


class TestRegistryLogin:
    """A real HTTP registry that answers 200 only to the header its layout expects, and records what it saw."""

    TOKEN = "s3cr3t-token"
    BEARER = f"Bearer {TOKEN}"

    @pytest.fixture
    def serve(self, httpserver):
        """Serve every path, 401 unless `Authorization` is what the test expects; log (host, path, header)."""

        def serve(expected: str) -> list[tuple[str, str, str | None]]:
            log: list[tuple[str, str, str | None]] = []

            def handler(request: Request) -> Response:
                header = request.headers.get("Authorization")
                log.append((request.headers["Host"].split(":")[0], request.path, header))
                if request.path.startswith("/redirect/"):
                    target = f"http://localhost:{httpserver.port}/landed/{request.path.rsplit('/', 1)[1]}"
                    return Response(status=302, headers={"Location": target})
                if request.path.startswith("/downloads") or header == expected:
                    return Response('{"name": "ok", "dist-tags": {"latest": "1.0.0"}, "downloads": 7}', 200)
                return Response("{}", status=401)

            httpserver.expect_request(re.compile(".*")).respond_with_handler(handler)
            return log

        return serve

    def adapter(self, httpserver, path: str, header: str | None, prefix_path: str = "/") -> PackageRegistryApiNpm:
        settings = Settings(
            npm_registry_url=httpserver.url_for(path),
            npm_downloads_api_url=httpserver.url_for("/downloads"),
        )
        prefix = f"//{httpserver.host}:{httpserver.port}{prefix_path}"
        return PackageRegistryApiNpm(settings, {prefix: RegistryCredential("the line", header)} if header else None)

    def test_an_artifactory_layout_takes_a_bearer_token(self, httpserver, serve):
        log = serve(self.BEARER)
        api = self.adapter(
            httpserver, "/artifactory/api/npm/npm-virtual", self.BEARER, "/artifactory/api/npm/npm-virtual/"
        )

        fetch = api.packages_info_batch(["ok"])

        assert list(fetch.data) == ["ok"]
        assert log == [(httpserver.host, "/artifactory/api/npm/npm-virtual/ok", self.BEARER)]

    def test_a_nexus_layout_takes_basic_credentials(self, httpserver, serve):
        basic = "Basic " + base64.b64encode(b"bob:pw").decode()
        serve(basic)
        api = self.adapter(httpserver, "/repository/npm-group", basic, "/repository/npm-group/")

        assert list(api.packages_info_batch(["ok"]).data) == ["ok"]

    def test_a_registry_that_needs_a_login_refuses_a_scan_with_no_credential(self, httpserver, serve):
        log = serve(self.BEARER)
        api = self.adapter(httpserver, "/repo", None)

        fetch = api.packages_info_batch(["ok"])

        assert fetch.failed == {"ok": DegradeReason.UNAUTHORIZED}
        assert api.registry_credential_for(api.registry_url) is None
        assert [header for _, _, header in log] == [None]

    def test_the_credential_the_registry_url_sits_under_is_kept_for_the_error_hint(self, httpserver):
        api = self.adapter(httpserver, "/repo", self.BEARER)

        assert api.registry_credential_for(api.registry_url) == RegistryCredential("the line", self.BEARER)

    def test_a_scope_is_asked_at_its_own_registry_with_its_own_token_and_the_rest_at_the_default(self, httpserver):
        log: list[tuple[str, str | None]] = []

        def handler(request: Request) -> Response:
            # The raw target, because the server decodes `%2f` in `request.path`.
            log.append((request.environ["RAW_URI"], request.headers.get("Authorization")))
            return Response('{"name": "x", "dist-tags": {"latest": "1.0.0"}}', 200)

        httpserver.expect_request(re.compile(".*")).respond_with_handler(handler)
        settings = Settings(
            npm_registry_url=httpserver.url_for("/npmjs"),
            npm_scoped_registries={"@acme": httpserver.url_for("/acme")},
        )
        prefix = f"//{httpserver.host}:{httpserver.port}/acme/"
        credential = RegistryCredential("the acme line", "Bearer acme-token")
        api = PackageRegistryApiNpm(settings, {prefix: credential})

        fetch = api.packages_info_batch(["@acme/lib", "lodash"])

        assert sorted(fetch.data) == ["@acme/lib", "lodash"]
        assert sorted(log) == [("/acme/@acme%2Flib", "Bearer acme-token"), ("/npmjs/lodash", None)]
        assert api.registry_url_for("@acme/lib") == httpserver.url_for("/acme")
        assert api.registry_url_for("lodash") == api.registry_url
        assert api.registry_credential_for(api.registry_url_for("@acme/lib")) == credential
        assert api.registry_credential_for(api.registry_url_for("lodash")) is None

    def test_download_counts_never_carry_the_registry_token(self, httpserver, serve):
        log = serve(self.BEARER)
        api = self.adapter(httpserver, "/repo", self.BEARER, "/repo/")

        assert api.fetch_downloads_recent("ok") == 7
        assert log == [(httpserver.host, "/downloads/point/last-month/ok", None)]

    def test_a_redirect_to_another_host_does_not_carry_the_token(self, httpserver, serve):
        log = serve(self.BEARER)
        api = self.adapter(httpserver, "/redirect", self.BEARER)

        api.packages_info_batch(["ok"])

        hops = {host: header for host, _, header in log}
        assert hops[httpserver.host] == self.BEARER
        assert hops["localhost"] is None

    def test_the_token_is_never_logged(self, httpserver, serve, caplog):
        serve(self.BEARER)
        api = self.adapter(httpserver, "/repo", self.BEARER, "/repo/")

        with caplog.at_level(logging.DEBUG):
            api.packages_info_batch(["ok"])

        assert self.TOKEN not in caplog.text
        assert self.TOKEN not in repr(api.registry_credential_for(api.registry_url))


class TestPackageInfo:
    def test_basic_metadata(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "description": "A test package",
                "dist-tags": {"latest": "1.0.0", "next": "2.0.0-beta.1"},
                "repository": {"url": "https://github.com/owner/repo"},
                "author": "Author",
                "homepage": "https://example.com",
            },
        )
        package = npm_api.package_info("pkg")
        assert package.latest_version == "1.0.0"
        assert package.next_version == "2.0.0-beta.1"
        assert package.repo_url == "https://github.com/owner/repo"
        assert package.description == "A test package"

    def test_missing_optional_fields_return_none(self, npm_api, mock_npm_response):
        mock_npm_response.set_response("pkg", {"name": "pkg", "dist-tags": {"latest": "1.0.0"}})
        package = npm_api.package_info("pkg")
        assert package.author is None
        assert package.homepage_url is None
        assert package.repo_url is None


# ============================================================================
# package_versions
# ============================================================================


class TestPackageVersions:
    def test_published_version_with_metadata(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {
                    "1.0.0": {
                        "license": "MIT",
                        "dependencies": {"lodash": "^4.17.0"},
                        "engines": {"node": ">=14"},
                    },
                },
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        versions = list(npm_api.package_versions("pkg"))
        assert len(versions) == 1
        assert versions[0].license == "MIT"
        assert versions[0].declared_dependencies == {"lodash": "^4.17.0"}
        assert versions[0].runtime_requirements == {"node": ">=14"}
        assert versions[0].is_unpublished is False

    def test_legacy_array_engines_are_normalized_to_a_mapping(self, npm_api, mock_npm_response):
        """npm still accepts the legacy `engines: ["node >=0.6.0"]` form and published metadata
        still carries it (extsprintf@1.3.0). Passing the list straight through made every
        downstream `.get(engine)` an AttributeError — `ossiq status --full` on
        testdata/npm/deprecated crashed on exactly this."""
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {"engines": ["node >=0.6.0", "npm >=1.0"]}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        versions = list(npm_api.package_versions("pkg"))

        assert versions[0].runtime_requirements == {"node": ">=0.6.0", "npm": ">=1.0"}

    def test_unusable_engines_become_none_rather_than_an_empty_mapping(self, npm_api, mock_npm_response):
        """None means "no evidence either way", which is what engine_mismatch_reason keys off."""
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {"engines": ["nonsense-without-a-range"]}, "1.1.0": {"engines": "node >=14"}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z", "1.1.0": "2020-02-01T00:00:00.000Z"},
            },
        )
        versions = list(npm_api.package_versions("pkg"))

        assert [v.runtime_requirements for v in versions] == [None, None]

    def test_fully_unpublished_package(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {},
                "time": {
                    "unpublished": {
                        "time": "2021-03-15T10:30:00.000Z",
                        "versions": ["1.0.0", "1.0.1"],
                    }
                },
            },
        )
        versions = list(npm_api.package_versions("pkg"))
        assert len(versions) == 2
        assert all(v.is_unpublished for v in versions)
        assert all(v.unpublished_date_iso == "2021-03-15T10:30:00.000Z" for v in versions)

    def test_prerelease_version_flagged(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {
                    "1.0.0": {"license": "MIT", "dependencies": {}},
                    "2.0.0-alpha.1": {"license": "MIT", "dependencies": {}},
                },
                "time": {
                    "1.0.0": "2020-01-01T00:00:00.000Z",
                    "2.0.0-alpha.1": "2020-02-01T00:00:00.000Z",
                },
            },
        )
        versions = list(npm_api.package_versions("pkg"))
        stable = next(v for v in versions if v.version == "1.0.0")
        pre = next(v for v in versions if v.version == "2.0.0-alpha.1")
        assert stable.is_prerelease is False
        assert pre.is_prerelease is True


# ============================================================================
# install execution detection (runs_code_at_install / install_execution_reason)
# ============================================================================


class TestNpmTrustTier:
    """Tiers follow npm's own trust-policy rule: attestation = provenance, plus OIDC publish = trusted publisher."""

    ATTESTED = {
        "attestations": {
            "url": "https://registry.npmjs.org/-/npm/v1/attestations/pkg@1.0.0",
            "provenance": {"predicateType": "https://slsa.dev/provenance/v1"},
        }
    }
    OIDC = {"name": "GitHub Actions", "trustedPublisher": {"id": "github", "oidcConfigId": "x"}}

    def test_a_release_with_no_dist_attestations_is_none(self):
        assert npm_trust_tier({"dist": {"integrity": "sha512-x"}}) == TrustTier.NONE

    def test_a_release_with_no_dist_at_all_is_none(self):
        assert npm_trust_tier({}) == TrustTier.NONE

    def test_an_attested_release_published_with_a_token_is_provenance(self):
        details = {"dist": self.ATTESTED, "_npmUser": {"name": "maintainer"}}

        assert npm_trust_tier(details) == TrustTier.PROVENANCE

    def test_an_attested_release_published_through_oidc_is_a_trusted_publisher_release(self):
        assert npm_trust_tier({"dist": self.ATTESTED, "_npmUser": self.OIDC}) == TrustTier.TRUSTED_PUBLISHER

    def test_an_empty_provenance_object_still_counts_as_attested(self):
        # npm's own check is a JS truthiness test, where {} is truthy.
        assert npm_trust_tier({"dist": {"attestations": {"provenance": {}}}}) == TrustTier.PROVENANCE

    def test_a_null_provenance_is_not_attested(self):
        assert npm_trust_tier({"dist": {"attestations": {"provenance": None}}}) == TrustTier.NONE

    def test_trusted_publisher_without_an_attestation_gains_nothing(self):
        # npm's rule: the publisher flag counts only alongside the attestation itself.
        assert npm_trust_tier({"dist": {}, "_npmUser": self.OIDC}) == TrustTier.NONE

    def test_the_tier_reaches_package_versions(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {
                    "1.0.0": {"dist": self.ATTESTED, "_npmUser": self.OIDC},
                    "1.0.1": {"dist": {}, "_npmUser": {"name": "maintainer"}},
                },
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z", "1.0.1": "2020-02-01T00:00:00.000Z"},
            },
        )

        tiers = {pv.version: pv.trust_tier for pv in npm_api.package_versions("pkg")}

        assert tiers == {"1.0.0": TrustTier.TRUSTED_PUBLISHER, "1.0.1": TrustTier.NONE}


class TestNpmRegistrySignatures:
    """npm's registry signature over name@version:integrity tells a public mirror's tarball from a private one.

    The signatures are real ones from registry.npmjs.org: is-number 7.0.0 carries the key that expired on
    2025-01-29, @sindresorhus/is 8.1.0 the key that replaced it.
    """

    OLD_KEY = "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA"
    IS_NUMBER = (
        "is-number@7.0.0:"
        "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng=="
    )
    IS_NUMBER_SIG = (
        OLD_KEY,
        "MEUCIGex85Xx5rKhEgNSkg7z5bBu7vbcFbJnWJZbV3f9Td8GAiEA5wzgLXU41sE6ezCKGrmzsyMtm6M+2OhefJJhkzPEAoc=",
    )
    INTEGRITY = "sha512-2SX/1jW6CIMAiebvVv5ZInoCEuWQmMyBoJXXGC6Vjakjp/fpxP5eHs7/V6WKuPEIbuK06+VpjH+vjLQhr98rDQ=="
    SIGNATURE = {
        "keyid": "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U",
        "sig": "MEYCIQCVm+0+mi7gVllsiwQdObBCDBS3mr5nS5ngLuZsev9u5QIhAIcMCgZlkXTIsI5RuUS3XBextimMl5gq7zZQgyOdbuLL",
    }
    PACKUMENT = {
        "name": "@sindresorhus/is",
        "versions": {"8.1.0": {"dist": {"integrity": INTEGRITY, "signatures": [SIGNATURE]}}},
        "time": {"8.1.0": "2026-05-11T11:22:36.268Z"},
    }

    @staticmethod
    def at(iso: str) -> datetime:
        return datetime.fromisoformat(iso).replace(tzinfo=UTC)

    def test_an_expired_key_counts_for_a_release_published_before_it_expired(self):
        assert npm_signed(self.IS_NUMBER, [self.IS_NUMBER_SIG], self.at("2018-07-04T15:08:58"))

    def test_an_expired_key_does_not_count_for_a_release_published_after_it_expired(self):
        assert not npm_signed(self.IS_NUMBER, [self.IS_NUMBER_SIG], self.at("2025-02-01T00:00:00"))

    def test_an_expired_key_does_not_count_when_the_publish_date_is_unknown(self):
        assert not npm_signed(self.IS_NUMBER, [self.IS_NUMBER_SIG], None)

    def test_another_tarball_under_the_same_name_and_version_is_not_signed(self):
        tampered = self.IS_NUMBER.replace("sha512-41C", "sha512-41D")

        assert not npm_signed(tampered, [self.IS_NUMBER_SIG], self.at("2018-07-04T15:08:58"))

    def test_a_key_npm_does_not_publish_is_not_trusted(self):
        assert not npm_signed(self.IS_NUMBER, [("SHA256:proxy-own-key", self.IS_NUMBER_SIG[1])], None)

    def test_a_malformed_signature_is_not_signed(self):
        assert not npm_signed(self.IS_NUMBER, [(self.OLD_KEY, "not base64!")], self.at("2018-07-04T15:08:58"))

    def test_a_routed_scope_release_signed_by_npm_is_public(self):
        api = PackageRegistryApiNpm(Settings(npm_scoped_registries={"@sindresorhus": "https://mirror.example/npm"}))
        api.store_packument("@sindresorhus/is", self.PACKUMENT)

        assert api.is_public_release("@sindresorhus/is", "8.1.0", self.INTEGRITY)
        assert not api.is_public_release("@sindresorhus/is", "8.0.0", self.INTEGRITY)
        assert not api.is_public_release("@sindresorhus/is", "8.1.0", "sha1-x")

    def test_a_routed_scope_release_without_signatures_is_not_public(self):
        api = PackageRegistryApiNpm(Settings(npm_scoped_registries={"@sindresorhus": "https://mirror.example/npm"}))
        api.store_packument(
            "@sindresorhus/is", {"name": "@sindresorhus/is", "versions": {"8.1.0": {"dist": {"signatures": "junk"}}}}
        )

        assert not api.is_public_release("@sindresorhus/is", "8.1.0", self.INTEGRITY)

    def test_packages_on_the_default_registry_keep_no_signatures(self, npm_api):
        npm_api.store_packument("@sindresorhus/is", self.PACKUMENT)

        assert npm_api.signatures == {}
        assert not npm_api.is_public_release("@sindresorhus/is", "8.1.0", self.INTEGRITY)


class TestInstallExecutionDetection:
    @pytest.mark.parametrize("script_name", ["preinstall", "install", "postinstall"])
    def test_lifecycle_script_flags_execution(self, npm_api, mock_npm_response, script_name):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {"scripts": {script_name: "node build.js"}}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.runs_code_at_install is True
        assert version.install_execution_reason == f"npm lifecycle: {script_name}"

    def test_gypfile_without_scripts_flags_node_gyp(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {"gypfile": True}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.runs_code_at_install is True
        assert version.install_execution_reason == "npm implicit node-gyp"

    def test_non_install_scripts_do_not_flag_execution(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {"scripts": {"build": "tsc", "test": "jest", "prepare": "husky install"}}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.runs_code_at_install is False
        assert version.install_execution_reason is None

    def test_no_scripts_and_no_gypfile_does_not_flag_execution(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.runs_code_at_install is False
        assert version.install_execution_reason is None

    def test_unpublished_versions_default_install_execution_to_none(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {},
                "time": {"unpublished": {"time": "2021-03-15T10:30:00.000Z", "versions": ["1.0.0"]}},
            },
        )
        version = next(iter(npm_api.package_versions("pkg")))

        assert version.runs_code_at_install is None
        assert version.install_execution_reason is None

    def test_deleted_versions_default_install_execution_to_none(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z", "1.0.1": "2020-02-01T00:00:00.000Z"},
            },
        )
        deleted = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.1")

        assert deleted.runs_code_at_install is None
        assert deleted.install_execution_reason is None


# ============================================================================
# module_system detection
# ============================================================================


class TestDetectNpmModuleSystem:
    def test_esm_type_without_exports_is_esm_only(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {"type": "module"}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.module_system == ModuleSystem.ESM_ONLY

    def test_esm_type_with_require_export_is_dual(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {
                    "1.0.0": {
                        "type": "module",
                        "exports": {".": {"import": "./index.mjs", "require": "./index.cjs"}},
                    }
                },
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.module_system == ModuleSystem.DUAL

    def test_no_type_with_import_only_exports_is_esm_only(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {"exports": {".": {"import": "./index.mjs"}}}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.module_system == ModuleSystem.ESM_ONLY

    def test_plain_cjs_package_is_cjs(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {"main": "index.js"}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.module_system == ModuleSystem.CJS

    def test_absent_fields_default_to_cjs(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "versions": {"1.0.0": {}},
                "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
            },
        )
        version = next(v for v in npm_api.package_versions("pkg") if v.version == "1.0.0")

        assert version.module_system == ModuleSystem.CJS


def nested_exports(depth: int, leaf: dict) -> dict:
    """An `exports` map `depth` environment keys deep, wrapping `leaf` at the bottom."""
    node = leaf
    for _ in range(depth):
        node = {"node": node}
    return node


class TestExportsConditions:
    """Pure input/output cases for the `exports` walk itself (no fixtures, no HTTP)."""

    @pytest.mark.parametrize(
        "exports",
        [None, "./index.js", 42, [], {}, {".": "./index.js"}, {".": ["./index.js", "./legacy.js"]}],
    )
    def test_shapes_without_conditions(self, exports):
        assert exports_conditions(exports) == (False, False)

    def test_conditions_found_across_separate_subpaths(self):
        exports = {".": {"import": "./index.mjs"}, "./sub": {"require": "./sub.cjs"}}

        assert exports_conditions(exports) == (True, True)

    def test_fallback_array_branch_is_scanned(self):
        # Node allows an array of alternatives per subpath; a `require` branch hiding in one of
        # them used to read as import-only, mislabelling a dual package ESM-only.
        exports = {".": [{"import": "./index.mjs"}, {"require": "./index.cjs"}, "./index.js"]}

        assert exports_conditions(exports) == (True, True)

    def test_fallback_array_with_require_is_dual(self):
        details = {
            "type": "module",
            "exports": {".": [{"import": "./index.mjs"}, {"require": "./index.cjs"}]},
        }

        assert detect_npm_module_system(details) == ModuleSystem.DUAL

    def test_both_conditions_without_a_type_field_is_dual(self):
        # No `type` means CJS by default, but an `import` condition alongside `require` is a
        # package shipping both formats — reading it as plain CJS mislabelled every dual package
        # that relies on the default rather than declaring "type": "commonjs".
        details = {"exports": {".": {"require": "./index.cjs", "import": "./index.mjs"}}}

        assert detect_npm_module_system(details) == ModuleSystem.DUAL

    def test_require_only_without_a_type_field_stays_cjs(self):
        # A `require` condition on its own is a CJS-only package with an exports map, not a dual.
        details = {"exports": {".": {"require": "./index.cjs"}}}

        assert detect_npm_module_system(details) == ModuleSystem.CJS

    def test_deeply_nested_exports_does_not_exhaust_the_stack(self):
        # Registry JSON is attacker-controlled: this is a RecursionError under a recursive walk,
        # and a RecursionError is not an ApplicationError, so it escapes as a bare traceback.
        exports = nested_exports(5_000, {"require": "./index.cjs"})

        assert exports_conditions(exports) == (True, False)

    def test_walk_is_bounded_by_the_node_budget(self):
        # Past the budget the walk stops and the classification is whatever it found so far —
        # an underestimate is the accepted trade-off for a bounded scan.
        exports = nested_exports(NPM_EXPORTS_MAX_NODES * 2, {"require": "./index.cjs"})

        assert exports_conditions(exports) == (False, False)


# ============================================================================
# license, deprecation, and unpublished flags
# ============================================================================


class TestPackageLicenseAndFlags:
    def test_license_comes_from_latest_version(self, npm_api):
        raw = {
            "pkg": {
                "name": "pkg",
                "dist-tags": {"latest": "2.0.0"},
                "versions": {
                    "1.0.0": {"license": "ISC"},
                    "2.0.0": {"license": "MIT"},
                },
            }
        }
        with patch.object(BatchClient, "run_batch", return_value=iter([raw])):
            result = npm_api.packages_info_batch(["pkg"]).data
        assert result["pkg"].license == "MIT"

    def test_license_none_when_absent(self, npm_api):
        raw = {
            "pkg": {
                "name": "pkg",
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {"dependencies": {}}},
            }
        }
        with patch.object(BatchClient, "run_batch", return_value=iter([raw])):
            result = npm_api.packages_info_batch(["pkg"]).data
        assert result["pkg"].license is None

    def test_deprecated_version_flagged(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "dist-tags": {"latest": "1.0.0"},
                "versions": {
                    "1.0.0": {"license": "MIT", "dependencies": {}, "deprecated": "Use new-pkg"},
                    "0.9.0": {"license": "MIT", "dependencies": {}},
                },
                "time": {
                    "0.9.0": "2019-01-01T00:00:00.000Z",
                    "1.0.0": "2020-01-01T00:00:00.000Z",
                },
            },
        )
        versions = list(npm_api.package_versions("pkg"))
        v100 = next(v for v in versions if v.version == "1.0.0")
        v090 = next(v for v in versions if v.version == "0.9.0")
        assert v100.is_deprecated is True
        assert v090.is_deprecated is False

    def test_deprecated_version_keeps_the_maintainers_message(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "dist-tags": {"latest": "1.0.0"},
                "versions": {
                    "1.0.0": {"deprecated": "Use new-pkg"},
                    "0.9.0": {"deprecated": ""},
                    "0.8.0": {},
                },
            },
        )
        by_version = {v.version: v for v in npm_api.package_versions("pkg")}

        assert by_version["1.0.0"].deprecation_message == "Use new-pkg"
        # npm clears a deprecation by publishing the empty string.
        assert by_version["0.9.0"].is_deprecated is False
        assert by_version["0.9.0"].deprecation_message is None
        assert by_version["0.8.0"].deprecation_message is None


class TestPackageRegistryStatus:
    """npm deprecates releases, never packages; the package's status follows its `latest` release."""

    @staticmethod
    def package(npm_api, versions: dict, latest: str | None = "2.0.0"):
        raw = {"pkg": {"name": "pkg", "dist-tags": {"latest": latest} if latest else {}, "versions": versions}}
        with patch.object(BatchClient, "run_batch", return_value=iter([raw])):
            return npm_api.packages_info_batch(["pkg"]).data["pkg"]

    def test_a_deprecated_latest_release_makes_the_package_deprecated(self, npm_api):
        package = self.package(npm_api, {"1.0.0": {}, "2.0.0": {"deprecated": "use String.prototype.padStart()"}})

        assert package.registry_status == RegistryStatus.DEPRECATED
        assert package.is_deprecated is True
        assert package.deprecation_message == "use String.prototype.padStart()"

    def test_an_active_latest_release_keeps_the_package_active_though_old_releases_are_deprecated(self, npm_api):
        # uuid's shape: the old majors say "update to the latest", the latest is fine.
        package = self.package(npm_api, {"1.0.0": {"deprecated": "update to the latest"}, "2.0.0": {}})

        assert package.registry_status == RegistryStatus.ACTIVE
        assert package.is_deprecated is False
        assert package.deprecation_message is None

    def test_an_emptied_deprecation_is_active(self, npm_api):
        package = self.package(npm_api, {"2.0.0": {"deprecated": ""}})

        assert package.registry_status == RegistryStatus.ACTIVE

    def test_a_package_with_no_latest_release_is_unjudged_not_active(self, npm_api):
        package = self.package(npm_api, {"2.0.0": {"deprecated": "gone"}}, latest=None)

        assert package.registry_status is None
        assert package.is_deprecated is False

    def test_package_is_unpublished_when_time_key_present(self, npm_api):
        raw = {
            "pkg": {
                "name": "pkg",
                "dist-tags": {},
                "versions": {},
                "time": {"unpublished": {"time": "2021-06-01T00:00:00.000Z", "versions": ["1.0.0"]}},
            }
        }
        with patch.object(BatchClient, "run_batch", return_value=iter([raw])):
            result = npm_api.packages_info_batch(["pkg"]).data
        assert result["pkg"].is_unpublished is True


# ============================================================================
# individually deleted versions
# ============================================================================


class TestIndividuallyDeletedVersions:
    def test_deleted_version_marked_unpublished(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "dist-tags": {"latest": "1.1.0"},
                "versions": {"1.1.0": {"version": "1.1.0", "license": "MIT", "dependencies": {}}},
                "time": {
                    "1.0.0": "2019-06-01T00:00:00.000Z",
                    "1.1.0": "2020-01-01T00:00:00.000Z",
                },
            },
        )
        versions = list(npm_api.package_versions("pkg"))
        deleted = next(v for v in versions if v.version == "1.0.0")
        live = next(v for v in versions if v.version == "1.1.0")
        assert deleted.is_unpublished is True
        assert live.is_unpublished is False

    def test_created_modified_meta_keys_not_treated_as_versions(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {"version": "1.0.0", "license": "MIT", "dependencies": {}}},
                "time": {
                    "created": "2019-01-01T00:00:00.000Z",
                    "modified": "2020-01-01T00:00:00.000Z",
                    "1.0.0": "2020-01-01T00:00:00.000Z",
                },
            },
        )
        versions = list(npm_api.package_versions("pkg"))
        assert len(versions) == 1
        assert versions[0].version == "1.0.0"


# ============================================================================
# helpers
# ============================================================================


class TestIsNpmPrerelease:
    @pytest.mark.parametrize(
        "version_str, expected",
        [
            ("1.2.3", False),
            ("1.2.3-beta.1", True),
            ("1.2.3-rc.1", True),
            ("2.0.0-alpha.1", True),
            ("1.0", False),  # non-strict semver: fallback to stable
        ],
    )
    def test_prerelease_detection(self, version_str, expected):
        assert is_npm_prerelease(version_str) is expected


class TestPackageVersionRequires:
    def test_returns_dependencies_for_known_version(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "lodash",
            {"versions": {"4.17.21": {"dependencies": {"some-dep": "^1.0.0"}}}},
        )
        assert npm_api.package_version_requires("lodash", "4.17.21") == {"some-dep": "^1.0.0"}

    def test_returns_empty_for_unknown_version(self, npm_api, mock_npm_response):
        mock_npm_response.set_response("lodash", {"versions": {}})
        assert npm_api.package_version_requires("lodash", "9.9.9") == {}


class TestPackageVersionOptionalRequires:
    def test_returns_optional_dependencies_apart_from_dependencies(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "chokidar",
            {"versions": {"3.6.0": {"dependencies": {"a": "^1"}, "optionalDependencies": {"fsevents": "~2.3.2"}}}},
        )

        assert npm_api.package_version_optional_requires("chokidar", "3.6.0") == {"fsevents": "~2.3.2"}
        assert npm_api.package_version_requires("chokidar", "3.6.0") == {"a": "^1"}

    def test_returns_empty_for_unknown_version(self, npm_api, mock_npm_response):
        mock_npm_response.set_response("lodash", {"versions": {}})

        assert npm_api.package_version_optional_requires("lodash", "9.9.9") == {}

    def test_per_version_lookups_answer_from_the_stored_releases(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "pkg",
            {
                "name": "pkg",
                "time": {"1.0.0": "2024-01-02T03:04:05.000Z"},
                "versions": {
                    "1.0.0": {
                        "dependencies": {"a": "^1"},
                        "optionalDependencies": {"b": "^2"},
                        "peerDependencies": {"c": "^3"},
                    }
                },
            },
        )

        assert npm_api.package_version_requires("pkg", "1.0.0") == {"a": "^1"}
        assert npm_api.package_version_optional_requires("pkg", "1.0.0") == {"b": "^2"}
        assert npm_api.package_version_peers("pkg", "1.0.0") == {"c": PeerDependency("^3")}
        assert npm_api.package_version_published("pkg", "1.0.0").year == 2024
        assert npm_api.package_version_requires("pkg", "9.9.9") == {}
        assert npm_api.package_version_published("never-fetched", "1.0.0") is None


class TestNpmPeerDependencies:
    def test_reads_peers_with_optional_meta(self):
        details = {
            "peerDependencies": {"typescript": ">=4.8.4 <6.1.0", "vue": "3.5.38"},
            "peerDependenciesMeta": {"vue": {"optional": True}},
        }
        assert npm_peer_dependencies(details) == {
            "typescript": PeerDependency(">=4.8.4 <6.1.0"),
            "vue": PeerDependency("3.5.38", optional=True),
        }

    def test_optional_meta_without_a_declared_peer_is_an_unconstrained_optional_peer(self):
        details = {"peerDependenciesMeta": {"ghost": {"optional": True}, "listed": {"optional": False}}}
        assert npm_peer_dependencies(details) == {"ghost": PeerDependency("*", optional=True)}

    @pytest.mark.parametrize(
        "details",
        [
            {},
            {"peerDependencies": ["typescript"]},
            {"peerDependencies": {"typescript": 5}},
            {"peerDependenciesMeta": "optional"},
            {"peerDependenciesMeta": {"vue": "optional"}},
        ],
    )
    def test_malformed_registry_json_yields_no_peers(self, details):
        assert npm_peer_dependencies(details) == {}

    def test_build_package_versions_carries_each_versions_peers(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "plugin",
            {
                "versions": {
                    "1.0.0": {"peerDependencies": {"host": "^1"}},
                    "2.0.0": {"peerDependencies": {"host": "^2"}, "peerDependenciesMeta": {"host": {"optional": True}}},
                    "3.0.0": {},
                }
            },
        )
        by_version = {pv.version: pv.declared_peer_dependencies for pv in npm_api.package_versions("plugin")}
        assert by_version == {
            "1.0.0": {"host": PeerDependency("^1")},
            "2.0.0": {"host": PeerDependency("^2", optional=True)},
            "3.0.0": {},
        }

    def test_package_version_peers_reads_the_cached_packument_only(self, npm_api, mock_npm_response):
        mock_npm_response.set_response("plugin", {"versions": {"1.0.0": {"peerDependencies": {"host": "^1"}}}})
        with patch.object(npm_api, "packages_info_batch") as fetch:
            assert npm_api.package_version_peers("plugin", "1.0.0") == {"host": PeerDependency("^1")}
            assert npm_api.package_version_peers("plugin", "9.9.9") == {}
        fetch.assert_not_called()

    def test_peers_stay_out_of_requires(self, npm_api, mock_npm_response):
        # npm nests ordinary dependencies but not peers, so the two must not be mixed in one map
        mock_npm_response.set_response(
            "plugin",
            {"versions": {"1.0.0": {"dependencies": {"dep": "^1"}, "peerDependencies": {"host": "^1"}}}},
        )
        assert npm_api.package_version_requires("plugin", "1.0.0") == {"dep": "^1"}


class TestBuildPackageVersionsSkipsUnreadableVersions:
    DEV_BUILD = (
        "1.10.0-dev.b00af3ce242ce9d355f9a19b0a83836c52157df4"  # 51 characters; python-semver 3.1.3 stopped at 50
    )

    def test_a_version_past_python_semvers_cap_is_kept(self, npm_api, mock_npm_response):
        mock_npm_response.set_response("tailwind-merge", {"versions": {self.DEV_BUILD: {}, "1.10.0": {}}})
        assert {pv.version for pv in npm_api.package_versions("tailwind-merge")} == {self.DEV_BUILD, "1.10.0"}

    def test_a_version_no_parser_reads_is_dropped_so_it_cannot_stop_the_scan(self, npm_api, mock_npm_response):
        too_long = f"1.0.0-{'a' * 300}"
        mock_npm_response.set_response("pkg", {"versions": {"1.0.0": {}, too_long: {}, "latest": {}}})
        assert [pv.version for pv in npm_api.package_versions("pkg")] == ["1.0.0"]
        assert npm_api.newest_version(npm_api.package_versions("pkg")).version == "1.0.0"

    def test_an_unpublished_package_drops_them_too(self, npm_api, mock_npm_response):
        mock_npm_response.set_response(
            "gone", {"time": {"unpublished": {"time": "2024-01-01T00:00:00Z", "versions": ["1.0.0", "not-a-version"]}}}
        )
        assert [pv.version for pv in npm_api.package_versions("gone")] == ["1.0.0"]


class TestRewriteSpecifier:
    @pytest.mark.parametrize(
        "specifier, new_version, expected",
        [
            ("^4.17.0", "4.18.2", "^4.18.2"),  # caret and tilde: the operator on the new version
            ("^4.17.0", "5.0.1", "^5.0.1"),
            ("^0.17.0", "0.17.5", "^0.17.5"),
            ("^0.17.0", "0.18.2", "^0.18.2"),
            ("^0.0.3", "0.0.5", "^0.0.5"),
            ("~4.17.0", "4.17.5", "~4.17.5"),
            ("~4.17.0", "4.18.2", "~4.18.2"),
            ("~4.17.0", "5.0.1", "~5.0.1"),
            ("4.17.0", "4.18.2", "4.18.2"),  # bare exact: new version
            (None, "4.18.2", "4.18.2"),  # None: exact fallback
            (">=4.0.0 <5.0.0", "4.18.2", ">=4.0.0 <5.0.0"),  # any other range that admits the version: unchanged
            ("4.x", "4.18.2", "4.x"),
            ("*", "4.18.2", "*"),
            ("^3.0.0 || ^4.0.0", "4.18.2", "^3.0.0 || ^4.0.0"),
            (">=4.0.0 <5.0.0", "5.0.1", ">=4.0.0 <6.0.0"),  # one that excludes it: widened
            ("4.x", "5.0.1", "5.x"),
            ("^3.0.0 || ^4.0.0", "5.0.1", "^3.0.0 || ^4.0.0 || ^5.0.1"),
            ("npm:uuid@^7.0.0", "8.0.0", "npm:uuid@^8.0.0"),  # alias: the range inside it, by the same rules
            ("npm:@scope/uuid@>=7.0.0 <8", "8.0.0", "npm:@scope/uuid@>=7.0.0 <9"),
            ("npm:uuid@^7.0.0", "7.1.0", "npm:uuid@^7.1.0"),
            ("npm:uuid", "8.0.0", "npm:uuid"),  # any version
            ("latest", "4.18.2", "4.18.2"),  # dist-tag: not a range, exact fallback
            ("file:../local", "4.18.2", "4.18.2"),  # file ref: exact fallback
        ],
    )
    def test_rewrite(self, specifier, new_version, expected):
        assert PackageRegistryApiNpm.rewrite_specifier(specifier, new_version) == expected

    @pytest.mark.parametrize(
        "specifier, new_version, expected",
        [
            ("^4.17.0", "5.0.1", "^5.0.1 <=5.0.1"),
            ("~4.17.0", "4.18.2", "~4.18.2 <=4.18.2"),
            ("~4.17.0", "4.17.5", "~4.17.5"),
            ("npm:uuid@4.x", "5.0.1", "npm:uuid@5.x <=5.0.1"),
        ],
    )
    def test_a_range_that_has_to_widen_can_end_at_the_version(self, specifier, new_version, expected):
        assert PackageRegistryApiNpm.rewrite_specifier(specifier, new_version, reach=CapReach.VERSION) == expected


class TestExtractRepoUrl:
    def test_dict_with_url_key(self):
        data = {"repository": {"type": "git", "url": "https://github.com/owner/repo"}}
        assert PackageRegistryApiNpm.extract_repo_url(data) == "https://github.com/owner/repo"

    def test_plain_string_repository(self):
        data = {"repository": "https://github.com/owner/repo"}
        assert PackageRegistryApiNpm.extract_repo_url(data) == "https://github.com/owner/repo"

    def test_missing_repository_returns_none(self):
        assert PackageRegistryApiNpm.extract_repo_url({}) is None

    def test_dict_without_url_key_returns_none(self):
        data = {"repository": {"type": "git"}}
        assert PackageRegistryApiNpm.extract_repo_url(data) is None
