"""Which names stay off public services is decided in one place, so it is tested there."""

from dataclasses import replace

import pytest

from ossiq.domain.privacy import EgressService, PrivateNames

PRIVATE = PrivateNames(patterns=("@acme/*", "internal-*"))


class TestCovers:
    @pytest.mark.parametrize("name", ["@acme/lib", "@acme/deep-name", "internal-tools", "@ACME/Lib"])
    def test_a_name_matching_a_pattern_is_private(self, name):
        assert PRIVATE.covers(name)

    @pytest.mark.parametrize("name", ["lodash", "@acmecorp/lib", "my-internal-tools", "@types/node"])
    def test_any_other_name_is_public(self, name):
        assert not PRIVATE.covers(name)

    def test_no_patterns_make_nothing_private(self):
        assert not PrivateNames().covers("@acme/lib")


class TestRoutedScopes:
    """A scope routed to its own registry is private by inference, which proof of a public copy can undo."""

    ROUTED = PrivateNames(patterns=("@acme/*",), routed=("@corp/*", "@acme/*"))

    def test_a_routed_name_is_private_until_it_is_mirrored(self):
        assert self.ROUTED.covers("@corp/lib")
        assert not replace(self.ROUTED, mirrored=frozenset({"@corp/lib"})).covers("@corp/lib")

    def test_clearing_one_package_leaves_the_rest_of_its_scope_private(self):
        names = replace(self.ROUTED, mirrored=frozenset({"@corp/lib"}))

        assert names.covers("@corp/other")

    def test_a_declared_name_is_never_cleared(self):
        names = replace(self.ROUTED, mirrored=frozenset({"@acme/lib"}))

        assert names.covers("@acme/lib")
        assert not names.inferred("@acme/lib")

    def test_only_a_routed_name_that_is_not_yet_cleared_is_inferred(self):
        assert self.ROUTED.inferred("@corp/lib")
        assert not self.ROUTED.inferred("lodash")
        assert not replace(self.ROUTED, mirrored=frozenset({"@corp/lib"})).inferred("@corp/lib")


class TestWithheld:
    def test_every_service_is_denied_a_private_name_by_default(self):
        for service in EgressService:
            assert PRIVATE.holds_back(service, "@acme/lib")

    def test_a_public_name_is_never_held_back(self):
        assert not PRIVATE.holds_back(EgressService.OSV, "lodash")

    def test_only_the_services_the_project_shares_with_receive_private_names(self):
        names = PrivateNames(patterns=("@acme/*",), shared_with=frozenset({EgressService.OSV}))

        assert not names.holds_back(EgressService.OSV, "@acme/lib")
        assert names.holds_back(EgressService.GITHUB, "@acme/lib")

    def test_withheld_picks_the_private_names_out_of_many(self):
        assert PRIVATE.withheld(EgressService.OSV, ["lodash", "@acme/lib", "internal-x"]) == {"@acme/lib", "internal-x"}

    def test_withheld_is_empty_for_a_service_the_names_are_shared_with(self):
        names = PrivateNames(patterns=("@acme/*",), shared_with=frozenset({EgressService.DOWNLOADS}))

        assert names.withheld(EgressService.DOWNLOADS, ["@acme/lib"]) == frozenset()


def test_the_services_are_spelled_as_the_config_file_spells_them():
    assert {service.value for service in EgressService} == {"osv", "changelog-iq", "github", "downloads"}
