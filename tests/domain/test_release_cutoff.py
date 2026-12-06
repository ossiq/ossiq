"""
Tests for ReleaseCutoff in ossiq.domain.release_cutoff.
"""

from datetime import UTC, datetime, timedelta

from ossiq.domain.release_cutoff import ReleaseCutoff

SOURCE = "uv exclude-newer"
GLOBAL = datetime(2026, 9, 18, tzinfo=UTC)
LATER = datetime(2026, 9, 25, tzinfo=UTC)


class TestCutoffFor:
    def test_package_without_override_gets_default(self):
        assert ReleaseCutoff(SOURCE, default=GLOBAL).cutoff_for("idna") == GLOBAL

    def test_override_replaces_default_even_when_later(self):
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, per_package={"idna": LATER})
        assert cutoff.cutoff_for("idna") == LATER

    def test_none_override_lifts_cutoff(self):
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, per_package={"six": None})
        assert cutoff.cutoff_for("six") is None

    def test_no_default_leaves_other_packages_unrestricted(self):
        cutoff = ReleaseCutoff(SOURCE, per_package={"idna": GLOBAL})
        assert cutoff.cutoff_for("requests") is None

    def test_lookup_name_is_normalized(self):
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, per_package={"typing-extensions": None})
        assert cutoff.cutoff_for("Typing_Extensions") is None

    def test_scoped_glob_lifts_every_package_in_the_scope(self):
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, per_package={"@types/*": None})
        assert cutoff.cutoff_for("@types/node") is None
        assert cutoff.cutoff_for("@typed/node") == GLOBAL

    def test_prefix_glob_does_not_lift_the_bare_name(self):
        # normalize_dist_name("react-*") would cut the pattern to "react" and lift it too.
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, per_package={"react-*": None})
        assert cutoff.cutoff_for("react-dom") is None
        assert cutoff.cutoff_for("react") == GLOBAL

    def test_exact_entry_wins_over_a_glob(self):
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, per_package={"react-*": None, "react-dom": LATER})
        assert cutoff.cutoff_for("react-dom") == LATER


class TestAdmits:
    def test_release_at_the_cutoff_is_admitted(self):
        assert ReleaseCutoff(SOURCE, default=GLOBAL).admits("idna", GLOBAL)

    def test_release_after_the_cutoff_is_refused(self):
        assert not ReleaseCutoff(SOURCE, default=GLOBAL).admits("idna", GLOBAL + timedelta(seconds=1))

    def test_unknown_publish_time_is_admitted(self):
        assert ReleaseCutoff(SOURCE, default=GLOBAL).admits("idna", None)

    def test_unknown_publish_time_is_refused_where_the_installer_refuses_it(self):
        assert not ReleaseCutoff(SOURCE, default=GLOBAL, admits_undated=False).admits("idna", None)

    def test_a_package_without_a_cutoff_admits_an_undated_release_whatever_the_installer_does(self):
        cutoff = ReleaseCutoff(SOURCE, per_package={"idna": GLOBAL}, admits_undated=False)
        assert cutoff.admits("requests", None)

    def test_lifted_cutoff_admits_an_undated_release(self):
        # uv's `exclude-newer-package = { six = false }` is the way past an index with no upload times.
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, per_package={"six": None}, admits_undated=False)
        assert cutoff.admits("six", None)

    def test_exempt_version_admits_an_undated_release(self):
        cutoff = ReleaseCutoff(
            SOURCE, default=GLOBAL, exempt_versions={"nx": frozenset({"21.6.5"})}, admits_undated=False
        )
        assert cutoff.admits("nx", None, "21.6.5")
        assert not cutoff.admits("nx", None, "21.6.6")

    def test_exempt_package_admits_anything(self):
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, per_package={"six": None})
        assert cutoff.admits("six", LATER)


class TestExemptVersions:
    """A release the package manager names outright is admitted whenever it was published."""

    PUBLISHED = LATER + timedelta(days=1)

    def cutoff(self) -> ReleaseCutoff:
        return ReleaseCutoff(SOURCE, default=GLOBAL, exempt_versions={"nx": frozenset({"21.6.5"})})

    def test_an_exempt_release_is_admitted_past_the_cutoff(self):
        assert self.cutoff().admits("nx", self.PUBLISHED, "21.6.5")

    def test_its_neighbours_are_still_refused(self):
        assert not self.cutoff().admits("nx", self.PUBLISHED, "21.6.6")

    def test_without_a_version_nothing_says_the_release_is_the_exempt_one(self):
        assert not self.cutoff().admits("nx", self.PUBLISHED)

    def test_another_package_with_the_same_version_is_refused(self):
        assert not self.cutoff().admits("webpack", self.PUBLISHED, "21.6.5")

    def test_the_package_name_is_normalized(self):
        cutoff = ReleaseCutoff(SOURCE, default=GLOBAL, exempt_versions={"typing-extensions": frozenset({"4.12.0"})})

        assert cutoff.exempt_for("Typing_Extensions") == frozenset({"4.12.0"})
        assert cutoff.admits("Typing_Extensions", self.PUBLISHED, "4.12.0")

    def test_a_package_with_no_entry_exempts_nothing(self):
        assert self.cutoff().exempt_for("idna") == frozenset()
