"""
Tests for pnpm/writer.py: catalog ranges and overrides written into pnpm-workspace.yaml without
disturbing what the user wrote around them.
"""

from pathlib import Path

import pytest

from ossiq.adapters.package_managers.pnpm.writer import (
    append_entry,
    dump_workspace,
    edit_for_add,
    edit_workspace,
    load_workspace,
    sync_mapping,
    write_catalog_specs,
    write_release_age_exclusions,
    write_workspace_overrides,
)
from ossiq.domain.exceptions import PackageManagerExecutionError
from tests.adapters.package_managers.npm.helpers import make_npm_update_entry, make_npm_update_plan

WORKSPACE_FIXTURE = Path(__file__).parents[4] / "testdata" / "pnpm" / "workspace-config" / "pnpm-workspace.yaml"


def ms_plan(current: str = "2.1.2", recommended: str = "2.1.3"):
    return make_npm_update_plan(transitive=[make_npm_update_entry("ms", current, recommended, is_direct=False)])


class TestLoadWorkspace:
    @pytest.mark.parametrize(
        "text", [None, "", "  \n", "# only a comment\n"], ids=["none", "empty", "blank", "comment"]
    )
    def test_a_missing_or_empty_file_reads_as_an_empty_mapping(self, text):
        assert load_workspace(text) == {}

    def test_invalid_yaml_raises_a_clean_error(self):
        with pytest.raises(PackageManagerExecutionError, match="pnpm-workspace.yaml is not valid YAML"):
            load_workspace("overrides: [unclosed\n")

    def test_a_document_that_is_not_a_mapping_raises_a_clean_error(self):
        with pytest.raises(PackageManagerExecutionError, match="mapping"):
            load_workspace("- a\n- b\n")

    def test_the_workspace_fixture_round_trips_byte_for_byte(self):
        """Guards the indent, width and quote settings: comments, quoted keys and `  - item` survive."""
        text = WORKSPACE_FIXTURE.read_text()
        assert dump_workspace(load_workspace(text)) == text

    def test_quoted_values_stay_quoted(self):
        text = "catalog:\n  react: \"^18.2.0\"\n  vue: '^3.0.0'\n"
        assert dump_workspace(load_workspace(text)) == text


BLOCK_LAYOUTS = {
    "blank line before the next block": (
        "overrides:\n  foo: 1.0.0\n\ncatalog:\n  react: ^18\n",
        "overrides:\n  foo: 1.0.0\n  new: 2.0.0\n\ncatalog:\n  react: ^18\n",
    ),
    "heading comment of the next block": (
        "overrides:\n  foo: 1.0.0\n\n# Cooldown\nminimumReleaseAge: 1\n",
        "overrides:\n  foo: 1.0.0\n  new: 2.0.0\n\n# Cooldown\nminimumReleaseAge: 1\n",
    ),
    "inline comment on the last entry": (
        "overrides:\n  foo: 1.0.0 # keep\n\ncatalog:\n  react: ^18\n",
        "overrides:\n  foo: 1.0.0 # keep\n  new: 2.0.0\n\ncatalog:\n  react: ^18\n",
    ),
    "inline comment then a heading comment": (
        "overrides:\n  foo: 1.0.0 # keep\n\n# Cooldown\nminimumReleaseAge: 1\n",
        "overrides:\n  foo: 1.0.0 # keep\n  new: 2.0.0\n\n# Cooldown\nminimumReleaseAge: 1\n",
    ),
    "no blank line before the next block": (
        "overrides:\n  foo: 1.0.0\ncatalog:\n  react: ^18\n",
        "overrides:\n  foo: 1.0.0\n  new: 2.0.0\ncatalog:\n  react: ^18\n",
    ),
    "last block of the file": (
        "overrides:\n  foo: 1.0.0\n",
        "overrides:\n  foo: 1.0.0\n  new: 2.0.0\n",
    ),
    "last block of the file with an inline comment": (
        "overrides:\n  foo: 1.0.0 # keep\n",
        "overrides:\n  foo: 1.0.0 # keep\n  new: 2.0.0\n",
    ),
}


class TestAppendEntry:
    @pytest.mark.parametrize("before, after", BLOCK_LAYOUTS.values(), ids=BLOCK_LAYOUTS.keys())
    def test_what_follows_the_block_stays_after_the_new_entry(self, before, after):
        workspace = load_workspace(before)
        append_entry(workspace["overrides"], "new", "2.0.0")
        assert dump_workspace(workspace) == after

    def test_a_new_top_level_key_goes_after_the_last_one(self):
        workspace = load_workspace("packages:\n  - a\n")
        append_entry(workspace, "overrides", {"new": "2.0.0"})
        assert dump_workspace(workspace) == "packages:\n  - a\noverrides:\n  new: 2.0.0\n"


class TestSyncMapping:
    def test_replacing_the_last_entry_keeps_the_blank_line_before_the_next_block(self):
        workspace = load_workspace("overrides:\n  foo: 1.0.0\n\ncatalog:\n  react: ^18\n")
        sync_mapping(workspace["overrides"], {"new": "2.0.0"})
        assert dump_workspace(workspace) == "overrides:\n  new: 2.0.0\n\ncatalog:\n  react: ^18\n"

    def test_a_changed_value_is_edited_in_place_with_its_comment(self):
        workspace = load_workspace("overrides:\n  foo: 1.0.0 # keep\n  bar: 1.0.0\n")
        sync_mapping(workspace["overrides"], {"foo": "1.1.0", "bar": "1.0.0"})
        assert dump_workspace(workspace) == "overrides:\n  foo: 1.1.0 # keep\n  bar: 1.0.0\n"


class TestWriteCatalogSpecs:
    @staticmethod
    def bump(workspace_text: str, spec: str, *, forced: bool = False, pin_all: bool = False) -> str:
        entry = make_npm_update_entry("react", "18.3.1", "18.4.0", version_defined=spec, is_forced=forced)
        workspace = load_workspace(workspace_text)
        write_catalog_specs(
            {"dependencies": {"react": spec}}, workspace, make_npm_update_plan(direct=[entry], pin_all=pin_all)
        )
        return dump_workspace(workspace)

    @pytest.mark.parametrize(
        "workspace_text, spec",
        [
            ("catalog:\n  react: ^18.2.0\n", "catalog:"),
            ("catalog:\n  react: ^18.2.0\n", "catalog:default"),
            ("catalogs:\n  default:\n    react: ^18.2.0\n", "catalog:"),
            ("catalogs:\n  react18:\n    react: ^18.2.0\n", "catalog:react18"),
        ],
        ids=["default-key", "default-by-name", "catalogs-default", "named"],
    )
    def test_the_range_is_relaxed_in_the_catalog_that_holds_it(self, workspace_text, spec):
        assert self.bump(workspace_text, spec) == workspace_text.replace("^18.2.0", "^18.4.0")

    @pytest.mark.parametrize(
        "spec, expected",
        [("'>=18.2.0 <18.4.0'", "'>=18.2.0 <18.5.0'"), ("^16.0.0 || ^17.0.0", "^16.0.0 || ^17.0.0 || ^18.4.0")],
    )
    def test_a_catalog_range_that_excludes_the_pick_is_widened(self, spec, expected):
        assert self.bump(f"catalog:\n  react: {spec}\n", "catalog:") == f"catalog:\n  react: {expected}\n"

    @pytest.mark.parametrize("sections", [("peerDependencies",), ("devDependencies", "peerDependencies")])
    def test_a_catalog_entry_a_peer_range_uses_only_gains_versions(self, sections):
        entry = make_npm_update_entry("react", "17.0.2", "18.4.0", version_defined="^17.0.0")
        workspace = load_workspace("catalog:\n  react: ^17.0.0\n")
        pkg = {section: {"react": "catalog:"} for section in sections}

        write_catalog_specs(pkg, workspace, make_npm_update_plan(direct=[entry]))

        assert dump_workspace(workspace) == "catalog:\n  react: ^17.0.0 || ^18.4.0\n"

    @pytest.mark.parametrize("spec", ['">=18.2.0 <19"', "18.x", "^17.0.0 || ^18.0.0"])
    def test_a_catalog_range_that_admits_the_pick_stays_as_written(self, spec):
        text = f"catalog:\n  react: {spec}\n"
        assert self.bump(text, "catalog:") == text

    @pytest.mark.parametrize("forced, expected", [(False, "^18.4.0"), (True, "18.4.0")])
    def test_an_alias_in_a_catalog_keeps_its_name(self, forced, expected):
        text = "catalog:\n  react: npm:preact@^17.0.0\n"
        assert self.bump(text, "catalog:", forced=forced) == f"catalog:\n  react: npm:preact@{expected}\n"

    def test_a_forced_entry_is_pinned_exact(self):
        assert self.bump("catalog:\n  react: ^18.2.0\n", "catalog:", forced=True) == "catalog:\n  react: 18.4.0\n"

    def test_pin_all_pins_exact(self):
        assert self.bump("catalog:\n  react: ^18.2.0\n", "catalog:", pin_all=True) == "catalog:\n  react: 18.4.0\n"

    def test_a_quoted_range_stays_quoted(self):
        assert self.bump('catalog:\n  react: "^18.2.0"\n', "catalog:") == 'catalog:\n  react: "^18.4.0"\n'

    @pytest.mark.parametrize(
        "workspace_text",
        ["catalog:\n  vue: ^3.0.0\n", "catalogs:\n  other:\n    react: ^18.2.0\n", ""],
        ids=["entry-missing", "catalog-missing", "no-workspace"],
    )
    def test_a_catalog_or_entry_that_is_not_there_is_left_for_pnpm_to_report(self, workspace_text):
        assert self.bump(workspace_text, "catalog:") == dump_workspace(load_workspace(workspace_text))

    def test_a_dependency_that_does_not_use_a_catalog_is_ignored(self):
        text = "catalog:\n  react: ^18.2.0\n"
        assert self.bump(text, "^18.0.0") == text


class TestWriteWorkspaceOverrides:
    @staticmethod
    def write(workspace_text: str | None, plan, pkg: dict | None = None):
        pkg = {"name": "app"} if pkg is None else pkg
        workspace = load_workspace(workspace_text)
        write_workspace_overrides(pkg, workspace, plan)
        return pkg, dump_workspace(workspace)

    def test_a_first_override_creates_the_block_and_the_record(self):
        pkg, text = self.write("packages:\n  - a\n", ms_plan())
        assert text == "packages:\n  - a\noverrides:\n  ms@2.1.2: 2.1.3\n"
        assert pkg["ossiq:metadata"] == {"overrides": {"ms@2.1.2": "2.1.3"}}
        assert "overrides" not in pkg

    def test_an_empty_overrides_key_is_filled_in_place(self):
        _, text = self.write("overrides:\npackages:\n  - a\n", ms_plan())
        assert text == "overrides:\n  ms@2.1.2: 2.1.3\npackages:\n  - a\n"

    def test_the_users_rules_are_kept_beside_the_new_one(self):
        _, text = self.write("overrides:\n  lodash: 4.17.0 # pinned\n", ms_plan())
        assert text == "overrides:\n  lodash: 4.17.0 # pinned\n  ms@2.1.2: 2.1.3\n"

    def test_a_bump_replaces_the_rule_oss_iq_wrote_for_the_same_copy(self):
        pkg = {"ossiq:metadata": {"overrides": {"ms@2.1.2": "2.1.3"}}}
        pkg, text = self.write("overrides:\n  ms@2.1.2: 2.1.3\n", ms_plan("2.1.3", "2.1.5"), pkg)
        assert text == "overrides:\n  ms@2.1.3: 2.1.5\n"
        assert pkg["ossiq:metadata"]["overrides"] == {"ms@2.1.3": "2.1.5"}

    def test_a_key_the_user_edited_since_is_left_alone(self):
        pkg = {"ossiq:metadata": {"overrides": {"ms@2.1.2": "2.1.3"}}}
        pkg, text = self.write("overrides:\n  ms@2.1.2: 2.0.0\n", ms_plan(), pkg)
        assert text == "overrides:\n  ms@2.1.2: 2.0.0\n"
        assert pkg["ossiq:metadata"] == {"overrides": {"ms@2.1.2": "2.1.3"}}

    def test_a_scoped_key_the_user_wrote_governs_the_copy(self):
        pkg, text = self.write('overrides:\n  "debug@4>ms": 2.1.3\n', ms_plan())
        assert text == 'overrides:\n  "debug@4>ms": 2.1.3\n'
        assert "ossiq:metadata" not in pkg

    def test_overrides_that_are_not_a_mapping_raise_instead_of_being_replaced(self):
        with pytest.raises(PackageManagerExecutionError, match="not a mapping"):
            self.write("overrides:\n  - a\n", ms_plan())

    def test_a_plan_without_transitive_entries_changes_nothing(self):
        pkg, text = self.write("overrides:\n  lodash: 4.17.0\n", make_npm_update_plan())
        assert text == "overrides:\n  lodash: 4.17.0\n"
        assert pkg == {"name": "app"}

    def test_a_cleanup_drops_the_rule_its_record_and_the_empty_block(self):
        pkg = {"name": "app", "ossiq:metadata": {"overrides": {"ms@2.1.2": "2.1.3"}}}
        cleanup = make_npm_update_plan().overrides_cleanup(("ms@2.1.2",))

        pkg, text = self.write("packages:\n  - a\noverrides:\n  ms@2.1.2: 2.1.3\n", cleanup, pkg)

        assert text == "packages:\n  - a\n"
        assert pkg == {"name": "app"}

    def test_a_cleanup_keeps_the_users_rules_and_their_comments(self):
        pkg = {"ossiq:metadata": {"overrides": {"ms@2.1.2": "2.1.3"}}}
        cleanup = make_npm_update_plan().overrides_cleanup(("ms@2.1.2",))

        _, text = self.write("overrides:\n  lodash: 4.17.0 # pinned\n  ms@2.1.2: 2.1.3\n", cleanup, pkg)

        assert text == "overrides:\n  lodash: 4.17.0 # pinned\n"


class TestEditWorkspace:
    def test_a_plan_that_changes_nothing_there_yields_no_text(self):
        assert edit_workspace(WORKSPACE_FIXTURE.read_text(), {"name": "app"}, make_npm_update_plan()) is None
        assert edit_workspace(None, {"name": "app"}, make_npm_update_plan()) is None

    def test_a_project_without_a_workspace_file_gets_a_new_one(self):
        assert edit_workspace(None, {"name": "app"}, ms_plan()) == "overrides:\n  ms@2.1.2: 2.1.3\n"

    def test_the_fixture_keeps_every_comment_and_gains_one_line(self):
        text = WORKSPACE_FIXTURE.read_text()
        plan = make_npm_update_plan(transitive=[make_npm_update_entry("semver", "7.0.0", "7.5.2", is_direct=False)])

        edited = edit_workspace(text, {"name": "app"}, plan)

        assert edited is not None
        assert edited.replace("  semver@7.0.0: 7.5.2\n", "") == text


class TestWriteReleaseAgeExclusions:
    def write(self, text: str | None, *entries: str) -> str:
        workspace = load_workspace(text)
        write_release_age_exclusions(workspace, entries)
        return dump_workspace(workspace)

    def test_a_first_entry_creates_the_list_after_the_last_key(self):
        written = self.write("catalog:\n  react: ^18.2.0\n", "a@1.0.0")

        assert written == "catalog:\n  react: ^18.2.0\nminimumReleaseAgeExclude:\n  - a@1.0.0\n"

    def test_entries_join_the_users_list_and_every_comment_stays(self):
        text = WORKSPACE_FIXTURE.read_text()

        edited = self.write(text, "a@1.0.0", "b@2.0.0")

        assert edited.replace("  - a@1.0.0\n  - b@2.0.0\n", "") == text
        assert edited.endswith("  - debug@4.4.3 # a version\n  - a@1.0.0\n  - b@2.0.0\n")

    def test_what_the_list_already_covers_is_not_added_again(self):
        text = "minimumReleaseAgeExclude:\n  - lodash\n  - a@1.0.0\n"

        # A bare name covers every version of the package.
        written = self.write(text, "a@1.0.0", "lodash@4.17.21", "a@1.0.0")

        assert written == text

    def test_a_scoped_name_is_split_at_its_version(self):
        text = "minimumReleaseAgeExclude:\n  - '@org/pkg'\n"

        written = self.write(text, "@org/pkg@1.0.0")

        assert written == text

    def test_a_list_that_is_not_a_list_raises_instead_of_being_replaced(self):
        with pytest.raises(PackageManagerExecutionError, match="minimumReleaseAgeExclude"):
            self.write("minimumReleaseAgeExclude: lodash\n", "a@1.0.0")

    def test_with_nothing_to_add_even_a_list_that_is_not_a_list_is_left_alone(self):
        # Every apply passes through here, with or without a cooldown; pnpm reports the bad value itself.
        text = "minimumReleaseAgeExclude: lodash\n"

        written = self.write(text)

        assert written == text


class TestEditExclusions:
    def test_a_project_without_a_workspace_file_gets_a_new_one(self):
        assert edit_for_add(None, {}, ["a@1.0.0"], {}) == "minimumReleaseAgeExclude:\n  - a@1.0.0\n"

    def test_entries_that_are_already_covered_yield_no_text(self):
        assert edit_for_add("minimumReleaseAgeExclude:\n  - a@1.0.0\n", {}, ["a@1.0.0"], {}) is None
        assert edit_for_add(None, {}, [], {}) is None

    def test_edit_workspace_writes_them_beside_a_plans_changes(self):
        edited = edit_workspace(None, {"name": "app"}, ms_plan(), ["a@1.0.0"])

        assert edited == "overrides:\n  ms@2.1.2: 2.1.3\nminimumReleaseAgeExclude:\n  - a@1.0.0\n"


class TestDistTags:
    """pnpm resolves a tag afresh on every relock, so a tag left in place moves a package no step names."""

    def test_a_tag_becomes_the_installed_version_and_ranges_stay(self):
        pkg = {"dependencies": {"ms": "latest", "debug": "^4.3.0", "local": "file:../x", "gh": "owner/repo"}}

        edit_for_add(None, pkg, [], {"ms": "2.1.0", "debug": "4.3.0", "local": "1.0.0", "gh": "1.0.0"})

        assert pkg["dependencies"] == {"ms": "2.1.0", "debug": "^4.3.0", "local": "file:../x", "gh": "owner/repo"}

    def test_a_tag_in_a_catalog_is_pinned_there(self):
        pkg = {"devDependencies": {"ms": "catalog:"}}

        text = edit_for_add("catalog:\n  ms: latest\n", pkg, [], {"ms": "2.1.0"})

        assert text == "catalog:\n  ms: 2.1.0\n"
        assert pkg["devDependencies"] == {"ms": "catalog:"}

    def test_a_package_not_locked_keeps_its_tag(self):
        pkg = {"dependencies": {"ms": "next"}}

        assert edit_for_add(None, pkg, [], {}) is None
        assert pkg["dependencies"] == {"ms": "next"}
