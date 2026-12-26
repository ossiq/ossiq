"""Tests for the edits made to a uv project's pyproject.toml."""

import tomllib
from datetime import UTC, datetime

from ossiq.adapters.package_managers.uv.writer import (
    exemption_instant,
    update_exclude_newer_package,
    upsert_uv_override_dependencies,
)

# ============================================================================
# Test upsert_uv_override_dependencies
# ============================================================================


class TestUpsertUvOverrideDependencies:
    """Tests for the pure pyproject.toml override-dependencies merger."""

    def test_creates_tool_uv_section_when_missing(self):
        content = '[project]\nname = "app"\nversion = "1.0.0"\n'
        result = upsert_uv_override_dependencies(content, {"urllib3": "1.26.19"})
        data = tomllib.loads(result)
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==1.26.19"]
        assert data["project"]["name"] == "app"

    def test_adds_key_to_existing_tool_uv_section(self):
        content = '[project]\nname = "app"\n\n[tool.uv]\ndev-dependencies = ["pytest"]\n'
        result = upsert_uv_override_dependencies(content, {"urllib3": "1.26.19"})
        data = tomllib.loads(result)
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==1.26.19"]
        assert data["tool"]["uv"]["dev-dependencies"] == ["pytest"]

    def test_merges_into_existing_override_list(self):
        content = '[project]\nname = "app"\n\n[tool.uv]\noverride-dependencies = [\n    "certifi==2023.7.22",\n]\n'
        result = upsert_uv_override_dependencies(content, {"urllib3": "1.26.19"})
        data = tomllib.loads(result)
        assert sorted(data["tool"]["uv"]["override-dependencies"]) == ["certifi==2023.7.22", "urllib3==1.26.19"]

    def test_replaces_existing_entry_for_same_package(self):
        content = '[tool.uv]\noverride-dependencies = ["urllib3==1.26.0"]\n'
        result = upsert_uv_override_dependencies(content, {"urllib3": "1.26.19"})
        data = tomllib.loads(result)
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==1.26.19"]

    def test_empty_overrides_returns_content_unchanged(self):
        content = '[project]\nname = "app"\n'
        assert upsert_uv_override_dependencies(content, {}) == content


class TestExemptionInstant:
    def test_is_the_next_utc_midnight_so_wheels_uploaded_later_that_day_are_admitted(self):
        assert exemption_instant(datetime(2026, 10, 18, 16, 21, 6, 276884, tzinfo=UTC)) == "2026-10-19T00:00:00Z"

    def test_converts_to_utc_first(self):
        tz = datetime(2026, 10, 18, 23, 30, tzinfo=UTC).astimezone(datetime.now().astimezone().tzinfo)
        assert exemption_instant(tz) == "2026-10-19T00:00:00Z"


class TestUpdateExcludeNewerPackage:
    """Exempt one release from the uv cutoff; never loosen or lose anything the user wrote."""

    NOW = datetime(2026, 11, 25, tzinfo=UTC)
    GLOBAL = datetime(2026, 9, 18, tzinfo=UTC)
    FIX = {"certifi": datetime(2026, 10, 18, 16, 21, tzinfo=UTC)}

    def update(self, content: str, exemptions=None, global_cutoff=GLOBAL) -> str:
        fixes = self.FIX if exemptions is None else exemptions
        return update_exclude_newer_package(content, fixes, global_cutoff=global_cutoff, now=self.NOW)

    def tables(self, text: str) -> tuple[dict, dict]:
        tool = tomllib.loads(text)["tool"]
        return tool["uv"].get("exclude-newer-package", {}), tool.get("ossiq", {}).get("metadata", {}).get(
            "exclude-newer-package", {}
        )

    def test_adds_the_exemption_and_records_that_ossiq_wrote_it(self):
        content = '[project]\nname = "demo"\n\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n'

        uv, recorded = self.tables(self.update(content))

        assert uv == recorded == {"certifi": "2026-10-19T00:00:00Z"}

    def test_creates_the_tool_uv_table_when_missing(self):
        uv, _ = self.tables(self.update('[project]\nname = "demo"\n'))
        assert uv == {"certifi": "2026-10-19T00:00:00Z"}

    def test_extends_an_inline_table_and_keeps_the_other_entries_and_the_rest_of_the_file(self):
        content = (
            '[tool.uv]\n# deliberate\nexclude-newer = "2026-09-18T00:00:00Z"\n'
            'exclude-newer-package = { ty = "2026-11-05T00:00:00Z", python-sat = false }\n'
        )
        text = self.update(content)

        assert "# deliberate" in text
        uv, recorded = self.tables(text)
        assert uv == {"ty": "2026-11-05T00:00:00Z", "python-sat": False, "certifi": "2026-10-19T00:00:00Z"}
        assert recorded == {"certifi": "2026-10-19T00:00:00Z"}  # the user's own entries are not OSS IQ's

    def test_a_dotted_name_stays_one_quoted_key(self):
        content = '[tool.uv]\nexclude-newer-package = { "ruamel.yaml" = false }\n'

        text = self.update(content, {"zope.interface": datetime(2026, 10, 18, tzinfo=UTC)})

        uv, recorded = self.tables(text)
        assert uv == {"ruamel.yaml": False, "zope.interface": "2026-10-19T00:00:00Z"}
        assert recorded == {"zope.interface": "2026-10-19T00:00:00Z"}

    def test_moves_an_earlier_entry_forward_under_its_own_spelling(self):
        content = '[tool.uv]\nexclude-newer-package = { Certifi = "2026-01-01T00:00:00Z" }\n'
        assert self.tables(self.update(content))[0] == {"Certifi": "2026-10-19T00:00:00Z"}

    def test_leaves_an_entry_that_already_admits_the_release(self):
        for content in (
            "[tool.uv]\nexclude-newer-package = { certifi = false }\n",
            '[tool.uv]\nexclude-newer-package = { certifi = "2026-11-01T00:00:00Z" }\n',
        ):
            assert self.update(content) == content

    def test_edits_the_sub_table_form_without_touching_the_same_name_in_a_later_table(self):
        content = '[tool.uv.exclude-newer-package]\nty = "2026-11-05T00:00:00Z"\n\n[tool.other]\ncertifi = 1\n'
        data = tomllib.loads(self.update(content, {**self.FIX, "idna": datetime(2026, 10, 1, tzinfo=UTC)}))

        assert data["tool"]["uv"]["exclude-newer-package"] == {
            "idna": "2026-10-02T00:00:00Z",
            "certifi": "2026-10-19T00:00:00Z",
            "ty": "2026-11-05T00:00:00Z",
        }
        assert data["tool"]["other"] == {"certifi": 1}

    def written_once(self) -> str:
        content = (
            '[project]\nname = "demo"\n\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n'
            'exclude-newer-package = { ty = "2026-11-05T00:00:00Z" }\n\n[tool.ruff]\nline-length = 120\n'
        )
        return self.update(content)

    def test_the_global_cutoff_catching_up_removes_the_exemption_and_its_record(self):
        before = (
            '[project]\nname = "demo"\n\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n'
            'exclude-newer-package = { ty = "2026-11-05T00:00:00Z" }\n\n[tool.ruff]\nline-length = 120\n'
        )
        bumped = self.written_once().replace('exclude-newer = "2026-09-18', 'exclude-newer = "2026-11-18')

        text = self.update(bumped, {}, global_cutoff=datetime(2026, 11, 18, tzinfo=UTC))

        # Back to the user's file, byte for byte, but for the cutoff they moved themselves.
        assert text == before.replace('exclude-newer = "2026-09-18', 'exclude-newer = "2026-11-18')

    def test_a_cutoff_not_yet_past_the_exemption_keeps_it(self):
        written = self.written_once()
        assert self.update(written, {}, global_cutoff=datetime(2026, 10, 1, tzinfo=UTC)) == written

    def test_no_prune_keeps_what_the_global_cutoff_covers(self):
        written = self.written_once()
        later = datetime(2026, 12, 1, tzinfo=UTC)

        kept = update_exclude_newer_package(written, {}, global_cutoff=later, now=self.NOW, prune=False)

        assert kept == written

    def test_the_users_own_covered_entries_are_never_removed(self):
        text = self.update(self.written_once(), {}, global_cutoff=datetime(2026, 12, 1, tzinfo=UTC))

        uv, recorded = self.tables(text)
        assert uv == {"ty": "2026-11-05T00:00:00Z"} and recorded == {}

    def test_an_entry_the_user_edited_is_theirs_so_only_the_record_goes(self):
        edited = self.written_once().replace('certifi = "2026-10-19T00:00:00Z"', "certifi = false", 1)

        uv, recorded = self.tables(self.update(edited, {}, global_cutoff=datetime(2026, 12, 1, tzinfo=UTC)))

        assert uv["certifi"] is False and recorded == {}

    def test_an_entry_the_user_deleted_takes_its_record_with_it(self):
        deleted = self.written_once().replace(', certifi = "2026-10-19T00:00:00Z"', "", 1)

        uv, recorded = self.tables(self.update(deleted, {}))

        assert "certifi" not in uv and recorded == {}

    def test_without_a_global_cutoff_every_exemption_is_redundant(self):
        uv, recorded = self.tables(self.update(self.written_once(), {}, global_cutoff=None))
        assert uv == {"ty": "2026-11-05T00:00:00Z"} and recorded == {}

    def test_a_metadata_block_with_other_records_keeps_its_header(self):
        content = self.written_once().replace(
            "[tool.ossiq.metadata]\n", '[tool.ossiq.metadata]\noverrides = ["urllib3==2.0.7"]\n'
        )

        text = self.update(content, {}, global_cutoff=datetime(2026, 12, 1, tzinfo=UTC))

        assert tomllib.loads(text)["tool"]["ossiq"]["metadata"] == {"overrides": ["urllib3==2.0.7"]}

    def test_a_comment_after_the_table_header_still_finds_the_table(self):
        text = self.update('[tool.uv]  # uv settings\nexclude-newer = "2026-09-18T00:00:00Z"\n')

        assert text.startswith("[tool.uv]  # uv settings\n")
        assert self.tables(text)[0] == {"certifi": "2026-10-19T00:00:00Z"}

    def test_edits_a_dotted_key_in_place(self):
        text = self.update('[tool]\nuv.exclude-newer-package = { ty = "2026-11-05T00:00:00Z" }\n')

        assert self.tables(text)[0] == {"ty": "2026-11-05T00:00:00Z", "certifi": "2026-10-19T00:00:00Z"}
