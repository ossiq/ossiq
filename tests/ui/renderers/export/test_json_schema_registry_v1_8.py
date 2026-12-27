"""Tests for export schema registry v1.8."""

import pytest

from ossiq.domain.common import ExportJsonSchemaVersion, ExportProfile
from ossiq.service.project.next_action import NEXT_ACTION_PRIORITY
from ossiq.ui.renderers.export.json_schema_registry import json_schema_registry
from ossiq.ui.renderers.export.models.fields import CutoffHeldFixExport
from tests.ui.renderers.export.test_json_schema_registry_base import SchemaRegistryBaseTest
from tests.ui.renderers.export.test_json_schema_registry_v1_6 import IDENTITY_KEYS, walk
from tests.ui.renderers.export.test_json_schema_registry_v1_7 import TOP_LEVEL

VERSIONS = [
    ExportJsonSchemaVersion.V1_5,
    ExportJsonSchemaVersion.V1_6,
    ExportJsonSchemaVersion.V1_7,
    ExportJsonSchemaVersion.V1_8,
]


class CutoffHeldFixChecks:
    """What 1.8 changed, asserted identically for both profiles."""

    def test_schema_version_const_is_1_8(self, schema):
        assert schema["properties"]["metadata"]["properties"]["schema_version"]["const"] == "1.8"

    @pytest.mark.parametrize("definition", ["PackageMetrics", "TransitivePackageMetrics"])
    def test_both_package_shapes_carry_the_held_fix(self, schema, definition):
        prop = schema["$defs"][definition]["properties"]["cutoff_held_fix"]
        assert prop["oneOf"] == [{"$ref": "#/$defs/CutoffHeldFixExport"}, {"type": "null"}]
        assert "cutoff_held_fix" not in schema["$defs"][definition].get("required", [])

    def test_the_held_fix_lists_exactly_the_model_fields(self, schema):
        definition = schema["$defs"]["CutoffHeldFixExport"]
        assert list(definition["properties"]) == list(CutoffHeldFixExport.model_fields)
        assert definition["required"] == list(CutoffHeldFixExport.model_fields)


class TestSchemaRegistryV18(CutoffHeldFixChecks, SchemaRegistryBaseTest):
    version = ExportJsonSchemaVersion.V1_8
    schema_path_name = "export_schema_v1.8.json"
    schema_title = "OSS-IQ Export Schema v1.8"
    required_top_level_properties = [*TOP_LEVEL, "dependency_tree", "constraint_type_map"]
    required_definitions = ["PackageMetrics", "CVEInfo", "TransitivePackageMetrics", "CutoffHeldFixExport"]
    included_versions = VERSIONS

    def test_get_latest_version_returns_v1_8(self, registry):
        assert registry.get_latest_version() == ExportJsonSchemaVersion.V1_8


class TestSchemaRegistryV18Standard(CutoffHeldFixChecks, SchemaRegistryBaseTest):
    version = ExportJsonSchemaVersion.V1_8
    profile = ExportProfile.STANDARD
    schema_path_name = "export_schema_v1.8_standard.json"
    schema_title = "OSS-IQ Export Schema v1.8 (standard profile)"
    required_top_level_properties = TOP_LEVEL
    required_definitions = ["PackageMetrics", "CVEInfo", "TransitivePackageMetrics", "CutoffHeldFixExport"]
    included_versions = VERSIONS

    def test_profile_is_pinned_to_standard(self, schema):
        assert schema["properties"]["metadata"]["properties"]["profile"]["const"] == "standard"


@pytest.mark.parametrize("profile", [ExportProfile.FULL, ExportProfile.STANDARD], ids=["full", "standard"])
class TestV18IsAdditiveOverV17:
    """Released versions are never broken: every v1.7 document must still be a valid v1.8 document."""

    @pytest.fixture
    def pair(self, profile):
        old = json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_7, profile)
        new = json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile)
        return old, new

    def test_nothing_is_removed_or_retyped(self, pair):
        old, new = pair
        problems = []
        for path, value in walk(old):
            if path and path[-1] in IDENTITY_KEYS:
                continue
            if path == ("properties", "metadata", "properties", "schema_version", "const"):
                continue  # the version itself
            node = new
            try:
                for key in path:
                    node = node[key]
            except (KeyError, IndexError, TypeError):
                problems.append(f"missing: {'/'.join(map(str, path))}")
                continue
            if path and path[-1] == "enum":
                dropped = [allowed for allowed in value if allowed not in node]
                if dropped:
                    problems.append(f"enum lost values: {'/'.join(map(str, path))}: {dropped}")
            elif not isinstance(value, dict | list) and node != value:
                problems.append(f"changed: {'/'.join(map(str, path))}: {value!r} -> {node!r}")
        assert not problems, problems

    def test_nothing_new_is_required(self, pair):
        """A new required property would reject every existing document."""
        old, new = pair
        assert new["required"] == old["required"]
        for name, definition in old["$defs"].items():
            assert new["$defs"][name].get("required") == definition.get("required"), name

    def test_the_only_new_definition_is_the_held_fix(self, pair):
        old, new = pair
        assert set(new["$defs"]) - set(old["$defs"]) == {"CutoffHeldFixExport"}

    @pytest.mark.parametrize("definition", ["PackageMetrics", "TransitivePackageMetrics"])
    def test_the_only_new_package_properties_are_the_holds_and_privacy(self, pair, definition):
        old, new = pair
        added = set(new["$defs"][definition]["properties"]) - set(old["$defs"][definition]["properties"])
        assert added == {"cutoff_held_fix", "held", "is_private"}


LABELS = [*NEXT_ACTION_PRIORITY, None]


@pytest.mark.parametrize("profile", [ExportProfile.FULL, ExportProfile.STANDARD], ids=["full", "standard"])
@pytest.mark.parametrize("definition", ["PackageMetrics", "TransitivePackageMetrics"])
def test_v1_8_lists_exactly_the_next_action_labels_the_scan_can_emit(profile, definition):
    schema = json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile)
    assert schema["$defs"][definition]["properties"]["next_action"]["enum"] == LABELS
