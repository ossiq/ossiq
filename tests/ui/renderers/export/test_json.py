"""Tests for the JSON export renderer."""

import json

import pytest
from jsonschema import validate

from ossiq.domain.common import (
    Command,
    ExportJsonSchemaVersion,
    ExportProfile,
    ProjectPackagesRegistry,
    UserInterfaceType,
)
from ossiq.domain.diagnostics import (
    DataCompleteness,
    DataSourceStatus,
    DegradeReason,
    FetchDiagnostics,
    RateLimitBudget,
    ScanStep,
)
from ossiq.domain.exceptions import DestinationDoesntExist
from ossiq.service.project.models import ScanResult
from ossiq.ui.renderers.export.json import JsonExportRenderer
from ossiq.ui.renderers.export.json_schema_registry import json_schema_registry


@pytest.fixture
def sample_project_metrics(sample_project_metrics_record):
    """Create realistic ScanResult for testing."""
    return ScanResult(
        project_name="test-project",
        project_path="/path/to/test-project",
        packages_registry=ProjectPackagesRegistry.NPM.value,
        production_packages=[sample_project_metrics_record],
        optional_packages=[],
    )
    # Cleanup happens automatically via tmp_path


class TestJsonExportRenderer:
    """Test suite for JSON export renderer."""

    @pytest.mark.parametrize(
        "command,user_interface_type,expected",
        [
            (Command.EXPORT, UserInterfaceType.JSON, True),
            (Command.STATUS, UserInterfaceType.JSON, False),
            (Command.EXPORT, UserInterfaceType.HTML, False),
            (Command.EXPORT, UserInterfaceType.CONSOLE, False),
        ],
    )
    def test_supports_command_presentation_combinations(self, command, user_interface_type, expected):
        """Verify renderer correctly identifies supported command/presentation type combinations.

        AAA Pattern:
        - Arrange: Parametrized test inputs
        - Act: Call supports() method
        - Assert: Verify expected support result
        """
        # Act
        result = JsonExportRenderer.supports(command, user_interface_type)

        # Assert
        assert result == expected

    def test_dash_destination_writes_valid_json_to_stdout(self, sample_project_metrics, settings, capsys):
        """B8's related minor issue: '-' should stream to stdout instead of being written to (or
        rejected as) a file literally named '-'.
        """
        renderer = JsonExportRenderer(settings)
        renderer.render(sample_project_metrics, destination="-", profile=ExportProfile.FULL)

        captured = capsys.readouterr()
        assert captured.err == ""
        data = json.loads(captured.out)
        assert data["project"]["name"] == "test-project"

    def test_dash_destination_does_not_create_a_file_named_dash(
        self, sample_project_metrics, settings, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)
        renderer = JsonExportRenderer(settings)
        renderer.render(sample_project_metrics, destination="-", profile=ExportProfile.FULL)

        assert not (tmp_path / "-").exists()

    def test_basic_export_creates_valid_json_file(self, output_file, sample_project_metrics, settings):
        """Test basic JSON export creates a valid file with expected structure.

        AAA Pattern:
        - Arrange: Set up renderer and output path
        - Act: Render the export
        - Assert: Verify file exists and contains expected top-level structure
        """
        # Arrange
        renderer = JsonExportRenderer(settings)

        # Act
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)

        # Assert
        assert output_file.exists()
        data = json.loads(output_file.read_text(encoding="utf-8"))
        expected_keys = ["metadata", "project", "summary", "production_packages", "development_packages"]
        assert all(key in data for key in expected_keys)

    def test_metadata_contains_schema_version_and_timestamp(self, output_file, sample_project_metrics, settings):
        """Test metadata section contains required fields.

        AAA Pattern:
        - Arrange: Set up renderer and render export
        - Act: Extract metadata from exported JSON
        - Assert: Verify metadata fields
        """
        # Arrange
        renderer = JsonExportRenderer(settings)
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)

        # Act
        data = json.loads(output_file.read_text(encoding="utf-8"))
        metadata = data["metadata"]

        # Assert: with no version asked for, the latest is declared
        assert metadata["schema_version"] == "1.8"
        assert "export_timestamp" in metadata
        assert "ossiq_version" not in metadata

    def test_metadata_data_completeness_defaults_to_ok_with_no_sources(
        self, output_file, sample_project_metrics, settings
    ):
        """A ScanResult built without any tracked completeness (the common test-fixture case)
        must not be mistaken for a scan with degraded sources.
        """
        renderer = JsonExportRenderer(settings)
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        completeness = data["metadata"]["data_completeness"]

        assert completeness["overall"] == "ok"
        assert completeness["sources"] == []

    def test_metadata_data_completeness_surfaces_degraded_sources(
        self, output_file, sample_project_metrics_record, settings
    ):
        """B4 point 3: a firewalled OSV host or exhausted GitHub quota must be visible in the
        export, not just the CLI's own progress display - any consumer of the JSON needs to be
        able to tell a genuinely clean report apart from one built on missing data.
        """
        scan = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[sample_project_metrics_record],
            optional_packages=[],
            data_completeness=DataCompleteness(
                by_step={
                    ScanStep.VULNERABILITIES: DataSourceStatus.UNREACHABLE,
                    ScanStep.REPOSITORIES: DataSourceStatus.OK,
                }
            ),
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(scan, destination=str(output_file), profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        completeness = data["metadata"]["data_completeness"]

        assert completeness["overall"] == "unreachable"
        assert {"step": "vulnerabilities", "status": "unreachable", "failures": []} in completeness["sources"]
        assert {"step": "repositories", "status": "ok", "failures": []} in completeness["sources"]

    def test_metadata_data_completeness_carries_causes_and_quota(
        self, output_file, sample_project_metrics_record, settings
    ):
        """Why a source degraded, and the quota behind it: a consumer that can see "3 not found"
        knows a retry changes nothing, where a bare `partial` invites one into a spent quota."""
        scan = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[sample_project_metrics_record],
            optional_packages=[],
            data_completeness=DataCompleteness(
                by_step={ScanStep.REPOSITORIES: DataSourceStatus.PARTIAL},
                diagnostics={
                    ScanStep.REPOSITORIES: FetchDiagnostics(
                        failures=((DegradeReason.NOT_FOUND, 3),),
                        budgets=(RateLimitBudget(resource="core", limit=5000, remaining=120, reset_at=1700000000.0),),
                    )
                },
            ),
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(scan, destination=str(output_file), profile=ExportProfile.FULL)

        completeness = json.loads(output_file.read_text(encoding="utf-8"))["metadata"]["data_completeness"]

        assert completeness["sources"] == [
            {"step": "repositories", "status": "partial", "failures": [{"reason": "not_found", "count": 3}]}
        ]
        assert completeness["api_budgets"] == [
            {"resource": "core", "limit": 5000, "remaining": 120, "reset_at": 1700000000.0, "needed": None}
        ]

    def test_project_fields_match_input_data(self, output_file, sample_project_metrics, settings):
        """Test project section matches input data.

        AAA Pattern:
        - Arrange: Set up renderer with known project data
        - Act: Render export and extract project section
        - Assert: Verify project fields match input
        """
        # Arrange
        renderer = JsonExportRenderer(settings)
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)

        # Act
        data = json.loads(output_file.read_text(encoding="utf-8"))
        project = data["project"]

        # Assert
        assert project["name"] == "test-project"
        assert project["path"] == "/path/to/test-project"
        assert project["registry"] == "npm"

    def test_summary_calculates_correct_statistics(self, output_file, sample_project_metrics, settings):
        """Test summary section calculates correct statistics from package data.

        AAA Pattern:
        - Arrange: Set up renderer with known package data
        - Act: Render export and extract summary
        - Assert: Verify calculated statistics
        """
        # Arrange
        renderer = JsonExportRenderer(settings)
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)

        # Act
        data = json.loads(output_file.read_text(encoding="utf-8"))
        summary = data["summary"]

        # Assert
        assert summary["total_packages"] == 1
        assert summary["production_packages"] == 1
        assert summary["development_packages"] == 0
        assert summary["packages_with_cves"] == 1
        assert summary["total_cves"] == 1
        assert summary["packages_outdated"] == 1

    @pytest.mark.parametrize(
        "field_path,expected_type,expected_value",
        [
            ("severity", str, "HIGH"),
            ("source", str, "GHSA"),
        ],
    )
    def test_enum_fields_serialized_as_strings(
        self, output_file, sample_project_metrics, settings, field_path, expected_type, expected_value
    ):
        """Test enum fields are serialized as string values, not objects.

        AAA Pattern:
        - Arrange: Set up renderer and render export
        - Act: Extract CVE data from exported JSON
        - Assert: Verify enum fields are strings with correct values
        """
        # Arrange
        renderer = JsonExportRenderer(settings)
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)

        # Act
        data = json.loads(output_file.read_text(encoding="utf-8"))
        cve = data["production_packages"][0]["cve"][0]

        # Assert
        assert isinstance(cve[field_path], expected_type)
        assert cve[field_path] == expected_value

    def test_project_name_placeholder_replaced_in_destination(self, tmp_path, sample_project_metrics, settings):
        """Test {project_name} placeholder is replaced with actual project name.

        AAA Pattern:
        - Arrange: Set up renderer with placeholder in destination path
        - Act: Render export
        - Assert: Verify file created with actual project name
        """
        # Arrange
        renderer = JsonExportRenderer(settings)
        output_template = tmp_path / "export_{project_name}.json"

        # Act
        renderer.render(sample_project_metrics, destination=str(output_template), profile=ExportProfile.FULL)

        # Assert
        expected_file = tmp_path / "export_test-project.json"
        assert expected_file.exists()

    def test_raises_exception_when_destination_directory_not_exists(self, sample_project_metrics, settings):
        """Test raises DestinationDoesntExist for invalid directory.

        AAA Pattern:
        - Arrange: Set up renderer with nonexistent destination
        - Act & Assert: Verify exception is raised
        """
        # Arrange
        renderer = JsonExportRenderer(settings)

        # Act & Assert
        with pytest.raises(DestinationDoesntExist):
            renderer.render(
                sample_project_metrics, destination="/nonexistent/dir/export.json", profile=ExportProfile.FULL
            )

    def test_unicode_characters_handled_correctly(self, output_file, settings):
        """Test JSON export handles Unicode characters correctly.

        AAA Pattern:
        - Arrange: Create metrics with Unicode project name
        - Act: Render export and parse JSON
        - Assert: Verify Unicode preserved correctly
        """
        # Arrange
        metrics = ScanResult(
            project_name="tëst-ünïcødé",
            project_path="/path/to/project",
            packages_registry="NPM",
            production_packages=[],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)

        # Act
        renderer.render(metrics, destination=str(output_file), profile=ExportProfile.FULL)
        data = json.loads(output_file.read_text(encoding="utf-8"))

        # Assert
        assert data["project"]["name"] == "tëst-ünïcødé"

    def test_exported_json_contains_complete_cve_data(self, output_file, sample_project_metrics, settings):
        """Test complete export includes CVE data in packages.

        AAA Pattern:
        - Arrange: Set up renderer with package containing CVE
        - Act: Render export and extract package data
        - Assert: Verify CVE data is present and complete
        """
        # Arrange
        renderer = JsonExportRenderer(settings)

        # Act
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)
        data = json.loads(output_file.read_text(encoding="utf-8"))

        # Assert
        pkg = data["production_packages"][0]
        assert len(pkg["cve"]) == 1
        assert pkg["cve"][0]["severity"] == "HIGH"
        assert pkg["cve"][0]["source"] == "GHSA"
        assert pkg["cve"][0]["id"] == "GHSA-test-1234"

    def test_exported_json_conforms_to_schema(self, output_file, sample_project_metrics, settings):
        """Test exported JSON validates against the schema from registry.

        AAA Pattern:
        - Arrange: Set up renderer and render export
        - Act: Load schema and validate exported data
        - Assert: Validation passes without raising exception
        """
        # Arrange
        renderer = JsonExportRenderer(settings)
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)

        # Act
        exported_data = json.loads(output_file.read_text(encoding="utf-8"))
        latest_schema = json_schema_registry.load_schema(json_schema_registry.get_latest_version())

        # Assert - validate() raises exception if invalid
        validate(instance=exported_data, schema=latest_schema)

    def test_explicit_schema_version_1_5_produces_v1_5_output(self, output_file, sample_project_metrics, settings):
        """Test that requesting schema v1.5 produces output with schema_version 1.5.

        AAA Pattern:
        - Arrange: Set up renderer
        - Act: Render with schema_version="1.5"
        - Assert: Metadata reflects v1.5 and output conforms to v1.5 schema
        """
        # Arrange
        renderer = JsonExportRenderer(settings)

        # Act
        renderer.render(
            sample_project_metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL
        )

        # Assert
        data = json.loads(output_file.read_text(encoding="utf-8"))
        assert data["metadata"]["schema_version"] == "1.5"
        assert "transitive_packages" in data
        v1_5_schema = json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5)
        validate(instance=data, schema=v1_5_schema)

    def test_no_schema_version_defaults_to_latest(self, output_file, sample_project_metrics, settings):
        """Test that omitting schema_version uses the latest version.

        AAA Pattern:
        - Arrange: Set up renderer
        - Act: Render without schema_version argument
        - Assert: Output uses the latest schema version
        """
        # Arrange
        renderer = JsonExportRenderer(settings)

        # Act
        renderer.render(sample_project_metrics, destination=str(output_file), profile=ExportProfile.FULL)

        # Assert
        data = json.loads(output_file.read_text(encoding="utf-8"))
        assert data["metadata"]["schema_version"] == json_schema_registry.get_latest_version().value
