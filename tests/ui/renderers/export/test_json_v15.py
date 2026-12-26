"""Tests for the schema 1.5 fields of the JSON export."""

import dataclasses
import json

import pytest
from jsonschema import validate

from ossiq.domain.common import ConstraintType, ExportJsonSchemaVersion, ExportProfile, ProjectPackagesRegistry
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.domain.packages_manager import PackageManagerCli
from ossiq.domain.project import ConstraintSource
from ossiq.domain.runtime import EngineContext, EngineContextSource, ModuleSystem
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.version import VersionsDifference
from ossiq.risk.stability import EngagementBucket, EngagementSeries
from ossiq.risk.triage import ACTION_REFACTOR, TriageResult
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.service.project.stability import RepositoryStability
from ossiq.strategy.motive import UpdateMotive
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.strategy.targeting import StrategySelection
from ossiq.ui.renderers.export.json import JsonExportRenderer
from ossiq.ui.renderers.export.json_schema_registry import json_schema_registry


@pytest.fixture
def epss_scored_record():
    """ScanRecord with epss and install-execution fields populated, for v1.5 export tests."""
    return ScanRecord(
        package_name="risky-lib",
        dependency_name="risky-lib",
        is_optional_dependency=False,
        installed_version="0.1.0",
        latest_version="0.2.0",
        versions_diff_index=VersionsDifference(
            version1="0.1.0", version2="0.2.0", diff_index=1, diff_name="DIFF_MINOR"
        ),
        time_lag_days=5,
        releases_lag=1,
        cve=[],
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
        epss=0.123456789,
        runs_code_at_install=True,
        install_execution_reason="npm lifecycle: postinstall",
    )


class TestJsonExportRendererV15:
    """Test suite for v1.5 JSON export: epss and install-execution fields."""

    def test_v1_5_output_validates_against_v1_5_schema(self, output_file, settings, epss_scored_record):
        """v1.5 output with EPSS data must pass jsonschema validation against the v1.5 schema."""
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[epss_scored_record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        schema = json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5)
        validate(instance=data, schema=schema)

    def test_v1_5_emits_epss_and_install_execution_fields(self, output_file, settings, epss_scored_record):
        """A scored record emits epss rounded to 4 decimals plus the install-execution fields."""
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[epss_scored_record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert pkg["epss"] == 0.1235
        assert pkg["runs_code_at_install"] is True
        assert pkg["install_execution_reason"] == "npm lifecycle: postinstall"

    def test_v1_5_null_epss_omits_key_on_transitive_but_null_on_package(
        self, output_file, settings, sample_project_metrics_record
    ):
        """epss=None serializes to null on PackageMetrics but is dropped entirely on TransitivePackageMetrics."""
        transitive = ScanRecord(
            package_name="dep",
            dependency_name=None,
            is_optional_dependency=False,
            installed_version="1.0.0",
            latest_version="1.0.0",
            versions_diff_index=VersionsDifference(
                version1="1.0.0", version2="1.0.0", diff_index=0, diff_name="LATEST"
            ),
            time_lag_days=0,
            releases_lag=0,
            cve=[],
            dependency_path=["react"],
            constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
            epss=None,
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[sample_project_metrics_record],
            optional_packages=[],
            transitive_packages=[transitive],
            engine_context=EngineContext({"node": ">=18.0.0"}, EngineContextSource.DECLARED),
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert "epss" in pkg
        assert pkg["epss"] is None

        entry = data["transitive_packages"][0]
        assert "epss" not in entry

    def test_v1_5_transitive_with_unknown_lag_validates(self, output_file, settings, sample_project_metrics_record):
        """The compact serializer drops null lag fields, so the schema must not require them.

        Regression: a transitive whose latest version is invisible (unpublished, or hidden by
        --cutoff-date) produced an entry that failed validation against its own schema.
        """
        transitive = ScanRecord(
            package_name="stale-dep",
            dependency_name=None,
            is_optional_dependency=False,
            installed_version="15001.1.0-dev-harmony",
            latest_version=None,
            versions_diff_index=VersionsDifference(
                version1="15001.1.0-dev-harmony", version2="15001.1.0-dev-harmony", diff_index=0, diff_name="LATEST"
            ),
            time_lag_days=None,
            releases_lag=None,
            cve=[],
            dependency_path=["react"],
            constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[sample_project_metrics_record],
            optional_packages=[],
            transitive_packages=[transitive],
            engine_context=EngineContext({"node": ">=18.0.0"}, EngineContextSource.DECLARED),
        )
        JsonExportRenderer(settings).render(
            metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL
        )

        data = json.loads(output_file.read_text(encoding="utf-8"))
        entry = data["transitive_packages"][0]
        assert "time_lag_days" not in entry
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_ladder_fields_and_validates(self, output_file, settings, sample_project_metrics_record):
        """latest_in_range/latest_in_major/recommended_from_rung round-trip and validate."""

        from ossiq.domain.strategy import RecommendationRung

        record = dataclasses.replace(
            sample_project_metrics_record,
            compatibility=CompatibilityFacts(latest_in_range="17.0.2", latest_in_major="17.9.0"),
            recommended_version="17.9.0",
            recommended_from_rung=RecommendationRung.IN_MAJOR,
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert pkg["latest_in_range"] == "17.0.2"
        assert pkg["latest_in_major"] == "17.9.0"
        assert pkg["recommended_from_rung"] == "in_major"  # plain string, not an enum repr
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_next_action_and_widening_flag(self, output_file, settings, sample_project_metrics_record):
        """next_action and requires_constraint_widening come from the pipeline, not from each
        surface re-deriving them. The HTML report used to compute its own and disagreed."""

        from ossiq.domain.strategy import RecommendationRung
        from ossiq.service.project.next_action import next_action_label

        record = dataclasses.replace(
            sample_project_metrics_record,
            compatibility=CompatibilityFacts(latest_in_range="17.0.2", latest_in_major="17.9.0"),
            recommended_version="17.9.0",
            recommended_from_rung=RecommendationRung.IN_MAJOR,
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert pkg["next_action"] == next_action_label(record)
        assert pkg["requires_constraint_widening"] is True
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_widening_pick_is_not_reported_as_an_ordinary_update(
        self, output_file, settings, sample_project_metrics_record
    ):
        """The cross-surface regression: a recommendation only reachable by widening must not read
        as "Update Immediately" anywhere. The CLI has always said "Constrained. Check newer
        version" for these; the exported label is now the same one it renders."""

        from ossiq.domain.strategy import RecommendationRung
        from ossiq.domain.version import VersionsDifference

        record = dataclasses.replace(
            sample_project_metrics_record,
            latest_version="17.9.0",
            versions_diff_index=VersionsDifference(
                version1="17.0.2", version2="17.9.0", diff_index=4, diff_name="DIFF_MINOR"
            ),
            compatibility=CompatibilityFacts(latest_in_range="17.0.2", latest_in_major="17.9.0"),
            version_constraint="~17.0.2",
            version_constraint_declared="~17.0.2",
            recommended_version="17.9.0",
            recommended_from_rung=RecommendationRung.IN_MAJOR,
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        pkg = json.loads(output_file.read_text(encoding="utf-8"))["production_packages"][0]
        assert pkg["next_action"] == "Constrained. Check newer version"
        assert pkg["requires_constraint_widening"] is True

    def test_v1_5_in_range_pick_does_not_require_widening(self, output_file, settings, sample_project_metrics_record):

        from ossiq.domain.strategy import RecommendationRung

        record = dataclasses.replace(
            sample_project_metrics_record,
            recommended_version="18.2.0",
            recommended_from_rung=RecommendationRung.SOLVER,
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        pkg = json.loads(output_file.read_text(encoding="utf-8"))["production_packages"][0]
        assert pkg["requires_constraint_widening"] is False

    def test_v1_5_emits_dependency_health_action_and_validates(
        self, output_file, settings, sample_project_metrics_record
    ):

        record = dataclasses.replace(
            sample_project_metrics_record,
            triage=TriageResult(ACTION_REFACTOR, "No exploit pressure, but ...", None, 0, False),
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        JsonExportRenderer(settings).render(
            metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL
        )

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert pkg["dependency_health_action"] == "refactor"
        assert "triage_action" not in pkg
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_module_system_fields_and_validates(self, output_file, settings, sample_project_metrics_record):
        """latest_compatible_major/module_system/recommended_module_system/breaking_change
        round-trip on PackageMetrics and validate against the v1.5 schema."""

        record = dataclasses.replace(
            sample_project_metrics_record,
            compatibility=CompatibilityFacts(
                latest_compatible_major="6.0.0",
                latest_preserving_module_system="4.1.2",
                module_system=ModuleSystem.CJS,
                module_system_note="ESM-only: won't load via require() on Node 18.20.8",
                recommended_module_system=ModuleSystem.ESM_ONLY,
                breaking_change="ESM-only from 5.0.0",
            ),
            recommended_version="5.0.0",
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert pkg["latest_compatible_major"] == "6.0.0"
        assert pkg["latest_preserving_module_system"] == "4.1.2"
        assert pkg["module_system_note"] == "ESM-only: won't load via require() on Node 18.20.8"
        assert pkg["module_system"] == "cjs"  # plain string, not an enum repr
        assert pkg["recommended_module_system"] == "esm-only"
        assert pkg["breaking_change"] == "ESM-only from 5.0.0"
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_module_system_fields_on_transitive_and_validates(
        self, output_file, settings, sample_project_metrics_record
    ):
        """latest_compatible_major/module_system/recommended_module_system round-trip on
        TransitivePackageMetrics too - no breaking_change field there (no recommended_version)."""
        transitive = ScanRecord(
            package_name="chalk",
            dependency_name=None,
            is_optional_dependency=False,
            installed_version="4.1.2",
            latest_version="4.1.2",
            versions_diff_index=VersionsDifference(
                version1="4.1.2", version2="4.1.2", diff_index=0, diff_name="LATEST"
            ),
            time_lag_days=0,
            releases_lag=0,
            cve=[],
            constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
            compatibility=CompatibilityFacts(
                latest_compatible_major="4.1.2",
                module_system=ModuleSystem.CJS,
                recommended_module_system=ModuleSystem.CJS,
            ),
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[sample_project_metrics_record],
            optional_packages=[],
            transitive_packages=[transitive],
            engine_context=EngineContext({"node": ">=18.0.0"}, EngineContextSource.DECLARED),
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        entry = data["transitive_packages"][0]
        assert entry["latest_compatible_major"] == "4.1.2"
        assert entry["module_system"] == "cjs"
        assert entry["recommended_module_system"] == "cjs"
        assert "breaking_change" not in entry
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_the_nested_strategy_object_and_validates(
        self, output_file, settings, sample_project_metrics_record
    ):
        """The selector's verdict is one nested object built by StrategySelectionExport.from_domain,
        not four flattened fields each guarding on `if record.strategy_selection` at the call site."""

        record = dataclasses.replace(
            sample_project_metrics_record,
            recommended_version="1.2.0",
            strategy_selection=StrategySelection(
                strategy=UpdateStrategy.STANDARD,
                target_version="1.2.0",
                rung=RecommendationRung.IN_MAJOR,
                motives=frozenset({UpdateMotive.DRIFT}),
                requires_widening=True,
                withheld_reason=None,
                available_at=None,
                escalation="nothing in reach",
            ),
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        assert data["production_packages"][0]["strategy"] == {
            "motives": ["drift"],
            "withheld_reason": None,
            "requires_widening": True,
            "escalation": "nothing in reach",
        }
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_strategy_is_null_when_the_selector_never_ran(
        self, output_file, settings, sample_project_metrics_record
    ):
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[sample_project_metrics_record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        assert data["production_packages"][0]["strategy"] is None
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_engine_fields_and_validates(self, output_file, settings, sample_project_metrics_record):
        """engine_requirement/engine_compatible round-trip on PackageMetrics, and the runtime the
        scan checked them against is stated once at the top rather than on every record."""

        record = dataclasses.replace(
            sample_project_metrics_record,
            recommended_version="1.2.0",
            compatibility=CompatibilityFacts(engine_requirement={"node": ">=22.0.0"}, engine_compatible=False),
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
            engine_context=EngineContext({"node": "20.11.0"}, EngineContextSource.DETECTED),
            package_manager=PackageManagerCli.NPM,
            package_manager_version="10.2.4",
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert pkg["engine_requirement"] == {"node": ">=22.0.0"}
        assert pkg["engine_compatible"] is False
        # Provenance is one fact about the scan; it used to be denormalized onto every record and
        # the copies drifted within a single run.
        assert "engine_context_source" not in pkg
        assert data["runtime_context"] == {
            "engine_versions": {"node": "20.11.0"},
            "engine_context_source": "detected",  # plain string, not an enum repr
            "npm_cli_version": "10.2.4",
            "project_declares_esm": False,
            "runtime_mismatch": None,
        }
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_engine_fields_on_transitive_and_validates(
        self, output_file, settings, sample_project_metrics_record
    ):
        """engine_requirement/engine_compatible round-trip on TransitivePackageMetrics too - engine
        compatibility is meaningful for transitives independent of what's recommended for their
        parent."""
        transitive = ScanRecord(
            package_name="chalk",
            dependency_name=None,
            is_optional_dependency=False,
            installed_version="4.1.2",
            latest_version="4.1.2",
            versions_diff_index=VersionsDifference(
                version1="4.1.2", version2="4.1.2", diff_index=0, diff_name="LATEST"
            ),
            time_lag_days=0,
            releases_lag=0,
            cve=[],
            constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
            compatibility=CompatibilityFacts(engine_requirement={"node": ">=22.0.0"}, engine_compatible=True),
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[sample_project_metrics_record],
            optional_packages=[],
            transitive_packages=[transitive],
            engine_context=EngineContext({"node": ">=18.0.0"}, EngineContextSource.DECLARED),
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        entry = data["transitive_packages"][0]
        assert entry["engine_requirement"] == {"node": ">=22.0.0"}
        assert entry["engine_compatible"] is True
        assert "engine_context_source" not in entry
        assert data["runtime_context"]["engine_context_source"] == "declared"
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_declared_constraint_distinct_from_effective_and_validates(
        self, output_file, settings, sample_project_metrics_record
    ):
        """version_constraint_declared round-trips and stays distinct from version_constraint,
        the last-writer-wins accumulator a competing transitive/peer parent can clobber."""

        record = dataclasses.replace(
            sample_project_metrics_record,
            version_constraint="^1.2.0",
            version_constraint_declared="~1.0.0",
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert pkg["version_constraint"] == "^1.2.0"
        assert pkg["version_constraint_declared"] == "~1.0.0"
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_emits_rejected_candidates_and_validates(self, output_file, settings, sample_project_metrics_record):
        """rejected_candidates round-trips on both PackageMetrics and TransitivePackageMetrics."""

        from ossiq.domain.holds import RejectedCandidate

        record = dataclasses.replace(
            sample_project_metrics_record,
            rejected_candidates=[RejectedCandidate(version="18.2.0", reason="dep-x requires >=2.0.0")],
        )
        transitive = ScanRecord(
            package_name="dep-y",
            dependency_name=None,
            is_optional_dependency=False,
            installed_version="1.0.0",
            latest_version="1.0.0",
            versions_diff_index=VersionsDifference(
                version1="1.0.0", version2="1.0.0", diff_index=0, diff_name="LATEST"
            ),
            time_lag_days=0,
            releases_lag=0,
            cve=[],
            constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
            rejected_candidates=[RejectedCandidate(version="2.0.0", reason="dep-z needs >=3.0.0, held at 1.0.0")],
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
            transitive_packages=[transitive],
            engine_context=EngineContext({"node": ">=18.0.0"}, EngineContextSource.DECLARED),
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        pkg = data["production_packages"][0]
        assert pkg["rejected_candidates"] == [{"version": "18.2.0", "reason": "dep-x requires >=2.0.0"}]
        trans_entry = data["transitive_packages"][0]
        assert trans_entry["rejected_candidates"] == [
            {"version": "2.0.0", "reason": "dep-z needs >=3.0.0, held at 1.0.0"}
        ]
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_v1_5_transitive_ladder_fields_omitted_when_null(
        self, output_file, settings, sample_project_metrics_record
    ):
        """Undeterminable ladder rungs are dropped on TransitivePackageMetrics by _compact,
        distinguishing "not analysed" from PackageMetrics' explicit null."""
        transitive = ScanRecord(
            package_name="dep",
            dependency_name=None,
            is_optional_dependency=False,
            installed_version="1.0.0",
            latest_version=None,
            versions_diff_index=VersionsDifference(
                version1="1.0.0", version2="1.0.0", diff_index=0, diff_name="LATEST"
            ),
            time_lag_days=None,
            releases_lag=None,
            cve=[],
            dependency_path=["react"],
            constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
        )
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[sample_project_metrics_record],
            optional_packages=[],
            transitive_packages=[transitive],
            engine_context=EngineContext({"node": ">=18.0.0"}, EngineContextSource.DECLARED),
        )
        renderer = JsonExportRenderer(settings)
        renderer.render(metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL)

        data = json.loads(output_file.read_text(encoding="utf-8"))
        entry = data["transitive_packages"][0]
        assert "latest_in_range" not in entry
        assert "latest_in_major" not in entry
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))


@pytest.fixture
def engagement_record():
    """ScanRecord carrying a two-bucket engagement sample, for the raw-bucket export."""
    buckets = [
        EngagementBucket(index=0, issues_opened=4, issues_closed=3, prs_opened=2, prs_closed=2),
        EngagementBucket(index=1, issues_opened=1, issues_closed=0, prs_opened=1, prs_closed=0),
    ]
    return ScanRecord(
        package_name="flowing-lib",
        dependency_name="flowing-lib",
        is_optional_dependency=False,
        installed_version="1.0.0",
        latest_version="1.0.0",
        versions_diff_index=VersionsDifference(version1="1.0.0", version2="1.0.0", diff_index=0, diff_name="LATEST"),
        time_lag_days=0,
        releases_lag=0,
        cve=[],
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
        stability=RepositoryStability(
            flow_trend="declining",
            engagement=EngagementSeries(buckets, "declining"),
        ),
    )


class TestJsonExportRendererEngagementBuckets:
    """The raw engagement buckets the calibration path re-fits offline."""

    def export(self, output_file, settings, record):
        metrics = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        JsonExportRenderer(settings).render(
            metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL
        )
        return json.loads(output_file.read_text(encoding="utf-8"))

    def test_buckets_exported_as_fixed_order_rows(self, output_file, settings, engagement_record):
        """Oldest bucket first, one [issues_opened, issues_closed, prs_opened, prs_closed] row each."""
        data = self.export(output_file, settings, engagement_record)

        assert data["production_packages"][0]["engagement_buckets"] == [[4, 3, 2, 2], [1, 0, 1, 0]]

    def test_buckets_validate_against_v1_5_schema(self, output_file, settings, engagement_record):
        data = self.export(output_file, settings, engagement_record)

        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5))

    def test_buckets_null_without_activity_sample(self, output_file, settings, sample_project_metrics_record):
        """Unmeasured is null, never an empty bucket list that would read as zero flow."""
        data = self.export(output_file, settings, sample_project_metrics_record)

        assert data["production_packages"][0]["engagement_buckets"] is None


def test_compatibility_cluster_stays_flat_on_the_wire(output_file, settings, sample_project_metrics_record):
    """The domain nests these eight fields in CompatibilityFacts; the published contract does not.

    Only one of the two shapes has consumers outside this repo, so nesting the record was allowed
    to change the model but must not change the JSON. Guards against a future "tidy-up" quietly
    reshaping the export to match the domain.
    """

    record = dataclasses.replace(
        sample_project_metrics_record,
        recommended_version="5.0.0",
        compatibility=CompatibilityFacts(
            latest_in_range="4.1.2",
            latest_in_major="4.9.0",
            latest_compatible_major="4.1.2",
            module_system=ModuleSystem.CJS,
            recommended_module_system=ModuleSystem.ESM_ONLY,
            breaking_change="ESM-only from 5.0.0",
            engine_requirement={"node": ">=22.0.0"},
            engine_compatible=False,
        ),
    )
    metrics = ScanResult(
        project_name="test-project",
        project_path="/path/to/test-project",
        packages_registry=ProjectPackagesRegistry.NPM.value,
        production_packages=[record],
        optional_packages=[],
    )
    JsonExportRenderer(settings).render(
        metrics, destination=str(output_file), schema_version="1.5", profile=ExportProfile.FULL
    )

    pkg = json.loads(output_file.read_text(encoding="utf-8"))["production_packages"][0]

    assert "compatibility" not in pkg
    assert pkg["latest_in_range"] == "4.1.2"
    assert pkg["latest_in_major"] == "4.9.0"
    assert pkg["latest_compatible_major"] == "4.1.2"
    assert pkg["module_system"] == "cjs"
    assert pkg["recommended_module_system"] == "esm-only"
    assert pkg["breaking_change"] == "ESM-only from 5.0.0"
    assert pkg["engine_requirement"] == {"node": ">=22.0.0"}
    assert pkg["engine_compatible"] is False
