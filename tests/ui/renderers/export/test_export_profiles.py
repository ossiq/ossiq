"""Tests for the standard and full export profiles."""

import json

import pytest
from jsonschema import ValidationError, validate

from ossiq.domain.common import (
    ExportProfile,
)
from ossiq.ui.renderers.export.json_schema_registry import json_schema_registry
from ossiq.ui.renderers.export.models.direct import PackageMetrics
from ossiq.ui.renderers.export.models.document import ExportData
from ossiq.ui.renderers.export.models.fields import CVEInfo
from ossiq.ui.renderers.export.models.metadata import DataCompletenessExport
from ossiq.ui.renderers.export.models.profile import full_only_fields
from ossiq.ui.renderers.export.models.transitive import TransitivePackageMetrics
from ossiq.ui.renderers.export.models.tree import CONSTRAINT_TYPE_MAP
from tests.ui.renderers.export.helpers import render_profile


class TestExportProfiles:
    """D3: `ossiq export` emits the standard profile; `--full` keeps today's document."""

    def test_default_is_standard_and_validates_against_its_own_schema(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file)

        assert data["metadata"]["profile"] == "standard"
        validate(
            instance=data,
            schema=json_schema_registry.load_schema(json_schema_registry.get_latest_version(), ExportProfile.STANDARD),
        )

    def test_full_validates_against_the_full_schema_and_not_the_standard_one(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file, ExportProfile.FULL)

        assert data["metadata"]["profile"] == "full"
        latest = json_schema_registry.get_latest_version()
        validate(instance=data, schema=json_schema_registry.load_schema(latest, ExportProfile.FULL))
        with pytest.raises(ValidationError):
            validate(instance=data, schema=json_schema_registry.load_schema(latest, ExportProfile.STANDARD))

    def test_standard_carries_no_full_only_field(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file)

        assert not data.keys() & full_only_fields(ExportData)
        assert not data["metadata"]["data_completeness"].keys() & full_only_fields(DataCompletenessExport)
        for entry in data["production_packages"]:
            assert not entry.keys() & full_only_fields(PackageMetrics)
        for entry in data["transitive_packages"]:
            assert not entry.keys() & full_only_fields(TransitivePackageMetrics)
        for entry in data["production_packages"] + data["transitive_packages"]:
            for cve in entry.get("cve", []):
                assert not cve.keys() & full_only_fields(CVEInfo)

    def test_standard_keeps_every_direct_dependency(self, settings, profile_scan, output_file):
        """B7: an omitted entry can't be told apart from one that was never analysed."""
        data = render_profile(settings, profile_scan, output_file)

        assert [entry["package_name"] for entry in data["production_packages"]] == ["vulnerable", "quiet"]

    def test_standard_keeps_only_the_transitives_that_need_attention(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file)

        assert [entry["package_name"] for entry in data["transitive_packages"]] == ["risky-dep"]
        assert data["summary"]["transitive_packages"] == 5

    def test_full_keeps_every_transitive_and_the_tree(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file, ExportProfile.FULL)

        assert len(data["transitive_packages"]) == data["summary"]["transitive_packages"] == 5
        assert {root["package_name"] for root in data["dependency_tree"]} == {"vulnerable", "quiet"}
        assert data["constraint_type_map"] == CONSTRAINT_TYPE_MAP

    def test_standard_emits_required_fields_even_when_null(self, settings, profile_scan, output_file):
        profile_scan.production_packages[1].latest_version = None

        (_, quiet) = render_profile(settings, profile_scan, output_file)["production_packages"]

        assert quiet["latest_version"] is None
        assert quiet["cve"] == []
        assert "recommended_version" not in quiet

    def test_standard_is_a_fraction_of_full(self, settings, profile_scan, tmp_path):
        standard = render_profile(settings, profile_scan, tmp_path / "standard.json")
        full = render_profile(settings, profile_scan, tmp_path / "full.json", ExportProfile.FULL)

        standard_bytes = len(json.dumps(standard, separators=(",", ":")))
        full_bytes = len(json.dumps(full, separators=(",", ":")))
        assert standard_bytes <= 0.4 * full_bytes, (standard_bytes, full_bytes)

    def test_standard_field_sets_are_a_deliberate_choice(self):
        """Guards against the payload creeping back: a new field fails here until someone decides
        whether an agent needs it (leave it) or only dashboards and archives do (tag it FULL_ONLY)."""

        def standard_fields(model) -> set[str]:
            return set(model.model_fields) - full_only_fields(model)

        assert standard_fields(CVEInfo) == {
            "id",
            "cve_ids",
            "severity",
            "summary",
            "epss",
            "fix_age_days",
            "link",
            "affected_ranges",
            "fixed_in",
        }
        shared = {
            "package_name",
            "installed_version",
            # A fix the cutoff refuses is the one thing the user can act on for a stuck CVE.
            "cutoff_held_fix",
            "held",
            # For a private package no CVEs means "not checked", which an agent has to be able to tell.
            "is_private",
            "latest_version",
            "time_lag_days",
            "releases_lag",
            "cve",
            "latest_in_range",
            "latest_in_major",
            "latest_compatible_major",
            "latest_preserving_module_system",
            "recommended_version",
            "rejected_candidates",
            "next_action",
            "module_system",
            "recommended_module_system",
            "module_system_note",
            "engine_requirement",
            "engine_compatible",
            "is_prerelease",
            "is_yanked",
            "is_deprecated",
            "is_package_unpublished",
            "epss",
            "runs_code_at_install",
            "install_execution_reason",
            "maintenance_risk",
            "maintenance_state",
            "deprecation_signals",
            "deprecation_successor",
            "archived",
            "dependency_health_action",
            "unresolved_peers",
            # An agent weighing an add or an update acts on a retired package, and the note usually
            # names what replaces it, so neither is dashboard-only.
            "registry_status",
            "deprecation_message",
            # Why the installed release breaks the user's own supply-chain policy is the one provenance
            # fact an agent acts on; the tier itself is dashboard detail (FULL_ONLY).
            "policy_violations",
        }
        assert standard_fields(PackageMetrics) == shared | {
            "dependency_name",
            "is_optional_dependency",
            "version_constraint_declared",
            "constraint_type",
            # An agent reading OVERRIDE has to tell the user's rule, which holds an update, from the one
            # OSS IQ wrote and moves itself.
            "constraint_ossiq_authored",
            "extras",
            "breaking_change",
            "recommended_from_rung",
            "requires_constraint_widening",
            "update_transitive_impacts",
            "strategy",
        }
        assert standard_fields(TransitivePackageMetrics) == shared | {"required_by"}

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_cve_carries_its_ranges_and_fixes(self, settings, profile_scan, output_file, profile):
        data = render_profile(settings, profile_scan, output_file, profile)

        (cve,) = data["production_packages"][0]["cve"]
        assert cve["affected_ranges"] == ["<1.0.1"]
        assert cve["fixed_in"] == ["1.0.1"]
        assert ("affected_versions" in cve) is (profile == ExportProfile.FULL)

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_transitive_carries_its_recommendation_and_direct_roots(self, settings, profile_scan, output_file, profile):
        data = render_profile(settings, profile_scan, output_file, profile)

        risky = next(entry for entry in data["transitive_packages"] if entry["package_name"] == "risky-dep")
        assert risky["recommended_version"] == "1.0.1"
        assert risky["required_by"] == ["vulnerable"]

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_scan_level_facts_reach_both_profiles(self, settings, profile_scan, output_file, profile):
        data = render_profile(settings, profile_scan, output_file, profile)

        assert data["ignored_packages"] == [
            {"name": "private-lib", "spec": "git+https://example.com/private-lib.git", "reason": "git source"}
        ]
        assert data["upgrade_paths"][0]["suggested_constraint"] == "^2.0.0"
        assert data["manifest_lock_divergent"] == ["quiet"]
        assert data["runtime_context"]["engine_context_source"] == "provided"
        assert data["runtime_context"]["runtime_mismatch"] == {
            "engine": "node",
            "pinned": "22.12.0",
            "pin_file": ".nvmrc",
            "runtime": "20.11.0",
            "runtime_source": "provided",
        }

    def test_dependency_name_is_null_unless_aliased(self, settings, profile_scan, output_file):
        profile_scan.production_packages[0].dependency_name = "vulnerable-alias"

        vulnerable, quiet = render_profile(settings, profile_scan, output_file, ExportProfile.FULL)[
            "production_packages"
        ]

        assert vulnerable["dependency_name"] == "vulnerable-alias"
        assert quiet["dependency_name"] is None
