"""Tests for what each schema version adds and leaves out."""

import dataclasses
import json
from datetime import UTC, datetime

import pytest
from jsonschema import validate

from ossiq.domain.common import (
    ConstraintType,
    ExportJsonSchemaVersion,
    ExportProfile,
    ProjectPackagesRegistry,
    RegistryStatus,
)
from ossiq.domain.diagnostics import (
    DegradeReason,
)
from ossiq.domain.holds import CutoffHeldFix
from ossiq.domain.packages_manager import PackageManagerCli
from ossiq.domain.project import ConstraintSource, UnresolvedPeer
from ossiq.domain.provenance import ProvenanceFacts, SourceLevel, TrustTier
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.update_plan import ImpactKind, PeerRepair, TransitiveImpact
from ossiq.domain.version import VersionsDifference
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.strategy.motive import UpdateMotive
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.strategy.targeting import StrategySelection
from ossiq.ui.renderers.export.json import JsonExportRenderer
from ossiq.ui.renderers.export.json_schema_registry import json_schema_registry
from ossiq.ui.renderers.export.models.build import build_export_data
from ossiq.ui.renderers.export.models.metadata import failures_for_export
from tests.ui.renderers.export.helpers import render_profile


@pytest.fixture
def peer_scan(profile_scan: ScanResult) -> ScanResult:
    """profile_scan plus the frontend/ case: a package whose optional peer is installed out of its reach,
    a transitive that needs nothing else but a missing required peer, and the repair for the first."""
    quiet = profile_scan.production_packages[1]
    quiet.unresolved_peers = [
        UnresolvedPeer("@vue/server-renderer", "3.x", optional=True, installed_elsewhere=("3.5.43",))
    ]
    profile_scan.transitive_packages[1].unresolved_peers = [UnresolvedPeer("host", "^1")]
    profile_scan.peer_repairs = [
        PeerRepair(
            package="@vue/server-renderer",
            spec="~3.5.43",
            is_dev=True,
            requirers=("quiet",),
            family_moves=(
                TransitiveImpact(
                    package_name="@vue/shared",
                    current_version="3.5.42",
                    projected_version="3.5.43",
                    new_constraint="3.5.43",
                    driven_by="@vue/server-renderer",
                    has_conflict=False,
                    kind=ImpactKind.OVERRIDE_BUMP,
                ),
            ),
        )
    ]
    return profile_scan


@pytest.fixture
def widening_scan(sample_project_metrics_record: ScanRecord) -> ScanResult:
    """One direct package whose CVE fix sits past its declared range, with the selector's authorization."""
    record = dataclasses.replace(
        sample_project_metrics_record,
        recommended_version="1.2.0",
        recommended_from_rung=RecommendationRung.IN_MAJOR,
        strategy_selection=StrategySelection(
            strategy=UpdateStrategy.SECURITY,
            target_version="1.2.0",
            rung=RecommendationRung.IN_MAJOR,
            motives=frozenset({UpdateMotive.EXPLOITABLE_CVE}),
            requires_widening=True,
            withheld_reason=None,
            available_at=None,
            escalation="no version of example within its declared range resolves: exploitable_cve",
            widening_authorized=True,
        ),
    )
    return ScanResult(
        project_name="test-project",
        project_path="/path/to/test-project",
        packages_registry=ProjectPackagesRegistry.NPM.value,
        production_packages=[record],
        optional_packages=[],
    )


class TestSchemaVersion16:
    """The fields 1.6 added (peers, widening authorization, the registry verdict) are still in the latest document."""

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_a_default_document_is_the_latest_and_validates_against_its_schema(
        self, settings, peer_scan, output_file, profile
    ):
        data = render_profile(settings, peer_scan, output_file, profile)

        assert data["metadata"]["schema_version"] == "1.8"
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile))

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_unresolved_peers_reach_the_direct_entry(self, settings, peer_scan, output_file, profile):
        data = render_profile(settings, peer_scan, output_file, profile)

        quiet = next(entry for entry in data["production_packages"] if entry["package_name"] == "quiet")
        assert quiet["unresolved_peers"] == [
            {
                "package_name": "@vue/server-renderer",
                "spec": "3.x",
                "optional": True,
                "installed_elsewhere": ["3.5.43"],
            }
        ]

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_peer_repairs_reach_the_root(self, settings, peer_scan, output_file, profile):
        data = render_profile(settings, peer_scan, output_file, profile)

        assert data["peer_repairs"] == [
            {
                "package_name": "@vue/server-renderer",
                "suggested_constraint": "~3.5.43",
                "is_dev_dependency": True,
                "requirers": ["quiet"],
                "family_moves": [
                    {"package_name": "@vue/shared", "current_version": "3.5.42", "projected_version": "3.5.43"}
                ],
            }
        ]

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_the_strategy_verdict_says_when_apply_may_write_a_widening_pick(
        self, settings, widening_scan, output_file, profile
    ):
        data = render_profile(settings, widening_scan, output_file, profile)

        entry = data["production_packages"][0]
        assert entry["requires_constraint_widening"] is True
        assert entry["strategy"]["widening_authorized"] is True
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile))

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_an_escalated_widening_pick_is_labelled_an_update(self, settings, widening_scan, output_file, profile):
        """The label agrees with `plan`, which writes the pick; the widening flags still say how."""
        record = dataclasses.replace(
            widening_scan.production_packages[0],
            versions_diff_index=VersionsDifference(
                version1="1.0.0", version2="1.2.0", diff_index=4, diff_name="DIFF_MINOR"
            ),
            epss=None,
        )
        scan = dataclasses.replace(widening_scan, production_packages=[record])

        data = render_profile(settings, scan, output_file, profile)

        entry = data["production_packages"][0]
        assert entry["next_action"] == "Update Immediately"
        assert entry["requires_constraint_widening"] is True
        assert entry["strategy"]["widening_authorized"] is True
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile))

    def test_standard_keeps_a_transitive_that_only_has_an_unresolved_peer(self, settings, peer_scan, output_file):
        data = render_profile(settings, peer_scan, output_file)

        assert [entry["package_name"] for entry in data["transitive_packages"]] == ["risky-dep", "drift-0"]
        drifting = data["transitive_packages"][1]
        assert drifting["unresolved_peers"] == [
            {"package_name": "host", "spec": "^1", "optional": False, "installed_elsewhere": []}
        ]

    def test_a_package_with_every_peer_resolved_says_so_by_saying_nothing(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file)

        assert all("unresolved_peers" not in entry for entry in data["production_packages"])
        assert all("unresolved_peers" not in entry for entry in data["transitive_packages"])
        assert data["peer_repairs"] == []

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_the_registrys_verdict_and_its_note_reach_direct_and_transitive_entries(
        self, settings, profile_scan, output_file, profile
    ):
        direct = profile_scan.production_packages[0]
        direct.registry_status = RegistryStatus.DEPRECATED
        direct.deprecation_message = "use String.prototype.padStart()"
        transitive = profile_scan.transitive_packages[0]
        transitive.registry_status = RegistryStatus.ARCHIVED

        data = render_profile(settings, profile_scan, output_file, profile)

        assert data["production_packages"][0]["registry_status"] == "deprecated"
        assert data["production_packages"][0]["deprecation_message"] == "use String.prototype.padStart()"
        assert data["transitive_packages"][0]["registry_status"] == "archived"
        # Transitive entries leave a null out rather than spelling it.
        assert "deprecation_message" not in data["transitive_packages"][0]
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile))

    def test_a_registry_that_gave_no_verdict_exports_null_not_active(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file, ExportProfile.FULL)

        assert data["production_packages"][0]["registry_status"] is None

    def test_the_full_profile_lists_an_empty_unresolved_peers_on_direct_entries(
        self, settings, profile_scan, output_file
    ):
        data = render_profile(settings, profile_scan, output_file, ExportProfile.FULL)

        assert all(entry["unresolved_peers"] == [] for entry in data["production_packages"])


class TestOssiqAuthoredOverrideExport:
    """constraint_ossiq_authored tells an OVERRIDE the user holds from the one OSS IQ wrote and moves itself."""

    @pytest.fixture
    def override_scan(self, profile_scan: ScanResult) -> ScanResult:
        authored = ConstraintSource(type=ConstraintType.OVERRIDE, source_file="package.json", is_ossiq_authored=True)
        profile_scan.production_packages[0].constraint_info = authored
        profile_scan.transitive_packages[0].constraint_info = authored
        return profile_scan

    def test_a_direct_package_says_whose_override_it_is(self, settings, override_scan, output_file):
        data = render_profile(settings, override_scan, output_file)

        vulnerable, quiet = data["production_packages"]
        assert (vulnerable["constraint_type"], vulnerable["constraint_ossiq_authored"]) == ("OVERRIDE", True)
        assert quiet["constraint_ossiq_authored"] is False
        validate(
            instance=data,
            schema=json_schema_registry.load_schema(json_schema_registry.get_latest_version(), ExportProfile.STANDARD),
        )

    def test_a_transitive_package_says_it_in_the_full_profile_only(
        self, settings, override_scan, output_file, tmp_path
    ):
        full = render_profile(settings, override_scan, output_file, ExportProfile.FULL)
        standard = render_profile(settings, override_scan, tmp_path / "standard.json")

        flagged = {e["package_name"] for e in full["transitive_packages"] if e["constraint_ossiq_authored"]}
        assert flagged == {"risky-dep"}
        assert all("constraint_ossiq_authored" not in e for e in standard["transitive_packages"])
        validate(
            instance=full,
            schema=json_schema_registry.load_schema(json_schema_registry.get_latest_version(), ExportProfile.FULL),
        )

    def test_the_tree_still_reports_the_override_it_is(self, settings, override_scan, output_file):
        data = render_profile(settings, override_scan, output_file, ExportProfile.FULL)

        risky = next(i for i, e in enumerate(data["transitive_packages"]) if e["package_name"] == "risky-dep")
        (vulnerable_root,) = (root for root in data["dependency_tree"] if root["package_name"] == "vulnerable")
        (node,) = (child for child in vulnerable_root["children"] if child["ref"] == risky)
        assert data["constraint_type_map"][node["ct"]] == "OVERRIDE"

    def test_a_v1_5_document_does_not_carry_it(self, settings, override_scan, output_file):
        data = render_profile(settings, override_scan, output_file, ExportProfile.FULL, schema_version="1.5")

        assert all("constraint_ossiq_authored" not in e for e in data["production_packages"])
        assert all("constraint_ossiq_authored" not in e for e in data["transitive_packages"])


class TestSchemaVersion15StaysAsReleased:
    """`--schema-version 1.5` is a promise to consumers who pinned it: nothing from 1.6 may leak in."""

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_a_v1_5_document_carries_none_of_the_1_6_fields_and_still_validates(
        self, settings, peer_scan, output_file, profile
    ):
        data = render_profile(settings, peer_scan, output_file, profile, schema_version="1.5")

        assert data["metadata"]["schema_version"] == "1.5"
        assert "peer_repairs" not in data
        for entry in [*data["production_packages"], *data["transitive_packages"]]:
            assert "unresolved_peers" not in entry
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5, profile))

    def test_standard_v1_5_drops_the_peer_only_transitive_as_it_always_did(self, settings, peer_scan, output_file):
        data = render_profile(settings, peer_scan, output_file, schema_version="1.5")

        assert [entry["package_name"] for entry in data["transitive_packages"]] == ["risky-dep"]

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_a_v1_5_strategy_verdict_has_no_widening_authorization(self, settings, widening_scan, output_file, profile):
        data = render_profile(settings, widening_scan, output_file, profile, schema_version="1.5")

        assert "widening_authorized" not in data["production_packages"][0]["strategy"]
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5, profile))

    def test_a_v1_5_document_is_the_v1_6_one_minus_the_new_fields(self, settings, peer_scan, output_file, tmp_path):
        old = render_profile(settings, peer_scan, output_file, ExportProfile.FULL, schema_version="1.5")
        new = render_profile(settings, peer_scan, tmp_path / "new.json", ExportProfile.FULL, schema_version="1.6")

        for document in (old, new):
            document["metadata"].pop("export_timestamp")
            document["metadata"].pop("schema_version")
        new.pop("peer_repairs")
        for entry in [*new["production_packages"], *new["transitive_packages"]]:
            for added_in_1_6 in (
                "unresolved_peers",
                "registry_status",
                "deprecation_message",
                "constraint_ossiq_authored",
            ):
                entry.pop(added_in_1_6, None)
        assert old == new

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_a_v1_5_document_has_no_registry_verdict(self, settings, profile_scan, output_file, profile):
        profile_scan.production_packages[0].registry_status = RegistryStatus.DEPRECATED
        profile_scan.production_packages[0].deprecation_message = "use something else"

        data = render_profile(settings, profile_scan, output_file, profile, schema_version="1.5")

        for entry in [*data["production_packages"], *data["transitive_packages"]]:
            assert "registry_status" not in entry
            assert "deprecation_message" not in entry
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_5, profile))


class TestSchemaVersion17:
    """v1.7 names the package manager and its version in runtime_context; npm_cli_version stays, npm only."""

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    @pytest.mark.parametrize(
        ("manager", "version", "npm_cli_version"),
        [
            (PackageManagerCli.NPM, "10.2.4", "10.2.4"),
            (PackageManagerCli.PNPM, "10.18.0", None),
            (PackageManagerCli.UV, "0.9.5", None),
            (PackageManagerCli.PIP, "25.2", None),
        ],
    )
    def test_runtime_context_names_the_manager_and_validates(
        self, settings, profile_scan, output_file, profile, manager, version, npm_cli_version
    ):
        scan = dataclasses.replace(profile_scan, package_manager=manager, package_manager_version=version)

        data = render_profile(settings, scan, output_file, profile)

        context = data["runtime_context"]
        assert context["package_manager"] == manager.value  # plain string, not an enum repr
        assert context["package_manager_version"] == version
        assert context["npm_cli_version"] == npm_cli_version
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile))

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_a_manager_whose_cli_was_not_probed_has_no_version(self, settings, profile_scan, output_file, profile):
        scan = dataclasses.replace(profile_scan, package_manager=PackageManagerCli.UV, package_manager_version=None)

        data = render_profile(settings, scan, output_file, profile)

        assert data["runtime_context"]["package_manager"] == "uv"
        assert data["runtime_context"]["package_manager_version"] is None
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile))


def with_provenance(scan: ScanResult, name: str, **facts) -> ScanResult:
    """*scan* with the direct or transitive record called *name* carrying *facts*."""

    def swap(records):
        return [
            dataclasses.replace(r, provenance=ProvenanceFacts(**facts)) if r.package_name == name else r
            for r in records
        ]

    return dataclasses.replace(
        scan,
        production_packages=swap(scan.production_packages),
        transitive_packages=swap(scan.transitive_packages),
    )


def package_named(data: dict, name: str) -> dict:
    return next(p for p in [*data["production_packages"], *data["transitive_packages"]] if p["package_name"] == name)


DOWNGRADE = "trust downgrade: no provenance, but earlier releases of this major line had provenance"


class TestSchemaVersion17Provenance:
    """v1.7 says how the installed release was built, and why it breaks the user's supply-chain policy."""

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_a_violation_is_reported_and_the_document_validates(self, settings, profile_scan, output_file, profile):
        scan = with_provenance(profile_scan, "quiet", build_tier=TrustTier.NONE, violations=(DOWNGRADE,))

        data = render_profile(settings, scan, output_file, profile)

        assert package_named(data, "quiet")["policy_violations"] == [DOWNGRADE]
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile))

    def test_the_full_profile_carries_the_tier_and_the_standard_one_does_not(self, settings, profile_scan, output_file):
        scan = with_provenance(profile_scan, "quiet", build_tier=TrustTier.TRUSTED_PUBLISHER)

        full = render_profile(settings, scan, output_file, ExportProfile.FULL)
        standard = render_profile(settings, scan, output_file, ExportProfile.STANDARD)

        assert package_named(full, "quiet")["build_provenance"] == "trusted-publisher"
        assert "build_provenance" not in package_named(standard, "quiet")

    def test_the_full_profile_carries_the_source_level_and_the_standard_one_does_not(
        self, settings, profile_scan, output_file
    ):
        scan = with_provenance(profile_scan, "quiet", source_level=SourceLevel.PROTECTED_HISTORY)

        full = render_profile(settings, scan, output_file, ExportProfile.FULL)
        standard = render_profile(settings, scan, output_file, ExportProfile.STANDARD)

        assert package_named(full, "quiet")["source_level"] == "protected-history"
        assert "source_level" not in package_named(standard, "quiet")
        validate(
            instance=full, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, ExportProfile.FULL)
        )

    def test_an_unmeasured_repository_has_a_null_source_level(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file, ExportProfile.FULL)

        assert package_named(data, "quiet")["source_level"] is None

    def test_a_tier_the_registry_did_not_give_is_null_not_none(self, settings, profile_scan, output_file):
        scan = with_provenance(profile_scan, "quiet", build_tier=None)

        data = render_profile(settings, scan, output_file, ExportProfile.FULL)

        assert package_named(data, "quiet")["build_provenance"] is None

    def test_a_package_with_no_violation_has_an_empty_list(self, settings, profile_scan, output_file):
        data = render_profile(settings, profile_scan, output_file, ExportProfile.FULL)

        assert package_named(data, "quiet")["policy_violations"] == []

    def test_a_transitive_that_breaks_the_policy_survives_the_standard_profile(
        self, settings, profile_scan, output_file
    ):
        # Four of these five transitives merely drift and are dropped; a violation is news.
        scan = with_provenance(profile_scan, "drift-0", build_tier=TrustTier.NONE, violations=(DOWNGRADE,))

        data = render_profile(settings, scan, output_file, ExportProfile.STANDARD)

        assert "drift-0" in {p["package_name"] for p in data["transitive_packages"]}
        assert "drift-1" not in {p["package_name"] for p in data["transitive_packages"]}

    def test_an_installed_violation_headlines_review_provenance(self, settings, profile_scan, output_file):
        scan = with_provenance(profile_scan, "quiet", build_tier=TrustTier.NONE, violations=(DOWNGRADE,))

        data = render_profile(settings, scan, output_file, ExportProfile.FULL)

        assert package_named(data, "quiet")["next_action"] == "Review provenance"


class TestSchemaVersion16IgnoresProvenance:
    """A pinned 1.5 or 1.6 document never learns of the policy: no new fields, and no new label."""

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    @pytest.mark.parametrize("version", [ExportJsonSchemaVersion.V1_5, ExportJsonSchemaVersion.V1_6])
    def test_a_pinned_document_has_no_provenance_and_still_validates(
        self, settings, profile_scan, output_file, profile, version
    ):
        scan = with_provenance(
            profile_scan,
            "quiet",
            build_tier=TrustTier.NONE,
            source_level=SourceLevel.REVIEWED,
            violations=(DOWNGRADE,),
        )

        data = render_profile(settings, scan, output_file, profile, schema_version=version.value)

        quiet = package_named(data, "quiet")
        assert "policy_violations" not in quiet
        assert "build_provenance" not in quiet
        assert "source_level" not in quiet
        assert quiet.get("next_action") != "Review provenance"
        validate(instance=data, schema=json_schema_registry.load_schema(version, profile))


class TestSchemaVersion16StaysAsReleased:
    """`--schema-version 1.5` and `1.6` are promises to consumers who pinned them: nothing from 1.7 may leak in."""

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    @pytest.mark.parametrize("version", [ExportJsonSchemaVersion.V1_5, ExportJsonSchemaVersion.V1_6])
    def test_a_pinned_document_has_no_package_manager_and_keeps_npm_cli_version(
        self, settings, profile_scan, output_file, profile, version
    ):
        scan = dataclasses.replace(
            profile_scan, package_manager=PackageManagerCli.NPM, package_manager_version="10.2.4"
        )

        data = render_profile(settings, scan, output_file, profile, schema_version=version.value)

        assert data["metadata"]["schema_version"] == version.value
        assert "package_manager" not in data["runtime_context"]
        assert "package_manager_version" not in data["runtime_context"]
        assert data["runtime_context"]["npm_cli_version"] == "10.2.4"
        validate(instance=data, schema=json_schema_registry.load_schema(version, profile))


def held_fix_for(record: ScanRecord) -> CutoffHeldFix:
    return CutoffHeldFix(
        package_name=record.package_name,
        installed_version=record.installed_version,
        version="1.0.2",
        published_at=datetime(2026, 10, 18, 16, 21, tzinfo=UTC),
        enforced_by="uv exclude-newer",
        exception_setting="[tool.uv] exclude-newer-package",
        cutoff=datetime(2026, 9, 18, tzinfo=UTC),
        fixes=("GHSA-6q48-6c7w-9gw2",),
    )


@pytest.fixture
def held_fix_scan(profile_scan: ScanResult) -> ScanResult:
    """profile_scan with the CVE fix of its vulnerable direct and transitive packages held by the uv cutoff."""
    for record in (profile_scan.production_packages[0], profile_scan.transitive_packages[0]):
        record.recommended_version = None
        record.version_constraint = ">=1"
        record.cutoff_held_fix = held_fix_for(record)
    return profile_scan


class TestSchemaVersion18:
    """v1.8 names a CVE fix the release cutoff refuses, on direct and transitive entries alike."""

    EXPECTED = {
        "version": "1.0.2",
        "published_at": "2026-10-18T16:21:00+00:00",
        "refused_by": "uv exclude-newer",
        "cutoff": "2026-09-18T00:00:00+00:00",
        "exception_setting": "[tool.uv] exclude-newer-package",
        "fixes": ["GHSA-6q48-6c7w-9gw2"],
    }

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_the_held_fix_reaches_both_entries_and_the_document_validates(
        self, settings, held_fix_scan, output_file, profile
    ):
        data = render_profile(settings, held_fix_scan, output_file, profile)

        direct = data["production_packages"][0]
        transitive = next(p for p in data["transitive_packages"] if p["package_name"] == "risky-dep")
        for entry in (direct, transitive):
            command = f"ossiq upgrade start /path/to/profiles --override {entry['package_name']}==1.0.2"
            assert entry["cutoff_held_fix"] == {**self.EXPECTED, "command": command}
            assert entry["next_action"] == "Check for the Fix"
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_8, profile))

    def test_the_command_keeps_a_non_default_tier(self, held_fix_scan):
        """The SPA shows this command as written, so a `security` report must not answer with a standard run."""
        data = build_export_data(held_fix_scan, ExportJsonSchemaVersion.V1_8, update_strategy="security")

        fix = data.production_packages[0].cutoff_held_fix
        assert fix is not None
        assert fix.command.startswith("ossiq upgrade start /path/to/profiles --update-strategy security --override ")

    def test_the_full_profile_says_null_where_nothing_is_held(self, settings, held_fix_scan, output_file):
        data = render_profile(settings, held_fix_scan, output_file, ExportProfile.FULL)

        assert data["production_packages"][1]["cutoff_held_fix"] is None

    @pytest.mark.parametrize("profile", [ExportProfile.STANDARD, ExportProfile.FULL])
    def test_a_1_7_document_stays_what_it_was(self, settings, held_fix_scan, output_file, profile):
        data = render_profile(settings, held_fix_scan, output_file, profile, schema_version="1.7")

        direct = data["production_packages"][0]
        assert "cutoff_held_fix" not in direct
        assert direct["next_action"] != "Check for the Fix"
        validate(instance=data, schema=json_schema_registry.load_schema(ExportJsonSchemaVersion.V1_7, profile))


class TestJsonExportPrivatePackages:
    """Schema 1.8 says which packages the project keeps off public services, so a clean CVE list can be read right."""

    @staticmethod
    def export(output_file, settings, record, version: str, profile: ExportProfile) -> dict:
        result = ScanResult(
            project_name="test-project",
            project_path="/path/to/test-project",
            packages_registry=ProjectPackagesRegistry.NPM.value,
            production_packages=[record],
            optional_packages=[],
        )
        JsonExportRenderer(settings).render(
            result, destination=str(output_file), schema_version=version, profile=profile
        )
        return json.loads(output_file.read_text(encoding="utf-8"))["production_packages"][0]

    @pytest.mark.parametrize("profile", [ExportProfile.FULL, ExportProfile.STANDARD], ids=["full", "standard"])
    def test_a_private_package_says_so(self, output_file, settings, sample_project_metrics_record, profile):
        record = dataclasses.replace(sample_project_metrics_record, is_private=True)

        assert self.export(output_file, settings, record, "1.8", profile)["is_private"] is True

    def test_a_public_package_says_it_is_not(self, output_file, settings, sample_project_metrics_record):
        pkg = self.export(output_file, settings, sample_project_metrics_record, "1.8", ExportProfile.FULL)

        assert pkg["is_private"] is False

    def test_a_document_that_declares_an_earlier_version_leaves_the_field_out(
        self, output_file, settings, sample_project_metrics_record
    ):
        record = dataclasses.replace(sample_project_metrics_record, is_private=True)

        assert "is_private" not in self.export(output_file, settings, record, "1.7", ExportProfile.FULL)


def test_a_refused_login_is_exported_as_rejected_so_every_released_schema_accepts_it():
    failures = ((DegradeReason.NOT_FOUND, 1), (DegradeReason.REJECTED, 2), (DegradeReason.UNAUTHORIZED, 3))

    exported = failures_for_export(failures)

    assert [(item.reason, item.count) for item in exported] == [("not_found", 1), ("rejected", 5)]
