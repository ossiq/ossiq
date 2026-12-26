"""Tests for the CVEs an update plan leaves open."""

from __future__ import annotations

import dataclasses

from ossiq.domain.common import CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.update_plan import (
    OpenReason,
)
from ossiq.service.update.plan import build_update_plan
from tests.service.update.helpers import make_cve, make_record, make_scan_result


class TestOpenCves:
    def test_open_cves_names_what_still_affects_the_target(self):
        def advisory(advisory_id, *versions, epss=0.5, fixes=()):
            return CVE(
                id=advisory_id,
                cve_ids=(),
                source=CveDatabase.OSV,
                package_name="requests",
                package_registry=ProjectPackagesRegistry.PYPI,
                summary="bad",
                severity=Severity.HIGH,
                affected_versions=versions,
                affected_ranges=(),
                published=None,
                link="https://example.test",
                epss=epss,
                fix_versions=fixes,
            )

        moved = make_record("requests", "1.0.0", "2.0.0")
        moved.cve = [advisory("FIXED", "1.0.0")]
        moved.package_advisories = [advisory("CARRIED", "2.0.0", epss=0.001)]
        kept = make_record("flask", "1.0.0")
        kept.cve = [advisory("HELD", "1.0.0", fixes=("2.0.0",))]

        plan = build_update_plan(make_scan_result(production=[moved, kept]), "uv")

        assert [(c.package, c.version, c.ids[0], c.reason) for c in plan.open_cves] == [
            ("flask", "1.0.0", "HELD", OpenReason.HELD),
            ("requests", "2.0.0", "CARRIED", OpenReason.BELOW_THRESHOLD),
        ]

    def test_a_fix_only_on_an_older_line_is_no_fix(self):
        record = make_record("requests", "5.0.0")
        record.cve = [dataclasses.replace(make_cve("requests"), affected_versions=("5.0.0",), fix_versions=("4.2.1",))]

        (left,) = build_update_plan(make_scan_result(production=[record]), "uv").open_cves

        assert (left.reason, left.fix_versions) == (OpenReason.NO_FIX, ())
