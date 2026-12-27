"""`range_changes(plan)` is what `upgrade plan` shows, so for every package manager it has to equal what
`execute_update` then writes."""

import json
import re
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml
from packaging.requirements import Requirement

from ossiq.adapters.package_managers.api_npm import PackageManagerJsNpm
from ossiq.adapters.package_managers.api_pip_classic import PackageManagerPythonPipClassic
from ossiq.adapters.package_managers.api_pnpm import PackageManagerJsPnpm
from ossiq.adapters.package_managers.api_uv import PackageManagerPythonUv
from ossiq.domain.common import CapReach
from ossiq.domain.update_plan import RangeChange, UpdateEntry, UpdatePlan
from ossiq.domain.version import classify_npm_specifier, classify_pypi_specifier

PACKAGE_JSON: dict[str, Any] = {
    "name": "app",
    "dependencies": {"capped": ">=1.0.0 <2", "kept": ">=1.0.0", "old": "npm:capped@^1.0.0"},
    "devDependencies": {"both": "^1.0.0"},
    "peerDependencies": {"both": "^1.0.0"},
}
PYPROJECT = """[project]
name = "app"
version = "1"
dependencies = ["capped[extra]>=1.0,<2 ; python_version >= '3.8'", "kept>=1.0"]

[dependency-groups]
dev = ['both~=1.0', "capped>=1.0"]
"""


def entry(name: str, spec: str, *, npm: bool, package_name: str | None = None) -> UpdateEntry:
    classify = classify_npm_specifier if npm else classify_pypi_specifier
    return UpdateEntry(
        package_name=package_name or name,
        dependency_name=name if package_name else None,
        current_version="1.0.0",
        recommended_version="2.1.0",
        is_direct=True,
        reason=None,
        version_defined=spec,
        constraint_type=classify(spec),
    )


def plan(root: Path, entries: list[UpdateEntry], reach: CapReach) -> UpdatePlan:
    return UpdatePlan(
        project_name="app",
        project_path=str(root),
        registry_type="",
        package_manager_name="",
        direct_entries=entries,
        transitive_entries=[],
        cap_reach=reach,
    )


def package_json_ranges(root: Path) -> dict[tuple[str, str], str]:
    pkg = json.loads((root / "package.json").read_text())
    ranges = {
        (section, name): spec
        for section in ("dependencies", "devDependencies", "peerDependencies")
        for name, spec in pkg.get(section, {}).items()
    }
    workspace = root / "pnpm-workspace.yaml"
    catalog = yaml.safe_load(workspace.read_text())["catalog"] if workspace.exists() else {}
    return {**ranges, **{("catalog", name): spec for name, spec in catalog.items()}}


def requirement_ranges(strings: list[str]) -> dict[tuple[str, str], str]:
    """By name and place in the file. Clauses are compared as a set, since `packaging` reorders them."""
    return {(str(place), Requirement(s).name): str(Requirement(s).specifier) for place, s in enumerate(strings)}


def pyproject_ranges(root: Path) -> dict[tuple[str, str], str]:
    data = tomllib.loads((root / "pyproject.toml").read_text())
    return requirement_ranges(data["project"]["dependencies"] + data["dependency-groups"]["dev"])


def requirements_txt_ranges(root: Path) -> dict[tuple[str, str], str]:
    return requirement_ranges((root / "requirements.txt").read_text().splitlines())


def clauses(spec: str) -> str:
    return ",".join(sorted(re.split(r"\s*,\s*", spec)))


@pytest.mark.parametrize("reach", CapReach)
@pytest.mark.parametrize("manager", ["npm", "pnpm", "uv", "pip"])
def test_what_the_plan_shows_is_what_the_step_writes(tmp_path, settings, manager, reach) -> None:
    npm = manager in ("npm", "pnpm")
    read = package_json_ranges if npm else pyproject_ranges if manager == "uv" else requirements_txt_ranges
    entries = [entry("capped", ">=1.0.0 <2" if npm else ">=1.0,<2", npm=npm), entry("kept", ">=1.0", npm=npm)]
    if npm:
        entries += [
            entry("both", "^1.0.0", npm=True),
            entry("old", "npm:capped@^1.0.0", npm=True, package_name="capped"),
        ]
        package = {**PACKAGE_JSON, "dependencies": {**PACKAGE_JSON["dependencies"]}}
        if manager == "pnpm":
            package["dependencies"] |= {"held": "catalog:", "tagged": "latest", "tagged-held": "catalog:"}
            (tmp_path / "pnpm-workspace.yaml").write_text("catalog:\n  held: '>=1.0.0 <2'\n  tagged-held: next\n")
            entries.append(entry("held", ">=1.0.0 <2", npm=True))
            # Tags the plan does not move: the step pins them, so the plan has to show them.
            locked = {name: {"specifier": "", "version": "1.4.0"} for name in ("tagged", "tagged-held")}
            lockfile = {"lockfileVersion": "9.0", "importers": {".": {"dependencies": locked}}}
            (tmp_path / "pnpm-lock.yaml").write_text(yaml.safe_dump(lockfile))
        (tmp_path / "package.json").write_text(json.dumps(package))
    elif manager == "uv":
        entries.append(entry("both", "~=1.0", npm=False))
        (tmp_path / "pyproject.toml").write_text(PYPROJECT)
    else:
        entries.append(entry("both", "~=1.0", npm=False))
        (tmp_path / "requirements.txt").write_text("capped>=1.0,<2\nkept>=1.0\nboth~=1.0\n")
    adapter = {
        "npm": PackageManagerJsNpm,
        "pnpm": PackageManagerJsPnpm,
        "uv": PackageManagerPythonUv,
        "pip": PackageManagerPythonPipClassic,
    }[manager](project_path=str(tmp_path), settings=settings)
    wanted = plan(tmp_path, entries, reach)

    before = read(tmp_path)
    shown = adapter.range_changes(wanted)
    assert read(tmp_path) == before
    with (
        patch("subprocess.run"),
        patch("shutil.which", return_value="/bin/tool"),
        patch("ossiq.adapters.package_managers.api_pnpm.check_targets_landed"),
    ):
        adapter.execute_update(wanted)
    after = read(tmp_path)

    written: dict[str, set[tuple[str, str]]] = {}
    for (place, name), spec in before.items():
        if after[place, name] != spec:
            written.setdefault(name, set()).add((clauses(spec), clauses(after[place, name])))
    assert {
        name: {(clauses(change.declared), clauses(change.written)) for change in changes}
        for name, changes in shown.items()
    } == written
    assert "capped" in shown and "kept" not in shown
    assert adapter.range_changes(plan(tmp_path, [], reach)) == {}


def test_two_sections_that_say_different_things_give_a_change_each(tmp_path, settings) -> None:
    (tmp_path / "package.json").write_text(json.dumps(PACKAGE_JSON))
    adapter = PackageManagerJsNpm(str(tmp_path), settings)

    shown = adapter.range_changes(plan(tmp_path, [entry("both", "^1.0.0", npm=True)], CapReach.LINE))

    assert shown == {"both": (RangeChange("^1.0.0", "^2.1.0"), RangeChange("^1.0.0", "^1.0.0 || ^2.1.0"))}
