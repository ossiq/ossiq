"""
What a team wrote down stays written down: its ranges through an upgrade, its holds in the agent output.

Each case scans a real fixture project through the CLI or the MCP tool, with the registries served from
localhost and the package managers replaced by a recording fake. See `release_cutoff_scenario` for the versions.
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ossiq.cli import app
from ossiq.mcp import server
from ossiq.settings import Settings
from tests.commands.release_cutoff_scenario import (
    ADVISORY,
    GLOBAL_OPTIONS,
    INSTALLED,
    NEWEST,
    PACKAGE,
    FakeToolchain,
    block_network,
    copy_project,
    serve_scenario,
)

HOLD_REASON = "2.x breaks our proxy"
MANIFEST = {"uv": "pyproject.toml", "npm": "package.json"}
LOCKFILE = {"uv": "uv.lock", "npm": "package-lock.json"}


@pytest.fixture(autouse=True)
def toolchain(httpserver, monkeypatch: pytest.MonkeyPatch, tmp_path_factory) -> Iterator[FakeToolchain]:
    """Serve the scenario, keep every request on localhost, and fail the test if one tried to leave it."""
    refused = block_network(monkeypatch)
    monkeypatch.setenv("APPDATA", str(tmp_path_factory.mktemp("appdata")))
    serve_scenario(httpserver, monkeypatch, epss=0.03)
    fake = FakeToolchain(pip_config="")
    monkeypatch.setattr("subprocess.run", fake)
    monkeypatch.setattr("shutil.which", lambda name, *_, **__: f"/usr/bin/{name}")
    yield fake
    assert not refused, f"a request tried to leave localhost: {refused}"


def ossiq(*args: str) -> str:
    result = CliRunner().invoke(app, [*GLOBAL_OPTIONS, *args])
    assert result.exit_code == 0, result.output
    return result.stdout


def written_range(kind: str, root: Path) -> str:
    text = (root / MANIFEST[kind]).read_text(encoding="utf-8")
    if kind == "npm":
        return json.loads(text)["dependencies"]["minimist"]
    return tomllib.loads(text)["project"]["dependencies"][0].removeprefix("certifi")


@pytest.mark.parametrize(
    "kind, fixture_range, declared_range",
    [
        ("uv", ">=1.0.0", ">=1.0.0,<2"),
        ("uv", ">=1.0.0", "!=1.1.0"),
        ("npm", "^1.0.0", ">=1.0.0 <2"),
        ("npm", "^1.0.0", "1.x"),
    ],
)
def test_an_upgrade_inside_the_declared_range_leaves_the_range_alone(
    kind, fixture_range, declared_range, tmp_path, toolchain
):
    root = copy_project(kind, tmp_path, cutoff=False)
    for name in (MANIFEST[kind], LOCKFILE[kind]):
        text = (root / name).read_text(encoding="utf-8")
        (root / name).write_text(text.replace(fixture_range, declared_range), encoding="utf-8")

    ossiq("upgrade", "start", str(root))
    ossiq("upgrade", "apply", str(root))

    assert written_range(kind, root) == declared_range
    if kind == "uv":
        assert toolchain.runs("uv", "lock")[0].argv[-1] == f"certifi=={NEWEST}"


def status(root: Path) -> dict:
    return json.loads(ossiq("status", str(root), "--format", "agent"))


def evaluate_updates(root: Path) -> dict:
    return server.evaluate_updates(Settings(), {"project_path": str(root), "runtime": "unknown"})


@pytest.mark.parametrize("front_door", [status, evaluate_updates])
@pytest.mark.parametrize("kind", ["uv", "npm"])
def test_an_agent_is_told_a_package_is_held(kind, front_door, tmp_path):
    root = copy_project(kind, tmp_path, cutoff=False)
    name = PACKAGE[kind]
    (root / ".ossiq.yaml").write_text(
        f"version: 1\nupgrade:\n  holds:\n    - package: {name}\n      reason: {HOLD_REASON}\n"
        "    - package: not-in-this-project\n      reason: left over\n",
        encoding="utf-8",
    )

    decision = front_door(root)

    (entry,) = decision["updates"]
    assert (entry["package"], entry["from"], entry["held"]) == (name, INSTALLED, HOLD_REASON)
    assert [cve["id"] for cve in entry["cves"]] == [ADVISORY]
    assert decision["holds"] == [{"package": name, "reason": HOLD_REASON}]


def evaluate_dependency(root: Path, name: str) -> dict:
    arguments = {"package": name, "project_path": str(root), "runtime": "unknown"}
    return server.evaluate_dependency(Settings(), arguments)


@pytest.mark.parametrize("kind", ["uv", "npm"])
def test_every_other_surface_says_the_package_is_held(kind, tmp_path):
    root = copy_project(kind, tmp_path, cutoff=False)
    name = PACKAGE[kind]
    (root / ".ossiq.yaml").write_text(
        f"version: 1\nupgrade:\n  holds:\n    - package: {name}\n      reason: {HOLD_REASON}\n", encoding="utf-8"
    )
    documents = {}
    for version in ("1.7", "1.8"):
        target = tmp_path / f"{version}.json"
        ossiq("export", str(root), "--schema-version", version, "-o", str(target))
        (documents[version],) = json.loads(target.read_text(encoding="utf-8"))["production_packages"]

    assert f"held in .ossiq.yaml: {HOLD_REASON}" in ossiq("status", str(root))
    assert f"held in .ossiq.yaml: {HOLD_REASON}" in ossiq("info", name, str(root))
    add_answer = evaluate_dependency(root, name)
    assert add_answer["held"] == HOLD_REASON
    assert add_answer["next_action"] != "install"
    assert documents["1.8"]["held"] == HOLD_REASON
    assert "held" not in documents["1.7"]
    assert documents["1.7"]["next_action"] != "Held"
