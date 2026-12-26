"""
A CVE fix the package manager's release cutoff refuses, from a project on disk to the file that exempts it.

Each case scans a real fixture project (`testdata/regression/release-cutoff/`) through the CLI, with the
registries, OSV and EPSS served from localhost and the package managers replaced by a recording fake.
See `release_cutoff_scenario` for the versions, their ages and why only the cutoff holds the fix back.
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import ANY

import pytest
import yaml
from typer.testing import CliRunner

from ossiq.adapters.package_managers.uv.writer import exemption_instant
from ossiq.cli import app
from ossiq.messages import WARNING_OVERRIDE_PAST_RELEASE_CUTOFF
from ossiq.service.upgrade import store
from tests.commands.release_cutoff_scenario import (
    ADVISORY,
    FIX,
    GLOBAL_OPTIONS,
    INSTALLED,
    NEWEST,
    PACKAGE,
    VULNERABLE,
    FakeToolchain,
    block_network,
    copy_project,
    published,
    serve_scenario,
)

runner = CliRunner()

EXEMPTABLE = ["uv", "pnpm", "npm"]
SOURCE = {"uv": "uv exclude-newer", "pnpm": "pnpm minimumReleaseAge", "npm": "npm min-release-age"}
SETTING = {
    "uv": "[tool.uv] exclude-newer-package",
    "pnpm": "minimumReleaseAgeExclude in pnpm-workspace.yaml",
    "npm": "--min-release-age-exclude on npm install",
}
CHECK_FOR_THE_FIX = "Check for the Fix"


@pytest.fixture
def toolchain(monkeypatch: pytest.MonkeyPatch) -> FakeToolchain:
    fake = FakeToolchain()
    monkeypatch.setattr("subprocess.run", fake)
    return fake


@pytest.fixture
def epss_score() -> float:
    """3%: above the 0.5% noise floor, below the 10% that makes `Check for the Fix` on its own."""
    return 0.03


@pytest.fixture(autouse=True)
def now(httpserver, monkeypatch, toolchain, epss_score, tmp_path_factory) -> Iterator[datetime]:
    """Serve the scenario, keep every request on localhost, and fail the test if one tried to leave it."""
    refused = block_network(monkeypatch)
    # Windows keeps the user's uv.toml under APPDATA; the other platforms' paths are emptied by the root conftest.
    monkeypatch.setenv("APPDATA", str(tmp_path_factory.mktemp("appdata")))
    moment = serve_scenario(httpserver, monkeypatch, epss=epss_score)
    yield moment
    assert not refused, f"a request tried to leave localhost: {refused}"


@pytest.fixture
def at_console(monkeypatch: pytest.MonkeyPatch) -> None:
    """`upgrade start` asks only a person at a terminal; the test runner has none."""
    monkeypatch.setattr("ossiq.commands.upgrade.is_interactive", lambda: True)


def ossiq(*args: str, stdin: str | None = None):
    return runner.invoke(app, [*GLOBAL_OPTIONS, *args], input=stdin)


def exported_package(root: Path) -> dict:
    result = ossiq("export", str(root), "--output", "-")
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)["production_packages"][0]


def pyproject(root: Path) -> dict:
    return tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("kind", EXEMPTABLE)
class TestTheHeldFixIsNamed:
    def test_status_names_the_fix_the_cutoff_refuses(self, kind, tmp_path):
        root = copy_project(kind, tmp_path)
        name = PACKAGE[kind]

        result = ossiq("status", str(root))

        assert result.exit_code == 0, result.output
        assert CHECK_FOR_THE_FIX in result.output
        assert f"CVE fixes past the {SOURCE[kind]} cutoff (" in result.output
        assert f"{name}  {INSTALLED} → {FIX}  fixes {ADVISORY}" in result.output
        assert f"To exempt only those releases in {SETTING[kind]} and install them, run:" in result.output
        assert f"--override {name}=={FIX}" in result.output

    def test_export_carries_the_held_fix(self, kind, tmp_path, now):
        root = copy_project(kind, tmp_path)

        package = exported_package(root)

        # The fix is refused, so what is recommended is still the vulnerable release the cutoff admits.
        assert package["recommended_version"] == VULNERABLE
        assert package["next_action"] == CHECK_FOR_THE_FIX
        held = package["cutoff_held_fix"]
        assert held["version"] == FIX
        assert held["refused_by"] == SOURCE[kind]
        assert held["exception_setting"] == SETTING[kind]
        assert held["fixes"] == [ADVISORY]
        assert datetime.fromisoformat(held["published_at"]) == published(FIX, now)
        assert abs(datetime.fromisoformat(held["cutoff"]) - (now - timedelta(days=7))) < timedelta(minutes=5)
        assert held["command"].startswith("ossiq upgrade start ")
        assert held["command"].endswith(f" --override {PACKAGE[kind]}=={FIX}")

    def test_the_upgrade_plan_lists_it_for_an_agent(self, kind, tmp_path):
        root = copy_project(kind, tmp_path)

        result = ossiq("upgrade", "plan", str(root), "--format", "agent")

        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["held_cve_fixes"] == [
            {
                "package": PACKAGE[kind],
                "installed": INSTALLED,
                "fix": FIX,
                "fixes": [ADVISORY],
                "refused_by": SOURCE[kind],
                "cutoff": ANY,
                "exception_setting": SETTING[kind],
                "command": ANY,
            }
        ]


@pytest.mark.parametrize("kind", EXEMPTABLE)
@pytest.mark.parametrize("epss_score", [0.001])
def test_a_cve_below_the_epss_noise_floor_asks_for_no_exemption(kind, tmp_path):
    root = copy_project(kind, tmp_path)

    package = exported_package(root)
    status = ossiq("status", str(root))

    assert package.get("cutoff_held_fix") is None
    assert package["next_action"] != CHECK_FOR_THE_FIX
    assert "CVE fixes past" not in status.output


@pytest.mark.parametrize("kind", EXEMPTABLE)
def test_without_a_cutoff_nothing_is_held(kind, tmp_path):
    root = copy_project(kind, tmp_path, cutoff=False)

    package = exported_package(root)

    assert package.get("cutoff_held_fix") is None
    # The CVE lifts OSS IQ's own cooldown, so the newest release is within reach.
    assert package["recommended_version"] == NEWEST


class TestWhenThePackageManagerHasNoExceptionToOffer:
    def test_pip_reads_its_cutoff_and_offers_nothing(self, tmp_path, toolchain):
        root = copy_project("pip", tmp_path)

        package = exported_package(root)
        status = ossiq("status", str(root))

        assert toolchain.runs("pip", "config", "list"), "the cutoff was never read"
        assert package["recommended_version"] == VULNERABLE
        assert package.get("cutoff_held_fix") is None
        assert package["next_action"] != CHECK_FOR_THE_FIX
        assert "CVE fixes past" not in status.output

    def test_an_npm_without_the_exclude_list_offers_nothing_and_asks_nothing(self, tmp_path, toolchain, at_console):
        toolchain.npm_knows_exclude = False
        root = copy_project("npm", tmp_path)

        package = exported_package(root)
        # Asked at a terminal, a question would read end-of-input and abort.
        start = ossiq("upgrade", "start", str(root))

        assert toolchain.runs("npm", "config", "get"), "npm was never asked what it knows"
        assert package["recommended_version"] == VULNERABLE
        assert package.get("cutoff_held_fix") is None
        assert start.exit_code == 0, start.output
        assert "Exempt only" not in start.output

    def test_a_forced_fix_past_the_pip_cutoff_is_warned_about(self, tmp_path):
        root = copy_project("pip", tmp_path)

        result = ossiq("plan", str(root), "--override", f"certifi=={FIX}")

        warning = WARNING_OVERRIDE_PAST_RELEASE_CUTOFF.format(
            package="certifi", version=FIX, setting="pip uploaded-prior-to"
        )
        assert result.exit_code == 0, result.output
        assert warning in result.stderr


def test_a_tier_other_than_standard_rides_along_in_the_command(tmp_path):
    root = copy_project("uv", tmp_path)

    result = ossiq("status", str(root), "--update-strategy", "security")

    assert result.exit_code == 0, result.output
    assert f"--update-strategy security --override certifi=={FIX}" in result.output


@pytest.mark.usefixtures("at_console")
class TestAcceptingTheExemption:
    def start(self, root: Path, answer: str):
        result = ossiq("upgrade", "start", str(root), stdin=answer)
        assert result.exit_code == 0, result.output
        return result

    def prompt(self, kind: str) -> str:
        return f"Exempt only that release in {SETTING[kind]} and install it?"

    @pytest.mark.parametrize("kind", EXEMPTABLE)
    def test_yes_carries_the_override_through_the_session_and_into_the_install(self, kind, tmp_path, toolchain, now):
        root = copy_project(kind, tmp_path)
        name = PACKAGE[kind]

        start = self.start(root, "y\n")

        assert self.prompt(kind) in start.stderr
        session = store.load(root)
        assert session.options.overrides == ((name, FIX),)
        assert [(p.name, p.current, p.target) for p in session.steps[0].packages] == [(name, INSTALLED, FIX)]

        applied = ossiq("upgrade", "apply", str(root))

        assert applied.exit_code == 0, applied.output
        assert "Installed." in applied.output
        getattr(self, f"check_{kind}_exempted")(root, toolchain, now)

    @pytest.mark.parametrize("kind", EXEMPTABLE)
    def test_no_installs_what_the_cutoff_admits_and_writes_no_exemption(self, kind, tmp_path, toolchain):
        root = copy_project(kind, tmp_path)
        name = PACKAGE[kind]

        start = self.start(root, "n\n")

        assert self.prompt(kind) in start.stderr
        session = store.load(root)
        assert session.options.overrides == ()
        assert [(p.name, p.current, p.target) for p in session.steps[0].packages] == [(name, INSTALLED, VULNERABLE)]

        applied = ossiq("upgrade", "apply", str(root))

        assert applied.exit_code == 0, applied.output
        getattr(self, f"check_{kind}_not_exempted")(root, toolchain)

    def check_uv_exempted(self, root: Path, toolchain: FakeToolchain, now: datetime) -> None:
        # The exception admits releases up to the next UTC midnight after the fix was published.
        expected = exemption_instant(published(FIX, now))
        tool = pyproject(root)["tool"]
        assert pyproject(root)["project"]["dependencies"] == [f"certifi=={FIX}"]
        assert tool["uv"]["exclude-newer"] == "7 days"  # the user's own cutoff is untouched
        assert tool["uv"]["exclude-newer-package"] == {"certifi": expected}
        assert tool["ossiq"]["metadata"]["exclude-newer-package"] == {"certifi": expected}
        assert [call.argv for call in toolchain.runs("uv")] == [
            ["uv", "lock", "--upgrade-package", f"certifi=={FIX}"],
            ["uv", "sync"],
        ]

    def check_uv_not_exempted(self, root: Path, toolchain: FakeToolchain) -> None:
        assert "exclude-newer-package" not in pyproject(root)["tool"]["uv"]
        assert toolchain.runs("uv")[0].argv == ["uv", "lock", "--upgrade-package", f"certifi=={VULNERABLE}"]

    def check_pnpm_exempted(self, root: Path, toolchain: FakeToolchain, now: datetime) -> None:
        # The user's own `lodash` entry stays where it was, and the fix is exempted as that release only.
        exempted = ["lodash", f"minimist@{FIX}"]
        workspace = yaml.safe_load((root / "pnpm-workspace.yaml").read_text(encoding="utf-8"))
        assert workspace == {"minimumReleaseAge": 10080, "minimumReleaseAgeExclude": exempted}
        (install,) = toolchain.runs("pnpm", "install")
        assert install.argv == ["pnpm", "install", "--ignore-scripts", "--no-frozen-lockfile"]
        assert install.env is not None
        assert json.loads(install.env["pnpm_config_minimum_release_age_exclude"]) == exempted
        manifest = json.loads((root / "package.json").read_text(encoding="utf-8"))
        assert manifest["dependencies"] == {"minimist": FIX}

    def check_pnpm_not_exempted(self, root: Path, toolchain: FakeToolchain) -> None:
        workspace = yaml.safe_load((root / "pnpm-workspace.yaml").read_text(encoding="utf-8"))
        assert workspace["minimumReleaseAgeExclude"] == ["lodash"]

    def check_npm_exempted(self, root: Path, toolchain: FakeToolchain, now: datetime) -> None:
        # The flag replaces the user's own list for this run, so the list goes along with the fix.
        (install,) = toolchain.runs("npm", "install")
        assert install.argv == [
            "npm",
            "install",
            "--ignore-scripts",
            "--min-release-age-exclude=lodash",
            "--min-release-age-exclude=minimist",
        ]
        manifest = json.loads((root / "package.json").read_text(encoding="utf-8"))
        # Exact, so exempting the package for this run admits the fix and no other release.
        assert manifest["dependencies"] == {"minimist": FIX}
        assert (root / ".npmrc").read_text(encoding="utf-8") == "min-release-age=7\nmin-release-age-exclude[]=lodash\n"

    def check_npm_not_exempted(self, root: Path, toolchain: FakeToolchain) -> None:
        # The pick installs pinned, then its relaxed range is locked without moving it.
        install, lock = toolchain.runs("npm", "install")
        assert install.argv == ["npm", "install", "--ignore-scripts"]
        assert lock.argv == ["npm", "install", "--ignore-scripts", "--package-lock-only"]
