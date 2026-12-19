"""`ossiq info` scans the project only for a package the lockfile installs."""

from unittest.mock import MagicMock, patch

from ossiq.commands.info import CommandInfoOptions, command_info
from ossiq.settings import Settings


def run_info(*, installed: bool, matched: list[str]) -> dict[str, MagicMock]:
    """Run `info` in agent format with everything below the command stubbed; return the stubs."""
    stubs = {
        "scan": MagicMock(),
        "prospective": MagicMock(return_value="prospective-detail"),
        "installed": MagicMock(return_value="installed-detail"),
        "renderer": MagicMock(),
    }
    options = CommandInfoOptions(project_path=".", package_name="left-pad", registry_type=None, output_format="agent")
    with (
        patch("ossiq.commands.info.project_sources.ProjectSources"),
        patch("ossiq.commands.info.is_installed", return_value=installed),
        patch("ossiq.commands.info.scan", stubs["scan"]),
        patch("ossiq.commands.info.matches", lambda _record, _name: bool(matched)),
        patch("ossiq.commands.info.fetch_prospective_detail", stubs["prospective"]),
        patch("ossiq.commands.info.build_installed_detail", stubs["installed"]),
        patch("ossiq.commands.info.get_renderer", return_value=stubs["renderer"]),
    ):
        stubs["scan"].return_value.production_packages = matched
        stubs["scan"].return_value.optional_packages = []
        stubs["scan"].return_value.transitive_packages = []
        command_info(MagicMock(obj=Settings()), options)
    return stubs


def test_a_package_the_project_does_not_install_is_judged_without_a_scan() -> None:
    stubs = run_info(installed=False, matched=[])

    stubs["scan"].assert_not_called()
    stubs["renderer"].render.assert_called_once_with(data="prospective-detail")


def test_an_installed_package_is_judged_from_the_scan() -> None:
    stubs = run_info(installed=True, matched=["record"])

    stubs["scan"].assert_called_once()
    stubs["prospective"].assert_not_called()
    stubs["renderer"].render.assert_called_once_with(data="installed-detail")


def test_an_installed_package_the_scan_left_out_falls_back_to_the_prospective_path() -> None:
    stubs = run_info(installed=True, matched=[])

    stubs["scan"].assert_called_once()
    stubs["renderer"].render.assert_called_once_with(data="prospective-detail")
