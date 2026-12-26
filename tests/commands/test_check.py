"""command_check: one verdict for one package, the registry and the sources stubbed at the module boundary
and the real renderers and rule evaluation in between."""

from __future__ import annotations

import dataclasses
import json
from unittest.mock import MagicMock, patch

import pytest
import typer

from ossiq.commands.check import CommandCheckOptions, command_check
from ossiq.commands.upgrade import NEEDS_ATTENTION_EXIT
from ossiq.domain.common import RegistryStatus
from tests.commands.test_add import LEFT_PAD_NOTE, make_context, make_detail


def make_options(**overrides) -> CommandCheckOptions:
    base = CommandCheckOptions(spec="left-pad", project_path=".", registry_type="npm")
    return dataclasses.replace(base, **overrides)


@pytest.fixture
def fetch():
    with (
        patch("ossiq.service.package.prospective.project_sources.ProjectSources", return_value=MagicMock()),
        patch("ossiq.commands.check.show_operation_progress"),
        patch("ossiq.service.package.prospective.fetch_prospective_detail") as fetch,
    ):
        yield fetch


def test_a_package_that_is_fine_passes_and_prints_its_health(fetch, capsys):
    fetch.return_value = make_detail(RegistryStatus.ACTIVE)

    command_check(make_context(), make_options())

    assert "Health Metrics" in capsys.readouterr().out


def test_a_blocked_package_exits_with_status_3(fetch, capsys):
    fetch.return_value = make_detail(RegistryStatus.DEPRECATED, LEFT_PAD_NOTE)

    with pytest.raises(typer.Exit) as blocked:
        command_check(make_context(), make_options())

    assert blocked.value.exit_code == NEEDS_ATTENTION_EXIT
    assert "Deprecated on npm" in capsys.readouterr().out


def test_the_range_is_split_off_the_spec_before_the_fetch(fetch):
    fetch.return_value = make_detail(RegistryStatus.ACTIVE)

    command_check(make_context(), make_options(spec="@scope/left-pad@^1"))

    assert fetch.call_args.args[0] == "@scope/left-pad"
    assert fetch.call_args.kwargs["version_range"] == "^1"


def test_the_agent_format_prints_only_the_verdict_json(fetch, capsys):
    fetch.return_value = make_detail(RegistryStatus.ACTIVE)

    command_check(make_context(), make_options(output_format="agent"))

    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert (payload["operation"], payload["verdict"], payload["package"], payload["version"]) == (
        "check",
        "allow",
        "left-pad",
        "1.3.0",
    )


def test_a_blocked_package_in_the_agent_format_prints_the_json_and_exits_with_status_3(fetch, capsys):
    fetch.return_value = make_detail(RegistryStatus.DEPRECATED, LEFT_PAD_NOTE)

    with pytest.raises(typer.Exit) as blocked:
        command_check(make_context(), make_options(output_format="agent"))

    assert blocked.value.exit_code == NEEDS_ATTENTION_EXIT
    payload = json.loads(capsys.readouterr().out)
    assert (payload["verdict"], payload["status"]) == ("block", "deprecated")
