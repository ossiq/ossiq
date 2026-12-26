"""Agent-oriented JSON renderers for the info and status commands.

Emit a compact decision (see ``service.agent``) to stdout for consumption by an
AI agent. Mirrors the export JSON renderer but with the small decision shape.
"""

import json
from typing import Any

from ossiq.domain.common import Command, UserInterfaceType
from ossiq.service.agent.install import build_add_decide
from ossiq.service.agent.updates import build_update_decide
from ossiq.service.package.models import PackageDetailResult
from ossiq.service.project.models import ScanResult
from ossiq.ui.interfaces import AbstractUserInterfaceRenderer


class AgentInfoRenderer(AbstractUserInterfaceRenderer):
    """Render a single-package add decision as JSON."""

    command = Command.INFO
    user_interface_type = UserInterfaceType.AGENT

    @staticmethod
    def supports(command: Command, user_interface_type: UserInterfaceType) -> bool:
        return command == Command.INFO and user_interface_type == UserInterfaceType.AGENT

    def render(self, data: Any, **kwargs) -> None:
        detail: PackageDetailResult = data
        decision = build_add_decide(detail, requested_version=kwargs.get("requested_version"))
        print(json.dumps(decision, indent=2))


class AgentPayloadRenderer(AbstractUserInterfaceRenderer):
    """Print a payload the service already finished as JSON: an update-context diff, or a check/add answer.

    Receives the finished payload from `service.update_context` or `service.agent`, not a live registry
    handle and a raw release list to assemble one from — a renderer holding an adapter is what
    Architecture rule 4 forbids, and `test_import_boundaries` can only see imports, not `**kwargs`.
    """

    command = Command.UPDATE_CONTEXT
    user_interface_type = UserInterfaceType.AGENT

    @staticmethod
    def supports(command: Command, user_interface_type: UserInterfaceType) -> bool:
        return (
            command in (Command.UPDATE_CONTEXT, Command.CHECK, Command.ADD)
            and user_interface_type == UserInterfaceType.AGENT
        )

    def render(self, data: Any, **kwargs) -> None:
        print(json.dumps(data, indent=2))


class AgentStatusRenderer(AbstractUserInterfaceRenderer):
    """Render a project update decision as JSON."""

    command = Command.STATUS
    user_interface_type = UserInterfaceType.AGENT

    @staticmethod
    def supports(command: Command, user_interface_type: UserInterfaceType) -> bool:
        return command == Command.STATUS and user_interface_type == UserInterfaceType.AGENT

    def render(self, data: Any, **kwargs) -> None:
        scan: ScanResult = data
        print(json.dumps(build_update_decide(scan, update_strategy=kwargs.get("update_strategy")), indent=2))
