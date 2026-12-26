"""Compact, agent-oriented decision built from existing scan/package results.

Pure mapping layer consumed by both the ``--format agent`` CLI renderers and the
local MCP server. No I/O and no new analysis — it only reshapes data already
produced by ``service.package`` and ``service.project`` into a small JSON-ready
decision an AI agent can act on directly.
"""

from typing import Any

# JSON-ready decision shape. The output is JSON, so a plain dict is the natural
# (and lazy) carrier; the type alias documents intent without a dataclass.
AgentDecision = dict[str, Any]

# The skills ship apart from the CLI (skills.sh), so they check this before trusting a payload's shape.
# Bump it when a key an agent reads is renamed, removed or changes meaning; adding a key does not.
AGENT_SCHEMA_VERSION = 1
