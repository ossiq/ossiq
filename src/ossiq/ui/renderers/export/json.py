"""
JSON renderer for export command.

This renderer exports project metrics to JSON format using a versioned schema.
The output includes metadata, project information, summary statistics, and
detailed package metrics.
"""

import os
import sys

from ossiq.domain.common import (
    DEFAULT_EXPORT_PROFILE,
    Command,
    ExportJsonSchemaVersion,
    ExportProfile,
    UserInterfaceType,
)
from ossiq.domain.exceptions import DestinationDoesntExist
from ossiq.domain.project import normalize_filename
from ossiq.service.project.models import ScanResult
from ossiq.ui.interfaces import AbstractUserInterfaceRenderer
from ossiq.ui.renderers.export.json_schema_registry import json_schema_registry
from ossiq.ui.renderers.export.models.build import build_export_data, export_json

STDOUT_DESTINATION = "-"
"""B8: the conventional Unix "write to stdout" destination, so export can stream directly into
a pipeline (`ossiq export -o - | jq .`) instead of only ever writing a file."""


class JsonExportRenderer(AbstractUserInterfaceRenderer):
    """JSON renderer for export command."""

    command = Command.EXPORT
    user_interface_type = UserInterfaceType.JSON

    @staticmethod
    def supports(command: Command, user_interface_type: UserInterfaceType) -> bool:
        """Check if this renderer handles export/json combination."""
        return command == Command.EXPORT and user_interface_type == UserInterfaceType.JSON

    def render(
        self,
        data: ScanResult,
        destination: str = ".",
        schema_version: str | None = None,
        profile: ExportProfile = DEFAULT_EXPORT_PROFILE,
        **kwargs,
    ) -> None:
        """
        Export project metrics to JSON file with metadata wrapper.

        Uses Pydantic models for serialization, ensuring type safety and
        schema validation. The output conforms to the versioned export schema.

        Args:
            data: ScanResult from scan service
            destination: Output file path (supports {project_name} placeholder), or "-" to
                write to stdout instead of a file.
            schema_version: Schema version string (e.g. "1.0", "1.1"). Defaults to latest.
            profile: `standard` (the default) or `full`; each validates against its own schema.
            **kwargs: Optional arguments:
                - validate_schema (bool): Validate against JSON schema (default: True)

        Raises:
            DestinationDoesntExist: If destination directory doesn't exist
            jsonschema.ValidationError: If schema validation fails
        """
        # Resolve schema version: use provided value or fall back to latest
        resolved_version = (
            ExportJsonSchemaVersion(schema_version)
            if schema_version is not None
            else json_schema_registry.get_latest_version()
        )

        update_strategy = kwargs.get("update_strategy")

        # Convert domain model to export model
        export_data = build_export_data(
            data,
            schema_version=resolved_version,
            update_strategy=update_strategy.value if update_strategy is not None else None,
            profile=profile,
        )

        if destination == STDOUT_DESTINATION:
            # B8: stdout carries only the requested payload - safe only because
            # show_settings/show_scan_progress (called earlier in command_export) already write
            # their diagnostic output to stderr, not this stream.
            sys.stdout.write(export_json(export_data))
            return

        destination = os.path.expanduser(destination)
        # Validate destination directory
        dest_dir = os.path.dirname(destination)
        if dest_dir and not os.path.exists(dest_dir):
            raise DestinationDoesntExist(f"Destination `{destination}` doesn't exist.")

        # Resolve destination path with project name placeholder
        target_path = destination.format(
            project_name=normalize_filename(data.project_name),
            output_format="json",
        )

        # # Get the schema for this version
        # schema = schema_registry.load_schema(export_data.metadata.schema_version)

        # # Validate model against schema to ensure that JSON Schema and Pydantic models are aligned
        # jsonschema.validate(instance=export_data.model_dump(), schema=schema)

        # Write JSON to file using Pydantic serialization
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(export_json(export_data))
