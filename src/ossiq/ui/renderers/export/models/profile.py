"""Export profiles and schema versions: which fields a given document carries."""

import functools
from typing import Any, ClassVar

from pydantic import (
    BaseModel,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    model_serializer,
)

from ossiq.domain.common import ExportJsonSchemaVersion, ExportProfile

FULL_ONLY: dict[str, Any] = {"profile": ExportProfile.FULL.value}
"""`json_schema_extra` marker for a field only the full profile carries. It sits on the field
itself, so deciding a new field's profile happens where the field is declared."""


SINCE_V1_6: dict[str, Any] = {"since": ExportJsonSchemaVersion.V1_6.value}
"""`json_schema_extra` marker for a field schema 1.6 added. A document that declares an older version
is dumped without it, so `--schema-version 1.5` keeps producing exactly the 1.5 shape - which matters
most for the standard schema, since it rejects any property it doesn't list."""

SINCE_V1_7: dict[str, Any] = {"since": ExportJsonSchemaVersion.V1_7.value}
"""`json_schema_extra` marker for a field schema 1.7 added; see SINCE_V1_6."""

SINCE_V1_8: dict[str, Any] = {"since": ExportJsonSchemaVersion.V1_8.value}
"""`json_schema_extra` marker for a field schema 1.8 added; see SINCE_V1_6."""

LATEST_SCHEMA_VERSION = max(ExportJsonSchemaVersion, key=lambda version: version.numbers)


@functools.cache
def fields_newer_than(model: type[BaseModel], version: ExportJsonSchemaVersion) -> frozenset[str]:
    """Names of *model*'s fields added after *version*, inherited ones included."""
    return frozenset(
        name
        for name, field in model.model_fields.items()
        if isinstance(field.json_schema_extra, dict)
        and field.json_schema_extra.get("since") is not None
        and ExportJsonSchemaVersion(field.json_schema_extra["since"]).numbers > version.numbers
    )


@functools.cache
def full_only_fields(model: type[BaseModel]) -> frozenset[str]:
    """Names of *model*'s fields tagged FULL_ONLY, inherited ones included."""
    return frozenset(
        name
        for name, field in model.model_fields.items()
        if isinstance(field.json_schema_extra, dict) and field.json_schema_extra.get("profile") == ExportProfile.FULL
    )


def serialization_profile(info: SerializationInfo) -> ExportProfile:
    """The profile a dump was asked for; a dump without one is full, the pre-profile output."""
    context = info.context if isinstance(info.context, dict) else {}
    return ExportProfile(context.get("profile", ExportProfile.FULL))


def serialization_schema_version(info: SerializationInfo) -> ExportJsonSchemaVersion:
    """The schema version a dump was asked for; a dump without one is the newest, every field in."""
    context = info.context if isinstance(info.context, dict) else {}
    return ExportJsonSchemaVersion(context.get("schema_version", LATEST_SCHEMA_VERSION))


class ProfiledExportModel(BaseModel):
    """An export model whose standard dump leaves out its FULL_ONLY fields.

    Fields newer than the schema version the dump declares (`SINCE_*`) are left out in every
    profile, so an older version keeps its own shape.

    `omit_empty_in_standard` also drops optional fields that are null or empty there - on the
    per-package records they are most of the noise. Required fields always stay, so the standard
    schema can require exactly what the full one does, and so do booleans: `false` and absent mean
    different things for engine_compatible and runs_code_at_install. `omit_empty_always` is the
    older, blunter rule some models were always emitted with: every null or empty field goes, in
    both profiles, required or not.
    """

    omit_empty_in_standard: ClassVar[bool] = False
    omit_empty_always: ClassVar[bool] = False

    @model_serializer(mode="wrap")
    def serialize_for_profile(self, handler: SerializerFunctionWrapHandler, info: SerializationInfo) -> Any:
        data = handler(self)
        cls = type(self)
        standard = serialization_profile(info) == ExportProfile.STANDARD
        left_out = (full_only_fields(cls) if standard else frozenset()) | fields_newer_than(
            cls, serialization_schema_version(info)
        )
        omit_empty_in_profile = standard and cls.omit_empty_in_standard

        def omitted(key: str, value: Any) -> bool:
            if value is not None and value != []:
                return False
            return cls.omit_empty_always or (omit_empty_in_profile and not cls.model_fields[key].is_required())

        return {key: value for key, value in data.items() if key not in left_out and not omitted(key, value)}
