"""The dependency tree of the export."""

from typing import Any

from pydantic import (
    BaseModel,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
)

from ossiq.service.project.models import ScanRecord

# ── v1.3 models ──────────────────────────────────────────────────────────────

CONSTRAINT_TYPE_MAP: list[str] = ["DECLARED", "NARROWED", "PINNED", "ADDITIVE", "OVERRIDE"]
CONSTRAINT_TYPE_INDEX: dict[str, int] = {v: i for i, v in enumerate(CONSTRAINT_TYPE_MAP)}


class DependencyTreeNode(BaseModel):
    """One node in the dependency tree, carrying edge-specific constraint data."""

    ref: int = Field(description="Index into the transitive_packages array")
    ct: int = Field(description="Index into the top-level constraint_type_map array")
    version_constraint: str | None = Field(
        default=None,
        description="Version constraint declared by the immediate parent",
    )
    dependency_name: str | None = Field(
        default=None,
        description="Alias name declared by the immediate parent (None when no alias is used)",
    )
    extras: list[str] | None = Field(
        default=None,
        description="PyPI extras for this dependency (None for non-PyPI or when unused)",
    )
    children: list["DependencyTreeNode"] = Field(
        default_factory=list,
        description="Transitive packages directly required by this package",
    )

    @model_serializer(mode="wrap")
    def drop_empty(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return {k: v for k, v in handler(self).items() if not (v is None or v == [])}


DependencyTreeNode.model_rebuild()


class DependencyTreeRoot(BaseModel):
    """Root entry in the dependency tree, anchored at a direct production dependency."""

    package_name: str = Field(description="Name of the direct production dependency")
    children: list[DependencyTreeNode] = Field(
        default_factory=list,
        description="Transitive packages directly required by this production dependency",
    )

    @model_serializer(mode="wrap")
    def drop_empty(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return {k: v for k, v in handler(self).items() if not (v is None or v == [])}


def build_dependency_tree(
    records: list[ScanRecord],
    pkg_to_idx: dict[tuple[str, str], int],
) -> list[DependencyTreeRoot]:
    """Build a tree of DependencyTreeRoot from flat ScanRecords sorted by path length."""
    roots: dict[str, DependencyTreeRoot] = {}
    node_registry: dict[str, DependencyTreeNode] = {}

    for rec in sorted(records, key=lambda r: len(r.dependency_path or [])):
        path = rec.dependency_path or []
        if not path:
            continue

        idx = pkg_to_idx.get((rec.package_name, rec.installed_version))
        if idx is None:
            continue

        leaf_path_key = "/".join(path + [rec.package_name])
        if leaf_path_key in node_registry:
            continue

        direct_dep = path[0]
        if direct_dep not in roots:
            roots[direct_dep] = DependencyTreeRoot(package_name=direct_dep, children=[])

        dep_name = rec.dependency_name if rec.dependency_name != rec.package_name else None
        leaf_node = DependencyTreeNode(
            ref=idx,
            ct=CONSTRAINT_TYPE_INDEX[rec.constraint_info.type.value],
            version_constraint=rec.version_constraint,
            dependency_name=dep_name,
            extras=rec.extras,
            children=[],
        )

        if len(path) == 1:
            roots[direct_dep].children.append(leaf_node)
        else:
            parent_node = node_registry.get("/".join(path))
            if parent_node is None:
                continue
            parent_node.children.append(leaf_node)

        node_registry[leaf_path_key] = leaf_node

    return list(roots.values())
