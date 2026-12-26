"""uv.lock to a dependency graph."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable

from ossiq.domain.common import ConstraintType
from ossiq.domain.project import ConstraintSource, Dependency
from ossiq.domain.version import classify_pypi_specifier
from ossiq.tree.builder import LockfileTreeBuilder

# uv tags an extra's entries in [package.metadata].requires-dist with this marker.
UV_EXTRA_MARKER = re.compile(r"extra == '([^']+)'")


class UVTreeBuilderV1R3(LockfileTreeBuilder):
    """
    Concrete tree builder for uv.lock files.
    """

    def classify_constraint(self, spec: str | None) -> ConstraintType:
        return classify_pypi_specifier(spec)

    def build_initial_dependency(
        self,
        name: str,
        canonical_name: str,
        version_installed: str,
        source: str | None,
        required_engine: str | None,
        version_defined: str | None,
    ):
        return Dependency(
            name=name,
            canonical_name=canonical_name,
            version_installed=version_installed,
            source=source,
            required_engine=required_engine,
            version_defined=version_defined,
            constraint_info=ConstraintSource(
                type=classify_pypi_specifier(version_defined),
                source_file="pyproject.toml",
            ),
        )

    def get_all_packages(self) -> Iterable[dict]:
        # UV stores packages in a top-level list [[package]]
        return self.raw_data.get("package", [])

    def extract_package_identity(self, pkg_data: dict) -> tuple[str, str]:
        return pkg_data["name"], pkg_data["version"]

    def extract_package_metadata(self, pkg_data: dict) -> tuple[str | None, str | None, str | None]:
        # UV sources are usually objects: source = { registry = "..." }
        source_data = pkg_data.get("source", {})
        source = source_data.get("registry") if isinstance(source_data, dict) else str(source_data)

        marker = pkg_data.get("marker")

        return source, marker, None

    def get_raw_dependencies(self, pkg_data: dict) -> Iterable[tuple[str | None, Iterable[dict]]]:
        # requires-dist holds every range the package declares: plain dependencies untagged, an
        # extra's tagged `extra == '<name>'`. requires-dev holds a dependency group's, by group.
        metadata = pkg_data.get("metadata", {})
        specifiers: dict[str | None, dict[str, str | None]] = defaultdict(dict)
        for entry in metadata.get("requires-dist", []):
            extra = UV_EXTRA_MARKER.search(entry.get("marker", ""))
            specifiers[extra[1] if extra else None][entry["name"]] = entry.get("specifier")
        group_specifiers = {
            group: {entry["name"]: entry.get("specifier") for entry in entries}
            for group, entries in metadata.get("requires-dev", {}).items()
        }

        def enrich(deps: list[dict], spec_map: dict[str, str | None]) -> list[dict]:
            if not spec_map:
                return deps
            return [
                {**dep, "specifier": spec_map[dep["name"]]}
                if dep["name"] in spec_map and dep.get("specifier") is None
                else dep
                for dep in deps
            ]

        for category, deps in pkg_data.get("optional-dependencies", {}).items():
            yield category, enrich(list(deps), specifiers.get(category, {}))

        for group, deps in pkg_data.get("dev-dependencies", {}).items():
            yield group, enrich(list(deps), group_specifiers.get(group, {}))

        # Production last: the root's last edge sets a name's declared range, so production wins it.
        yield None, enrich(pkg_data.get("dependencies", []), specifiers.get(None, {}))

    def extract_dependency_identity(self, dep_data: dict) -> tuple[str, str | None]:
        # UV dependency entries: {name = "requests", specifier = ">=2.31.0"}
        # The 'specifier' key carries the version constraint; not all entries have it.
        return dep_data["name"], dep_data.get("specifier")

    def extract_dependency_extras(self, dep_data: dict) -> list[str]:
        # UV records the extras an edge enables: {name = "django-allauth", extra = ["socialaccount"]}
        return list(dep_data.get("extra", []))
