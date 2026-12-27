"""
Reading package.json on its own, for projects with no lockfile: what a dependency block declares
becomes a Dependency tree one level deep.
"""

import dataclasses
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from ossiq.adapters.package_managers.npm.constants import (
    DEP_SECTIONS,
    MANIFEST_FILE,
    PRODUCTION_SECTION,
    SECTION_CATEGORY,
)
from ossiq.domain.common import ConstraintType, ProjectPackagesRegistry
from ossiq.domain.project import ConstraintSource, Dependency
from ossiq.domain.version import classify_npm_specifier, normalize_version, split_npm_alias
from ossiq.solver.version_matchers import combine_declared_ranges

# Peer before optional: the order `categories` lists them in for a manifest-only project, which
# differs from the lockfile's (see SECTION_CATEGORY) and is observable in the output.
NON_PRODUCTION_SECTIONS = ("devDependencies", "peerDependencies", "optionalDependencies")


def parse_npm_alias(version: str) -> tuple[str | None, str]:
    """
    Parse an npm alias specifier into (canonical_name, constraint).

    "npm:lodash@~4.17.0"   -> ("lodash",      "~4.17.0")
    "npm:chalk@4.1.2"      -> ("chalk",        "4.1.2")
    "npm:@scope/pkg@^1.0"  -> ("@scope/pkg",   "^1.0")
    "npm:chalk"            -> ("chalk",        "")          (any version)
    "^4.18.0"              -> (None,            "^4.18.0")  (not an alias, pass-through)
    """
    prefix, constraint = split_npm_alias(version)
    return prefix.removeprefix("npm:").removesuffix("@") or None, constraint


def make_manifest_dependency(name: str, version: str, categories: list[str]) -> Dependency:
    """Build a Dependency from a package.json entry (no lockfile needed)."""
    canonical_name, constraint = parse_npm_alias(version)
    return Dependency(
        name=name,
        canonical_name=canonical_name or name,
        version_installed=normalize_version(constraint),
        version_defined=version,
        categories=categories,
        constraint_info=ConstraintSource(type=classify_npm_specifier(constraint), source_file=MANIFEST_FILE),
    )


def parse_package_json(project_data: dict[str, Any]) -> Dependency:
    """Extract dependencies and categories from a decoded package.json.

    Production dependencies land in `dependencies`; a package declared only in dev, peer or optional
    sections lands in `optional_dependencies`. Either way it carries a category for every
    non-production section that names it.
    """
    categories: dict[str, list[str]] = defaultdict(list)
    for section in NON_PRODUCTION_SECTIONS:
        for name in project_data.get(section, {}):
            categories[name].append(SECTION_CATEGORY[section])

    dependencies = {
        name: make_manifest_dependency(name, spec, categories.get(name, []))
        for name, spec in project_data.get(PRODUCTION_SECTION, {}).items()
    }
    optional_dependencies: dict[str, Dependency] = {}
    for section in NON_PRODUCTION_SECTIONS:
        for name, spec in project_data.get(section, {}).items():
            if name not in dependencies and name not in optional_dependencies:
                optional_dependencies[name] = make_manifest_dependency(name, spec, categories.get(name, []))

    return Dependency(
        name=project_data.get("name", ""),
        canonical_name=project_data.get("name", ""),
        version_installed=project_data.get("version", ""),
        dependencies=dependencies,
        optional_dependencies=optional_dependencies,
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=MANIFEST_FILE),
    )


def declare_across_sections(
    root: Dependency, project_data: dict[str, Any], resolve: Callable[[str, str], str] | None = None
) -> None:
    """Hold each direct dependency package.json declares in several sections to all of them.

    Read from package.json rather than the lockfile: pnpm records no peer range for a package that
    another section also declares.

    Args:
        root: The project node; its direct dependencies are updated in place.
        project_data: The decoded package.json.
        resolve: Turns (name, specifier) into the range a specifier stands for, for pnpm's `catalog:`.
    """
    for name, dep in {**root.dependencies, **root.optional_dependencies}.items():
        specs = [project_data[section][name] for section in DEP_SECTIONS if name in project_data.get(section, {})]
        if len(specs) < 2:
            continue
        if resolve is not None:
            specs = [resolve(name, spec) for spec in specs]
        declared = combine_declared_ranges(specs, dep.version_installed, ProjectPackagesRegistry.NPM)
        dep.version_constraint_declared = declared
        if dep.constraint_info.type not in (ConstraintType.OVERRIDE, ConstraintType.ADDITIVE):
            dep.constraint_info = dataclasses.replace(dep.constraint_info, type=classify_npm_specifier(declared))
