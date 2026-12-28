"""
Support of UV package manager
"""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import tomllib
from collections import defaultdict, namedtuple
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.adapters.package_managers.api_pypi import enrich_registry_constraints, pypi_credentials
from ossiq.adapters.package_managers.pypi_logins import uv_keyring_lookup, uv_stored_credential
from ossiq.adapters.package_managers.utils import (
    extract_min_python_version,
    failure_output,
    find_lockfile_parser,
)
from ossiq.adapters.package_managers.uv.lockfile import UVTreeBuilderV1R3
from ossiq.adapters.package_managers.uv.manifest import (
    apply_pyproject_constraints,
    constraint_ranges,
    direct_dependency_strings,
    parse_pyproject_direct_specifiers,
    replace_specifier,
)
from ossiq.adapters.package_managers.uv.settings import (
    UV_EXCLUDE_NEWER_ENV,
    UV_EXCLUDE_NEWER_EXCEPTION_SETTING,
    merge_uv_settings,
    project_owns_uv_settings,
    release_cutoff_from_uv_settings,
    uv_default_index,
    uv_index_sources,
    uv_indexes,
    uv_lock_registries,
    uv_settings_layers,
)
from ossiq.adapters.package_managers.uv.writer import (
    parse_toml_array_specs,
    update_exclude_newer_package,
    upsert_ossiq_metadata_overrides,
    upsert_uv_override_dependencies,
)
from ossiq.clients.client_pypi import PYPI_SIMPLE
from ossiq.domain.common import CapReach, ConstraintType, ProjectPackagesRegistry, RegistryCredential
from ossiq.domain.exceptions import PackageManagerExecutionError, PackageManagerLockfileParsingError
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.packages_manager import UV, PackageManagerType
from ossiq.domain.project import ConstraintSource, Dependency, Project
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import RangeChange, UpdateEntry, UpdatePlan, group_range_changes
from ossiq.domain.version import classify_pypi_specifier
from ossiq.settings import Settings
from ossiq.solver.range_widening import lower_bounds_first
from ossiq.solver.version_matchers import version_satisfies_constraint

UvProject = namedtuple("UvProject", ["manifest", "lockfile"])


def run_uv(project_path: str, *args: str, quiet: bool = True) -> None:
    """Run `uv *args*` in *project_path*; *quiet* keeps its output off the terminal and in the error.

    Raises:
        subprocess.CalledProcessError: uv exited non-zero; the caller restores what it changed first.
    """
    capture: dict[str, Any] = {"capture_output": True, "text": True, "stdin": subprocess.DEVNULL} if quiet else {}
    subprocess.run(["uv", *args], cwd=project_path, check=True, **capture)


def uv_failure(exc: subprocess.CalledProcessError) -> PackageManagerExecutionError:
    """The error for a failed uv run, carrying what uv said: nothing else showed it."""
    detail = failure_output(exc)
    message = f"uv command failed (exit {exc.returncode})"
    return PackageManagerExecutionError(f"{message}:\n{detail}" if detail else message)


class PackageManagerPythonUv(AbstractPackageManagerApi):
    """
    Abstract Package Manager to extract installed versions
    of packages from different package managers.
    """

    settings: Settings
    package_manager_type: PackageManagerType = UV
    project_path: str
    supports_upgrade_session = True

    # Dynamic mapping between UV lockfile versions
    supported_versions = {"version == 1 && revision >= 3": "parse_lockfile_v1_r3"}

    @staticmethod
    def project_files(project_path: str) -> UvProject:
        return UvProject(
            os.path.join(project_path, UV.primary_manifest.name),
            # NOTE: we know for sure that for UV lockfile is never None,
            # hence [possibly-missing-attribute] warning is False Positive here
            os.path.join(project_path, UV.lockfile.name),  # type: ignore
        )

    @staticmethod
    def has_package_manager(project_path: str) -> bool:
        """
        Detect that UV package manager is used in a project_path.
        """
        project_files = PackageManagerPythonUv.project_files(project_path)

        if os.path.exists(project_files.manifest) and os.path.exists(project_files.lockfile):
            return True

        return False

    @staticmethod
    def registry_url(project_path: str) -> str | None:
        return uv_default_index(uv_settings_layers(Path(project_path), os.environ), os.environ)

    @staticmethod
    def registry_scopes(project_path: str) -> Mapping[str, str]:
        """Return each package the project pins to an index: by `[tool.uv.sources]`, else by what uv.lock records.

        A lock entry pins a package only to a configured index other than the default.
        """
        files = PackageManagerPythonUv.project_files(project_path)
        layers = uv_settings_layers(Path(project_path), os.environ)
        indexes = uv_indexes(layers, os.environ)
        default = (uv_default_index(layers, os.environ) or PYPI_SIMPLE).rstrip("/")
        configured = {index.url.rstrip("/") for index in indexes}
        pins = {
            name: registry
            for name, registry in uv_lock_registries(Path(files.lockfile)).items()
            if registry.rstrip("/") in configured and registry.rstrip("/") != default
        }
        named = {index.name: index.url for index in indexes if index.name}
        try:
            pyproject = tomllib.loads(Path(files.manifest).read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return pins
        return {**pins, **{pkg: named[index] for pkg, index in uv_index_sources(pyproject).items() if index in named}}

    @staticmethod
    def extra_index_urls(project_path: str) -> list[str]:
        indexes = uv_indexes(uv_settings_layers(Path(project_path), os.environ), os.environ)
        return [index.url for index in indexes if not index.default and not index.explicit]

    def registry_credentials(self) -> Mapping[str, RegistryCredential]:
        layers = uv_settings_layers(Path(self.project_path), os.environ)
        return pypi_credentials(
            uv_indexes(layers, os.environ),
            os.environ,
            stored=uv_stored_credential,
            keyring=uv_keyring_lookup(layers, os.environ),
        )

    def __init__(self, project_path: str, settings: Settings):
        super().__init__()
        self.settings = settings
        self.project_path = project_path

        # Validate that there's handler for UV version
        for version_condition, version_handler in self.supported_versions.items():
            if not getattr(self, version_handler, None):
                raise TypeError(
                    f"There's no handler for {version_handler} for the version condition: {version_condition}"
                )

    def parse_lockfile_v1_r3(self, project_package_name: str, uv_lock_data: dict) -> tuple[Dependency, dict]:
        """
        Lockfile parser for UV version `1` and revision `3`
        """
        builder = UVTreeBuilderV1R3(uv_lock_data)
        root_node = builder.build_graph(project_package_name)
        if not root_node:
            raise PackageManagerLockfileParsingError("Cannot parse UV lockfile")

        return root_node, builder.registry

    def get_lockfile_parser(
        self, version: int | str | None, revision: int | str | None
    ) -> Callable[..., tuple[Dependency, dict]]:
        """
        Find and return lockfile parser instance
        """

        context = {"version": version, "revision": revision}

        handler_name = find_lockfile_parser(self.supported_versions, context)
        if not handler_name or not hasattr(self, handler_name):
            raise PackageManagerLockfileParsingError(
                f"There's no parser for UV version `{version}` and revision `{revision}`"
            )

        return getattr(self, handler_name)

    @staticmethod
    def constraint_dependencies_setting(
        dep_tree: Dependency,
        constraint_ranges: dict[str, list[str]],
        override_specs: dict[str, str],
        ossiq_overrides: dict[str, str] | None = None,
        source_file: str = "pyproject.toml",
    ) -> None:
        """Set constraint_info on every node under dep_tree that [tool.uv] constrains or overrides.

        constraint_ranges maps normalised package name to the specifiers [tool.uv]
        constraint-dependencies puts on it. uv intersects them with every requirement on the
        package, so each is added to the node's parent_constraints for the solver and recorded as
        `ConstraintSource.constraint_range` for the direct pick. A transitive package becomes
        ADDITIVE; a direct one keeps its manifest's classification, since that range is still the
        user's to rewrite.

        override_specs and ossiq_overrides map normalised package name to the raw "pkg==version"
        specifier currently in [tool.uv] override-dependencies / [tool.ossiq.metadata] overrides
        respectively. is_ossiq_authored is only True when the two specifiers match exactly - if
        the user hand-edits the override's version, the values diverge and it correctly flips to
        False, even though the package name is still present in our last-written record.
        """
        ossiq_overrides = ossiq_overrides or {}
        direct = {id(dep) for dep in {**dep_tree.dependencies, **dep_tree.optional_dependencies}.values()}
        # Nodes are shared between parents, so each is visited once rather than once per path.
        seen: set[int] = set()
        pending = [dep_tree]
        while pending:
            node = pending.pop()
            for dep in {**node.dependencies, **node.optional_dependencies}.values():
                if id(dep) in seen:
                    continue
                seen.add(id(dep))
                pending.append(dep)
                norm = normalize_dist_name(dep.canonical_name)
                if norm in override_specs:
                    dep.constraint_info = ConstraintSource(
                        type=ConstraintType.OVERRIDE,
                        source_file=source_file,
                        is_ossiq_authored=ossiq_overrides.get(norm) == override_specs[norm],
                    )
                elif norm in constraint_ranges:
                    ranges = constraint_ranges[norm]
                    dep.parent_constraints.extend(ranges)
                    cap = ",".join(ranges) or None
                    if id(dep) in direct:
                        dep.constraint_info = dataclasses.replace(dep.constraint_info, constraint_range=cap)
                    else:
                        dep.constraint_info = ConstraintSource(
                            type=ConstraintType.ADDITIVE, source_file=source_file, constraint_range=cap
                        )

    def load_pyproject_data(self):
        """
        Read and parse project-related data
        """
        project_files = PackageManagerPythonUv.project_files(self.project_path)

        try:
            with open(project_files.manifest, "rb") as f:
                pyproject_data = tomllib.load(f)
            with open(project_files.lockfile, "rb") as f:
                uv_lock_data = tomllib.load(f)
        except (FileNotFoundError, tomllib.TOMLDecodeError) as e:
            raise PackageManagerLockfileParsingError("Failed to read UV project files") from e

        return pyproject_data, uv_lock_data

    def release_cutoff(self) -> ReleaseCutoff | None:
        """Return the `exclude-newer` cutoff `uv lock` will resolve against for this project.

        Reads what uv reads — `UV_EXCLUDE_NEWER`, then the project's, the user's and the system's
        settings — since `apply` runs uv with this process's environment.
        """
        lockfile = Path(PackageManagerPythonUv.project_files(self.project_path).lockfile)
        # The lock's options are only a fallback: a project not locked yet, or a lock uv cannot read
        # either, leaves the settings alone to decide the cutoff.
        try:
            lock_options = tomllib.loads(lockfile.read_text(encoding="utf-8")).get("options", {})
        except (FileNotFoundError, tomllib.TOMLDecodeError):
            lock_options = {}
        project_path = Path(self.project_path)
        owned = project_owns_uv_settings(project_path, os.environ)
        return release_cutoff_from_uv_settings(
            merge_uv_settings(uv_settings_layers(project_path, os.environ)),
            lock_options,
            env_exclude_newer=os.environ.get(UV_EXCLUDE_NEWER_ENV) or None,
            now=datetime.now(UTC),
            exception_setting=UV_EXCLUDE_NEWER_EXCEPTION_SETTING if owned else None,
        )

    def installer_caps(self) -> dict[str, str]:
        """Return `[tool.uv] constraint-dependencies` as {normalised name: range}, read from pyproject.toml alone.

        Needs no lockfile, so `add` can honour a cap in a project that has never been locked.
        """
        manifest = Path(PackageManagerPythonUv.project_files(self.project_path).manifest)
        ranges = constraint_ranges(tomllib.loads(manifest.read_text(encoding="utf-8")))
        return {name: ",".join(specs) for name, specs in ranges.items() if specs}

    def project_info(self) -> Project:
        """
        Extract project dependencies using file format from a specific
        package manager.
        """

        pyproject_data, uv_lock_data = self.load_pyproject_data()
        project_package_name = pyproject_data.get("project", {}).get("name", os.path.basename(self.project_path))

        # NOTE: each lockfile could have different parser.
        # Which parser to use determined by version and revision
        # attributes from within lockfile itself.
        lockfile_parser = self.get_lockfile_parser(
            uv_lock_data.get("version", None), uv_lock_data.get("revision", None)
        )

        dependency_tree, registry = lockfile_parser(project_package_name, uv_lock_data)

        pyproject_specs = parse_pyproject_direct_specifiers(pyproject_data)
        divergent = apply_pyproject_constraints(dependency_tree, pyproject_specs)

        requires_python = pyproject_data.get("project", {}).get("requires-python")
        engine_constraints = None
        if requires_python:
            min_py = extract_min_python_version(requires_python)
            if min_py:
                engine_constraints = {"python": min_py}

        if not self.settings.skip_pypi_enrichment:
            enrich_registry_constraints(
                registry,
                PackageRegistryApiPypi(self.settings, self.registry_credentials()).fetch_requires_dist,
                python_floor=engine_constraints["python"] if engine_constraints else None,
                root=dependency_tree,
            )

        # Constraint/Override settings from [tool.uv] section
        uv_section = pyproject_data.get("tool", {}).get("uv", {})
        override_specs: list[str] = uv_section.get("override-dependencies", [])
        ranges_by_name = constraint_ranges(pyproject_data)
        if ranges_by_name or override_specs:
            override_specs_by_name = {normalize_dist_name(s): s for s in override_specs}
            ossiq_metadata = pyproject_data.get("tool", {}).get("ossiq", {}).get("metadata", {})
            ossiq_overrides_by_name = {normalize_dist_name(s): s for s in ossiq_metadata.get("overrides", [])}
            self.constraint_dependencies_setting(
                dependency_tree, ranges_by_name, override_specs_by_name, ossiq_overrides_by_name
            )

        return Project(
            package_manager_type=self.package_manager_type,
            name=project_package_name,
            project_path=self.project_path,
            dependency_tree=dependency_tree,
            engine_constraints=engine_constraints,
            manifest_lock_divergent=divergent,
        )

    @staticmethod
    def resolve_direct_specifier(entry: UpdateEntry, pin_all: bool, reach: CapReach = CapReach.LINE) -> str | None:
        """Return the new specifier string to write into pyproject.toml, or the original when lockfile-only.

        When the return value equals entry.version_defined, no pyproject.toml edit is needed —
        the caller should add the package to --upgrade-package on uv lock instead.
        Forced (--override) entries always pin exact, regardless of mode.
        """
        if entry.is_forced or pin_all:
            return f"=={entry.recommended_version}"
        return PackageRegistryApiPypi.rewrite_specifier(
            entry.version_defined, entry.recommended_version, entry.constraint_type, reach
        )

    def direct_spec_rewrites(
        self, parsed: dict[str, Any], plan: UpdatePlan
    ) -> Iterator[tuple[UpdateEntry, str, str, str]]:
        """Yield (entry, dependency string, its specifier, final specifier) for each string *plan* rewrites.

        Args:
            parsed: The decoded pyproject.toml.
            plan: The plan whose direct entries are written.
        """
        dependency_strings_by_name: dict[str, list[str]] = defaultdict(list)
        for dep_str in direct_dependency_strings(parsed):
            try:
                req = Requirement(dep_str)
            except InvalidRequirement:
                continue
            dependency_strings_by_name[normalize_dist_name(req.name)].append(dep_str)

        for entry in plan.direct_entries:
            declared = dependency_strings_by_name.get(normalize_dist_name(entry.package_name), [])
            # One that excludes the installed version is another fork's (a marker or a conflicting group).
            declared = [
                dep_str
                for dep_str in declared
                if version_satisfies_constraint(
                    entry.current_version, str(Requirement(dep_str).specifier), ProjectPackagesRegistry.PYPI
                )
            ] or declared
            for dep_str in declared:
                specifier = str(Requirement(dep_str).specifier) or None
                # Each section is rewritten by what it says itself, not by what they admit together.
                constraint_type = entry.constraint_type
                if constraint_type not in (ConstraintType.OVERRIDE, ConstraintType.ADDITIVE):
                    constraint_type = classify_pypi_specifier(specifier)
                own = dataclasses.replace(entry, version_defined=specifier, constraint_type=constraint_type)
                new_spec = self.resolve_direct_specifier(own, plan.pin_all, plan.cap_reach)
                if new_spec and new_spec != specifier:
                    yield entry, dep_str, specifier or "", new_spec

    def range_changes(self, plan: UpdatePlan) -> Mapping[str, tuple[RangeChange, ...]]:
        """The ranges `execute_update` rewrites in pyproject.toml, by entry identity."""
        parsed = tomllib.loads((Path(plan.project_path) / "pyproject.toml").read_text(encoding="utf-8"))
        return group_range_changes(
            (entry, lower_bounds_first(specifier.split(",")), new_spec)
            for entry, _, specifier, new_spec in self.direct_spec_rewrites(parsed, plan)
        )

    def execute_update(self, plan: UpdatePlan, lock_only: bool = False) -> None:
        """Apply specifier rewrites, run uv lock + uv sync in-process. Restores pyproject.toml on failure.
        With `lock_only`, only `uv lock` runs and the virtualenv is left alone.

        Parses pyproject.toml once and buckets every direct dependency string by normalised
        name, rather than calling find_pyproject_direct_specifiers (a full re-parse) once per
        changed package: that was both an O(n) redundant re-parse of an unchanging document for
        n changed packages, and fragile - a parse failure there silently returns [], which would
        make every *remaining* package in the loop receive no rewrite with no warning raised.
        Parsing content once, up front, before any specifier is rewritten, means an unparseable
        manifest fails loudly for the whole update instead of degrading package-by-package.
        """
        manifest_path = Path(plan.project_path) / "pyproject.toml"
        original_content = manifest_path.read_text(encoding="utf-8")

        try:
            parsed = tomllib.loads(original_content)
        except tomllib.TOMLDecodeError as exc:
            raise PackageManagerExecutionError(f"pyproject.toml is not valid TOML: {exc}") from exc

        content = original_content
        for _, dep_str, _, new_spec in self.direct_spec_rewrites(parsed, plan):
            rewritten = replace_specifier(dep_str, new_spec)
            # TOML escapes a "basic" string the way JSON does, and takes a 'literal' one as written.
            if (basic := json.dumps(dep_str)) in content:
                content = content.replace(basic, json.dumps(rewritten), 1)
            else:
                content = content.replace(f"'{dep_str}'", f"'{rewritten}'", 1)

        forced_transitive = {
            entry.package_name: entry.recommended_version for entry in plan.transitive_entries if entry.is_forced
        }
        if forced_transitive:
            existing_overrides = parse_toml_array_specs(parsed, ("tool", "uv"), "override-dependencies")
            existing_metadata = parse_toml_array_specs(parsed, ("tool", "ossiq", "metadata"), "overrides")

            to_write: dict[str, str] = {}
            for name, version in forced_transitive.items():
                norm = normalize_dist_name(name)
                existing_spec = existing_overrides.get(norm)
                # Skip a package whose current override value isn't the one we last wrote — the
                # user has taken ownership of it (or it was always theirs). Never overwrite silently.
                if existing_spec is not None and existing_metadata.get(norm) != existing_spec:
                    continue
                to_write[name] = version

            if to_write:
                content = upsert_uv_override_dependencies(content, to_write)
                content = upsert_ossiq_metadata_overrides(content, to_write)

        # The user forced these past the cutoff (`--override`, or yes to a CVE-fix prompt): admit exactly them,
        # and drop the earlier ones the global cutoff has caught up with. A cutoff with no exception setting is
        # read from somewhere else, where a `[tool.uv]` entry written here is ignored or hides what uv reads.
        cutoff = self.release_cutoff()
        if cutoff is None or cutoff.exception_setting is not None:
            exemptions = {
                entry.package_name: entry.published_past_cutoff
                for entry in plan.all_entries
                if entry.is_forced and entry.published_past_cutoff is not None
            }
            global_cutoff = cutoff.default if cutoff else None
            content = update_exclude_newer_package(
                content,
                exemptions,
                global_cutoff=global_cutoff,
                now=datetime.now(UTC),
                # UV_EXCLUDE_NEWER replaces the files' cutoff for this run only, and runs without it still need
                # every exemption that the files' own cutoff does not cover.
                prune=not os.environ.get(UV_EXCLUDE_NEWER_ENV),
            )

        if content != original_content:
            manifest_path.write_text(content, encoding="utf-8")

        upgrade_args = [
            arg
            for entry in plan.all_entries
            for arg in ("--upgrade-package", f"{entry.package_name}=={entry.recommended_version}")
        ]
        lock_path = Path(plan.project_path) / UV.lockfile.name  # ty: ignore
        original_lock = lock_path.read_bytes() if lock_path.exists() else None
        try:
            run_uv(plan.project_path, "lock", *upgrade_args, quiet=lock_only or not self.settings.verbose)
            if not lock_only:
                run_uv(plan.project_path, "sync", quiet=not self.settings.verbose)
        except subprocess.CalledProcessError as exc:
            manifest_path.write_text(original_content, encoding="utf-8")
            # `uv lock` may have succeeded before `uv sync` failed; the lock must not outlive the manifest.
            if original_lock is None:
                lock_path.unlink(missing_ok=True)
            else:
                lock_path.write_bytes(original_lock)
            raise uv_failure(exc) from exc

    def sync_environment(self, installed_set: str | None = None) -> None:
        """Run `uv sync` so the virtualenv matches uv.lock as it is on disk."""
        try:
            run_uv(self.project_path, "sync", quiet=not self.settings.verbose)
        except subprocess.CalledProcessError as exc:
            raise uv_failure(exc) from exc

    def install_package(self, package_name: str, version: str | None = None) -> int:
        """Run uv add to install a package into the project. Restores pyproject.toml on failure.

        `uv add <spec>` edits pyproject.toml itself, so there's no ossiq-side write to validate
        first - only the subprocess outcome to guard, the same way execute_update does.
        """
        spec = f"{package_name}=={version}" if version else package_name
        manifest_path = Path(self.project_path) / "pyproject.toml"
        original_content = manifest_path.read_text(encoding="utf-8")

        try:
            subprocess.run(["uv", "add", spec], cwd=self.project_path, check=True)
        except subprocess.CalledProcessError as exc:
            manifest_path.write_text(original_content, encoding="utf-8")
            raise PackageManagerExecutionError(f"uv add failed (exit {exc.returncode})") from exc
        return 0

    def __repr__(self):
        return f"{self.package_manager_type.name} Package Manager"
