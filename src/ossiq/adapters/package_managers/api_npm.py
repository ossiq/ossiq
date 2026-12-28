"""
Support of NPM package manager
"""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.package_managers.npm import manifest
from ossiq.adapters.package_managers.npm.constants import MANIFEST_FILE
from ossiq.adapters.package_managers.npm.engines import declared_engine_floors
from ossiq.adapters.package_managers.npm.lockfile import NPMTreeBuilderV3
from ossiq.adapters.package_managers.npm.settings import (
    MIN_RELEASE_AGE_EXCEPTION_SETTING,
    npm_config_layers,
    npm_credentials,
    npm_scoped_registries,
    npm_supports_release_age_exclude,
    registry_from_npm_layers,
    release_age_exclude_args,
    release_cutoff_from_npm_layers,
)
from ossiq.adapters.package_managers.npm.writer import (
    add_peer_repairs,
    apply_direct_specs,
    direct_spec_rewrites,
    write_transitive_overrides,
)
from ossiq.adapters.package_managers.utils import find_lockfile_parser
from ossiq.domain.common import RegistryCredential
from ossiq.domain.exceptions import PackageManagerExecutionError, PackageManagerLockfileParsingError
from ossiq.domain.packages_manager import NPM, PackageManagerType
from ossiq.domain.project import Dependency, Project
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import RangeChange, UpdatePlan, group_range_changes
from ossiq.settings import Settings


class NpmProject(NamedTuple):
    manifest: str
    lockfile: str | None


class PackageManagerJsNpm(AbstractPackageManagerApi):
    """
    Package manager adapter for npm: reads package.json and package-lock.json (v2 and v3),
    applies update plans and installs packages.
    """

    settings: Settings
    package_manager_type: PackageManagerType = NPM
    project_path: str
    supports_upgrade_session = True

    # Dynamic mapping between NPM lockfile versions
    supported_versions: dict[str, str] = {
        "lockfileVersion == 3": "parse_lockfile_v3",
        "lockfileVersion == 2": "parse_lockfile_v2",
    }

    @staticmethod
    def project_files(project_path: str) -> NpmProject:
        # NOTE: we know for sure that for NPM.lockfile is never None,
        # hence [possibly-missing-attribute] warning is False Positive here
        lockfile = os.path.join(project_path, NPM.lockfile.name)  # ty: ignore

        if not os.path.exists(lockfile):
            lockfile = None

        return NpmProject(os.path.join(project_path, NPM.primary_manifest.name), lockfile)

    @staticmethod
    def has_package_manager(project_path: str) -> bool:
        """
        Detect that NPM package manager is used in a project_path.
        For now, lockfile is optional.
        """
        project_files = PackageManagerJsNpm.project_files(project_path)

        return os.path.exists(project_files.manifest)

    @staticmethod
    def registry_url(project_path: str) -> str | None:
        return registry_from_npm_layers(npm_config_layers(Path(project_path), os.environ))

    @staticmethod
    def registry_scopes(project_path: str) -> Mapping[str, str]:
        return npm_scoped_registries(npm_config_layers(Path(project_path), os.environ))

    def registry_credentials(self) -> Mapping[str, RegistryCredential]:
        return npm_credentials(npm_config_layers(Path(self.project_path), os.environ))

    @staticmethod
    def parse_npm_alias(version: str) -> tuple[str | None, str]:
        """Parse an npm alias specifier into (canonical_name, constraint); see manifest.parse_npm_alias."""
        return manifest.parse_npm_alias(version)

    def __init__(self, project_path: str, settings: Settings):
        super().__init__()
        self.settings = settings
        self.project_path = project_path
        # What the last lockfile read found: the overrides OSS IQ wrote that no installed copy needs.
        self.unneeded_overrides: tuple[str, ...] = ()

    def get_lockfile_parser(self, lockfile_version: int | None) -> Callable[..., Dependency]:
        """
        Find and return lockfile parser instance
        """

        context = {"lockfileVersion": lockfile_version}

        handler_name = find_lockfile_parser(self.supported_versions, context)
        if not handler_name or not hasattr(self, handler_name):
            raise PackageManagerLockfileParsingError(f"There's no parser for NPM lockfile version `{lockfile_version}`")

        return getattr(self, handler_name)

    def parse_lockfile_v2(
        self,
        lockfile_data: dict,
        ossiq_overrides: dict[str, str] | None = None,
        overrides: dict | None = None,
    ) -> Dependency:
        """Lockfile parser for NPM v2 (npm v7/v8 default).

        v2 carries the same flat packages map as v3, plus a legacy dependencies
        nested-tree for npm v6 back-compat. We parse via the packages section.
        """
        if "packages" not in lockfile_data:
            raise PackageManagerLockfileParsingError("NPM v2 lockfile is missing the 'packages' section")
        return self.parse_lockfile_v3(lockfile_data, ossiq_overrides, overrides)

    def parse_lockfile_v3(
        self,
        lockfile_data: dict,
        ossiq_overrides: dict[str, str] | None = None,
        overrides: dict | None = None,
    ) -> Dependency:
        """
        Lockfile parser for NPM

        Args:
            lockfile_data: The decoded package-lock.json.
            ossiq_overrides: The overrides OSS IQ itself last wrote (`ossiq:metadata.overrides`).
            overrides: The manifest's `overrides` block, which the lockfile does not carry.
        """
        builder = NPMTreeBuilderV3(lockfile_data, overrides)
        dependency_tree = builder.build_graph(lockfile_data["name"], ossiq_overrides)
        self.unneeded_overrides = builder.unneeded_overrides

        # No dependencies - no analysis, something wrong
        if not dependency_tree or (not dependency_tree.dependencies and not dependency_tree.optional_dependencies):
            raise PackageManagerLockfileParsingError("Could not parse NPM lockfile")
        return dependency_tree

    def parse_package_json(self, project_data: dict) -> Dependency:
        """Extracting dependencies and categories from package.json."""
        return manifest.parse_package_json(project_data)

    def project_info(self) -> Project:
        """
        Extract project dependencies using file format from a specific
        package manager.
        """
        manifest_file, lockfile = self.project_files(self.project_path)
        project_data = json.loads(Path(manifest_file).read_text(encoding="utf-8"))

        if lockfile is None:
            dependency_tree = manifest.parse_package_json(project_data)
        else:
            lockfile_data = json.loads(Path(lockfile).read_text(encoding="utf-8"))
            parse_lockfile = self.get_lockfile_parser(lockfile_data.get("lockfileVersion"))
            ossiq_overrides: dict[str, str] = project_data.get("ossiq:metadata", {}).get("overrides", {})
            dependency_tree = parse_lockfile(lockfile_data, ossiq_overrides, project_data.get("overrides"))
            manifest.declare_across_sections(dependency_tree, project_data)

        return Project(
            package_manager_type=self.package_manager_type,
            name=project_data.get("name", os.path.basename(self.project_path)),
            project_path=self.project_path,
            dependency_tree=dependency_tree,
            engine_constraints=declared_engine_floors(project_data.get("engines"), self.package_manager_type.name),
            has_lockfile=lockfile is not None,
            declares_esm=project_data.get("type") == "module",
            unneeded_overrides=self.unneeded_overrides,
        )

    def release_cutoff(self) -> ReleaseCutoff | None:
        """Return the `before` or `min-release-age` cutoff `npm install` will enforce for this project.

        Reads the environment `apply` runs npm with, so OSS IQ never recommends a release npm refuses.
        A per-release exception is offered only when this npm knows `min-release-age-exclude`.
        """
        project_path = Path(self.project_path)
        cutoff = release_cutoff_from_npm_layers(npm_config_layers(project_path, os.environ), now=datetime.now(UTC))
        if cutoff is None or not npm_supports_release_age_exclude(project_path):
            return cutoff
        return dataclasses.replace(cutoff, exception_setting=MIN_RELEASE_AGE_EXCEPTION_SETTING)

    def run_npm_install(
        self,
        project_path: str,
        specs: Sequence[str],
        original_manifest: str,
        lock_only: bool = False,
        extra_flags: Sequence[str] = (),
        quiet: bool = False,
    ) -> None:
        """Run `npm install` for *specs* without lifecycle scripts, restoring package.json if npm fails.

        Install scripts stay off for every install OSS IQ runs, so what gets installed cannot run
        code during the install itself.

        Args:
            project_path: The directory npm runs in.
            specs: Package specs to install; empty installs everything package.json declares.
            original_manifest: The text of package.json to restore on failure.
            lock_only: Resolve and write package-lock.json without touching node_modules.
            extra_flags: More flags for this run, such as `--min-release-age-exclude=<name>`.
            quiet: Keep npm's output off the terminal and put it in the error instead.

        Raises:
            PackageManagerExecutionError: npm is not installed, or exited non-zero.
        """
        flags = ["--ignore-scripts", *(["--package-lock-only"] if lock_only else []), *extra_flags]
        capture: dict[str, Any] = {"capture_output": True, "text": True, "stdin": subprocess.DEVNULL} if quiet else {}
        try:
            subprocess.run(["npm", "install", *flags, *specs], cwd=project_path, check=True, **capture)
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            (Path(project_path) / MANIFEST_FILE).write_text(original_manifest, encoding="utf-8")
            if isinstance(exc, FileNotFoundError):
                raise PackageManagerExecutionError(
                    "npm was not found on PATH",
                    hint="Install npm and put it on PATH. The project files were left as they were.",
                ) from exc
            detail = (exc.stderr or exc.stdout or "").strip() if quiet else ""
            message = f"npm install failed (exit {exc.returncode})"
            raise PackageManagerExecutionError(f"{message}:\n{detail}" if detail else message) from exc

    def release_age_exclude_flags(self, plan: UpdatePlan) -> list[str]:
        """Return the `npm install` flags that exempt the versions this plan forces past the cutoff.

        The user forced them (`--override`, or yes to a CVE-fix prompt). The forced spec is exact, so
        exempting the whole package for these runs admits only that release. npm keeps a locked
        version its cutoff refuses, so later installs need no exception.
        """
        forced = [
            entry.package_name
            for entry in plan.all_entries
            if entry.is_forced and entry.published_past_cutoff is not None
        ]
        if not forced:
            return []
        cutoff = self.release_cutoff()
        if cutoff is None or cutoff.exception_setting is None:
            return []
        return release_age_exclude_args(npm_config_layers(Path(self.project_path), os.environ), forced)

    def range_changes(self, plan: UpdatePlan) -> Mapping[str, tuple[RangeChange, ...]]:
        """The ranges `execute_update` rewrites in package.json, by entry identity."""
        pkg = json.loads((Path(plan.project_path) / MANIFEST_FILE).read_text(encoding="utf-8"))
        return group_range_changes(
            (entry, pkg[section][name], spec) for entry, section, name, spec in direct_spec_rewrites(pkg, plan)
        )

    def execute_update(self, plan: UpdatePlan, lock_only: bool = False) -> None:
        """Apply manifest changes, then npm install. Restores package.json and the lockfile on failure.

        npm takes the newest release a range admits, which can be one OSS IQ refused, so the install runs with
        every direct pick pinned exactly. The relaxed specifiers are then written and locked without moving
        anything, since each locked pick still satisfies its range.

        Args:
            plan: The plan to apply.
            lock_only: Write package.json and the lockfile only; node_modules is left alone.

        Raises:
            PackageManagerExecutionError: package.json is not valid JSON, or npm failed.
        """
        manifest_path = Path(plan.project_path) / MANIFEST_FILE
        lock_path = Path(plan.project_path) / NPM.lockfile.name  # ty: ignore
        original_content = manifest_path.read_text(encoding="utf-8")
        original_lock = lock_path.read_bytes() if lock_path.exists() else None

        try:
            json.loads(original_content)
        except json.JSONDecodeError as exc:
            raise PackageManagerExecutionError(f"package.json is not valid JSON: {exc}") from exc

        def manifest_for(written: UpdatePlan) -> str:
            pkg = json.loads(original_content)
            apply_direct_specs(pkg, written)
            add_peer_repairs(pkg, written)
            write_transitive_overrides(pkg, written)
            return json.dumps(pkg, indent=2) + "\n"

        pinned, relaxed = manifest_for(dataclasses.replace(plan, pin_all=True)), manifest_for(plan)
        exclude = self.release_age_exclude_flags(plan)
        manifest_path.write_text(pinned, encoding="utf-8")
        try:
            self.run_npm_install(
                plan.project_path,
                [],
                original_content,
                lock_only=lock_only,
                extra_flags=exclude,
                quiet=lock_only or not self.settings.verbose,
            )
            if relaxed != pinned:
                manifest_path.write_text(relaxed, encoding="utf-8")
                self.run_npm_install(
                    plan.project_path, [], original_content, lock_only=True, extra_flags=exclude, quiet=True
                )
        except PackageManagerExecutionError:
            # run_npm_install put package.json back; npm may have rewritten the lockfile before it failed.
            if original_lock is None:
                lock_path.unlink(missing_ok=True)
            else:
                lock_path.write_bytes(original_lock)
            raise

    def sync_environment(self, installed_set: str | None = None) -> None:
        """Run `npm install` so node_modules matches the lockfile as it is on disk."""
        manifest = (Path(self.project_path) / MANIFEST_FILE).read_text(encoding="utf-8")
        self.run_npm_install(self.project_path, [], manifest, quiet=not self.settings.verbose)

    def install_package(self, package_name: str, version: str | None = None) -> int:
        """Run npm install to add a package to the project. Restores package.json on failure.

        `npm install <spec>` edits package.json itself, so there's no ossiq-side write to
        validate first - only the subprocess outcome to guard, the same way execute_update does.
        """
        spec = f"{package_name}@{version}" if version else package_name
        original_content = (Path(self.project_path) / MANIFEST_FILE).read_text(encoding="utf-8")
        self.run_npm_install(self.project_path, [spec], original_content)
        return 0

    def __repr__(self) -> str:
        return f"{self.package_manager_type.name} Package Manager"
