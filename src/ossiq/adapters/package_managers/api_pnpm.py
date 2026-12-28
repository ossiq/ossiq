"""
Support of pnpm package manager: detection, a scan of package.json and pnpm-lock.yaml, and
applying a plan or adding a package through pnpm itself, so OSS IQ never runs `npm install` inside
a pnpm project.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import subprocess
from collections.abc import Callable, Collection, Generator, Iterable, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests
import semver

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.api_npm import PackageRegistryApiNpm
from ossiq.adapters.package_managers.npm import manifest
from ossiq.adapters.package_managers.npm.constants import MANIFEST_FILE
from ossiq.adapters.package_managers.npm.engines import declared_engine_floors
from ossiq.adapters.package_managers.npm.settings import (
    PROJECT_LAYER,
    npm_config_layers,
    npm_credentials,
    npm_scoped_registries,
    read_npmrc,
    registry_from_npm_layers,
)
from ossiq.adapters.package_managers.npm.writer import add_peer_repairs, apply_direct_specs, direct_spec_rewrites
from ossiq.adapters.package_managers.pnpm.constants import WORKSPACE_FILE
from ossiq.adapters.package_managers.pnpm.lockfile import (
    DeclaredRanges,
    PnpmTreeBuilderV9,
    installed_copies,
    load_lockfile,
    registry_parents,
    root_versions,
)
from ossiq.adapters.package_managers.pnpm.settings import (
    InstallCooldown,
    install_cooldown,
    pnpm_settings_layers,
    release_cutoff_from_pnpm_settings,
)
from ossiq.adapters.package_managers.pnpm.writer import (
    catalog_spec_rewrites,
    edit_for_add,
    edit_workspace,
    load_workspace,
    tag_pins,
)
from ossiq.adapters.package_managers.utils import failure_output, find_lockfile_parser
from ossiq.domain.common import RegistryCredential
from ossiq.domain.exceptions import (
    ApplicationError,
    PackageManagerExecutionError,
    PackageManagerLockfileParsingError,
    PackageManagerUpdateIncomplete,
)
from ossiq.domain.packages_manager import PNPM, PNPM_LOCKFILE, PackageManagerType
from ossiq.domain.project import Dependency, Project
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import RangeChange, UpdatePlan, group_range_changes
from ossiq.settings import Settings
from ossiq.tree.builder import NodeKey

logger = logging.getLogger(__name__)

# Every file a pnpm command may rewrite in the project root; a failed run puts all of them back.
PROJECT_FILES = (MANIFEST_FILE, PNPM_LOCKFILE.name, WORKSPACE_FILE)

PNPM_MISSING_HINT = "Install pnpm 10 or newer and put it on PATH. The project files were left as they were."

COOLDOWN_REFUSED_HINT = (
    "pnpm ran with the cooldown period as its minimumReleaseAge. If it refused a release for being too new, "
    "run again with --cooldown-period 0. The project files were left as they were."
)


def fetch_declared_ranges(
    parents: Iterable[NodeKey], settings: Settings, credentials: Mapping[str, RegistryCredential] | None = None
) -> DeclaredRanges:
    """Fetch what each registry package declares for its dependencies, which pnpm-lock.yaml leaves out.

    The solver's hard clauses for transitive packages come from these ranges. Same contract as the
    PyPI enrichment: when the registry cannot answer, return nothing and let the scan carry on
    without transitive constraints. The scan fetches the same documents later, so they come from
    the HTTP cache by then.

    Args:
        parents: The (name, version) of each package to look up.
        settings: Scan settings, for the registry client.
        credentials: What the project's `.npmrc` sends to a registry, by URL prefix.

    Returns:
        {(name, version): {dependency name: declared range}}, optional dependencies included.
    """
    parents = list(parents)
    if not parents:
        return {}
    registry = PackageRegistryApiNpm(settings, credentials)
    try:
        delivered = registry.packages_info_batch(list(dict.fromkeys(name for name, _ in parents))).data
    except (ApplicationError, requests.RequestException) as exc:
        logger.debug("pnpm: declared ranges are unavailable: %s", exc)
        return {}
    # A parent the registry did not return keeps no entry; the others keep theirs.
    return {
        (name, version): {
            **registry.package_version_optional_requires(name, version),
            **registry.package_version_requires(name, version),
        }
        for name, version in parents
        if name in delivered
    }


def fetch_publish_dates(
    copies: Iterable[NodeKey], settings: Settings, credentials: Mapping[str, RegistryCredential] | None = None
) -> dict[NodeKey, datetime]:
    """Fetch when each (name, version) was published, which pnpm-lock.yaml leaves out.

    The scan fetches the same documents, so they come from the HTTP cache by then. A release the
    registry cannot date (a private or unpublished package, a failed request) is left out, so it is
    never treated as young: pnpm then holds it to the age like any other, and refuses it rather than
    letting it through unchecked.

    Args:
        copies: The (name, version) of each release to look up.
        settings: Scan settings, for the registry client.
        credentials: What the project's `.npmrc` sends to a registry, by URL prefix.

    Returns:
        {(name, version): publish time} for every release the registry could date.
    """
    wanted = set(copies)
    if not wanted:
        return {}
    registry = PackageRegistryApiNpm(settings, credentials)
    try:
        registry.packages_info_batch(sorted({name for name, _ in wanted}))
    except (ApplicationError, requests.RequestException) as exc:
        # The batch keeps whatever it did fetch, so only the packages it failed on go undated.
        logger.debug("pnpm: some publish dates are unavailable: %s", exc)
    times = {key: registry.package_version_published(*key) for key in wanted}
    return {key: at for key, at in times.items() if at is not None}


def locked_versions(root: Path) -> dict[str, str]:
    """The installed version of each root dependency; empty for a project not locked yet."""
    lockfile = root / PNPM_LOCKFILE.name
    return root_versions(load_lockfile(lockfile.read_text(encoding="utf-8"))) if lockfile.exists() else {}


def declared_package_manager(project_data: dict) -> str | None:
    """Return the manager name package.json declares, or None when it declares none.

    Reads `packageManager` ("pnpm@10.4.1+sha512...") first, then `devEngines.packageManager`,
    which holds one object or a list of them.

    Args:
        project_data: The decoded package.json.

    Returns:
        The declared manager name, e.g. "pnpm" or "npm".
    """
    declared = project_data.get("packageManager")
    if isinstance(declared, str):
        return declared.partition("@")[0]

    dev_engines = project_data.get("devEngines")
    entry = dev_engines.get("packageManager") if isinstance(dev_engines, dict) else None
    if isinstance(entry, list):
        entry = entry[0] if entry else None
    return entry.get("name") if isinstance(entry, dict) else None


@contextmanager
def restore_on_failure(root: Path) -> Generator[None, None, None]:
    """Put the project files back as they were if the block raises, removing any it created.

    Catches BaseException, not Exception: an install interrupted with Ctrl-C leaves a half-written
    project too. Nothing is swallowed.

    Args:
        root: The project directory.
    """
    before = {name: (root / name).read_bytes() if (root / name).exists() else None for name in PROJECT_FILES}
    try:
        yield
    except BaseException:
        for name, content in before.items():
            if content is None:
                (root / name).unlink(missing_ok=True)
            else:
                (root / name).write_bytes(content)
        raise


def run_pnpm(
    project_path: str, command: str, *args: str, env: Mapping[str, str] | None = None, quiet: bool = False
) -> None:
    """Run `pnpm <command>` in *project_path* without lifecycle scripts.

    Install scripts stay off for every pnpm run OSS IQ makes, so what gets installed cannot run
    code during the install itself. Restoring the project is left to the caller.

    Args:
        project_path: The directory pnpm runs in.
        command: The pnpm command, e.g. "install" or "add".
        *args: Further arguments for the command.
        env: The environment to run in; None inherits this process's. A non-zero exit then points
            at the cooldown in its hint, since a minimumReleaseAge refusal is one of the ways it ends.
        quiet: Keep pnpm's output off the terminal and put it in the error instead.

    Raises:
        PackageManagerExecutionError: pnpm is not installed, or exited non-zero.
    """
    capture: dict[str, Any] = {"capture_output": True, "text": True, "stdin": subprocess.DEVNULL} if quiet else {}
    try:
        subprocess.run(["pnpm", command, "--ignore-scripts", *args], cwd=project_path, check=True, env=env, **capture)
    except FileNotFoundError as exc:
        raise PackageManagerExecutionError("pnpm was not found on PATH", hint=PNPM_MISSING_HINT) from exc
    except subprocess.CalledProcessError as exc:
        hint = None if env is None else COOLDOWN_REFUSED_HINT
        detail = failure_output(exc)
        message = f"pnpm {command} failed (exit {exc.returncode})"
        raise PackageManagerExecutionError(f"{message}:\n{detail}" if detail else message, hint=hint) from exc


def check_targets_landed(root: Path, plan: UpdatePlan) -> None:
    """Raise when the lockfile pnpm just wrote holds a package below the version the plan targets.

    pnpm exits 0 when an override the user wrote, or its release-age fallback, keeps a package below
    the planned version, so a clean exit alone does not mean the plan landed.
    shortcut: a target counts as landed when any copy of it is installed, so a nested copy that
    stayed put beside a moved one goes unreported; check per edge if that hides real misses.

    Args:
        root: The project directory, after the install.
        plan: The plan that was applied.

    Raises:
        PackageManagerUpdateIncomplete: At least one target is not installed.
    """
    copies = installed_copies(load_lockfile((root / PNPM_LOCKFILE.name).read_text(encoding="utf-8")))
    missed = []
    for entry in plan.all_entries:
        have = sorted(version for name, version in copies if name == entry.package_name)
        if any(reaches(version, entry.recommended_version) for version in have):
            continue
        missed.append(f"{entry.display_name} {entry.recommended_version} (installed: {', '.join(have) or 'none'})")
    if missed:
        raise PackageManagerUpdateIncomplete(f"pnpm did not install {'; '.join(missed)}")


def reaches(installed: str, target: str) -> bool:
    """Whether *installed* is *target* or newer; exact equality for a version semver cannot parse."""
    if installed == target:
        return True
    try:
        return semver.Version.parse(installed) >= semver.Version.parse(target)
    except ValueError:
        return False


class PackageManagerJsPnpm(AbstractPackageManagerApi):
    """Package manager adapter for pnpm: reads package.json and pnpm-lock.yaml (lockfile v9)."""

    settings: Settings
    package_manager_type: PackageManagerType = PNPM
    project_path: str
    # `apply` and `add` run pnpm with a minimumReleaseAge, so a package entering the tree is held to the cooldown.
    enforces_cooldown_on_install = True
    supports_upgrade_session = True

    # Lockfile version -> the parser method; v9 is what pnpm 9 to 12 write.
    supported_versions: dict[str, str] = {"lockfileVersion == '9.0'": "parse_lockfile_v9"}

    @staticmethod
    def has_package_manager(project_path: str) -> bool:
        """Detect a pnpm project: what package.json declares wins, pnpm files are the fallback.

        A declaration wins over files because a stale pnpm-lock.yaml in an npm project must not
        hand that project to pnpm. An unreadable package.json is left to the npm adapter.
        """
        root = Path(project_path)
        try:
            data = json.loads((root / MANIFEST_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False

        declared = declared_package_manager(data)
        if declared:
            return declared == "pnpm"
        return (root / PNPM_LOCKFILE.name).exists() or (root / WORKSPACE_FILE).exists()

    @staticmethod
    def registry_url(project_path: str) -> str | None:
        # pnpm reads the same `.npmrc` layers for `registry` as npm does.
        return registry_from_npm_layers(npm_config_layers(Path(project_path), os.environ))

    @staticmethod
    def registry_scopes(project_path: str) -> Mapping[str, str]:
        return npm_scoped_registries(npm_config_layers(Path(project_path), os.environ))

    def registry_credentials(self) -> Mapping[str, RegistryCredential]:
        root = Path(self.project_path)
        layers = npm_config_layers(root, os.environ)
        # pnpm expands no `${VAR}` in the committed project `.npmrc`, where a pull request could point a
        # token line at its own host, so such a line sends nothing. The other layers read as npm reads them.
        layers[PROJECT_LAYER] = {
            key: value for key, value in read_npmrc(root / ".npmrc").items() if "${" not in f"{key}{value}"
        }
        return npm_credentials(layers)

    def __init__(self, project_path: str, settings: Settings):
        super().__init__()
        self.settings = settings
        self.project_path = project_path
        # What the last lockfile read found: the overrides OSS IQ wrote that no installed copy needs.
        self.unneeded_overrides: tuple[str, ...] = ()

    def get_lockfile_parser(self, lockfile_version: str | None) -> Callable[..., Dependency]:
        """Find the parser for a lockfile version.

        Raises:
            PackageManagerLockfileParsingError: No parser handles that version.
        """
        handler_name = find_lockfile_parser(self.supported_versions, {"lockfileVersion": lockfile_version})
        if not handler_name or not hasattr(self, handler_name):
            raise PackageManagerLockfileParsingError(
                f"There's no parser for pnpm lockfile version `{lockfile_version}`"
            )
        return getattr(self, handler_name)

    def parse_lockfile_v9(self, lockfile_data: dict, project_name: str, project_data: dict) -> Dependency:
        """Lockfile parser for pnpm v9.

        Args:
            lockfile_data: The project document of pnpm-lock.yaml.
            project_name: The name of the project's own package.
            project_data: The decoded package.json, for the version and the overrides OSS IQ wrote.
        """
        root = (project_name, project_data.get("version", "0.0.0"))
        declared_ranges = fetch_declared_ranges(
            registry_parents(lockfile_data), self.settings, self.registry_credentials()
        )
        builder = PnpmTreeBuilderV9(lockfile_data, root, declared_ranges)
        ossiq_overrides: dict[str, str] = project_data.get("ossiq:metadata", {}).get("overrides", {})
        dependency_tree = builder.build_graph(project_name, ossiq_overrides)
        if dependency_tree:
            manifest.declare_across_sections(dependency_tree, project_data, builder.resolve_catalog)
        self.unneeded_overrides = builder.unneeded_overrides

        # No dependencies - no analysis, something wrong
        if not dependency_tree or (not dependency_tree.dependencies and not dependency_tree.optional_dependencies):
            raise PackageManagerLockfileParsingError("Could not parse pnpm lockfile")
        return dependency_tree

    def project_info(self) -> Project:
        """Extract dependencies from package.json and, when there is one, pnpm-lock.yaml."""
        root = Path(self.project_path)
        data = json.loads((root / MANIFEST_FILE).read_text(encoding="utf-8"))
        name = data.get("name", root.name)
        lockfile = root / PNPM_LOCKFILE.name

        if lockfile.exists():
            lockfile_data = load_lockfile(lockfile.read_text(encoding="utf-8"))
            parse_lockfile = self.get_lockfile_parser(lockfile_data.get("lockfileVersion"))
            dependency_tree = parse_lockfile(lockfile_data, name, data)
        else:
            dependency_tree = manifest.parse_package_json(data)

        return Project(
            package_manager_type=self.package_manager_type,
            name=name,
            project_path=self.project_path,
            dependency_tree=dependency_tree,
            engine_constraints=declared_engine_floors(data.get("engines"), self.package_manager_type.name),
            has_lockfile=lockfile.exists(),
            declares_esm=data.get("type") == "module",
            unneeded_overrides=self.unneeded_overrides,
        )

    def release_cutoff(self) -> ReleaseCutoff | None:
        """Return the `minimumReleaseAge` cutoff `pnpm install` will enforce for this project.

        Reads what pnpm reads (the environment, `pnpm-workspace.yaml`, the global config), since
        `apply` runs pnpm with this process's environment.
        """
        layers = pnpm_settings_layers(Path(self.project_path), os.environ)
        return release_cutoff_from_pnpm_settings(layers, now=datetime.now(UTC))

    def cooldown_for_install(
        self, days: int, picks: Collection[NodeKey], forced: Collection[NodeKey] = ()
    ) -> InstallCooldown | None:
        """Work out how the next `pnpm` run holds new packages to the cooldown.

        Reads what the run will read: this process's environment, the project's pnpm settings and
        the lockfile as it stands now.

        Args:
            days: The cooldown period; zero or less means none.
            picks: The (name, version) releases the run installs on purpose.
            forced: The `--override` versions among them, exempted even from the project's own rule.

        Returns:
            The environment and the workspace exclusions, or None when the run needs neither.
        """
        if days <= 0 and not forced:
            return None
        root = Path(self.project_path)
        lockfile = root / PNPM_LOCKFILE.name
        if days <= 0:
            # Without a cooldown only an `--override` the project's rule refuses needs anything.
            wanted = set(forced)
        else:
            locked = (
                installed_copies(load_lockfile(lockfile.read_text(encoding="utf-8"))) if lockfile.exists() else set()
            )
            wanted = locked | set(picks)
        return install_cooldown(
            os.environ,
            pnpm_settings_layers(root, os.environ),
            days=days,
            published=fetch_publish_dates(wanted, self.settings, self.registry_credentials()),
            picks=picks,
            forced=forced,
            now=datetime.now(UTC),
        )

    def range_changes(self, plan: UpdatePlan) -> Mapping[str, tuple[RangeChange, ...]]:
        """The ranges `execute_update` rewrites in package.json and in pnpm-workspace.yaml, by entry identity."""
        root = Path(plan.project_path)
        pkg = json.loads((root / MANIFEST_FILE).read_text(encoding="utf-8"))
        workspace_path = root / WORKSPACE_FILE
        workspace = load_workspace(workspace_path.read_text(encoding="utf-8") if workspace_path.exists() else None)
        changes = group_range_changes(
            [
                *((entry, pkg[section][name], spec) for entry, section, name, spec in direct_spec_rewrites(pkg, plan)),
                *((entry, held[name], spec) for entry, held, name, spec in catalog_spec_rewrites(pkg, workspace, plan)),
            ]
        )
        # Every step pins the tags, whatever it moves; a plan with no step writes nothing.
        if plan.all_entries or plan.peer_repairs or plan.unneeded_overrides:
            moved = {entry.identity for entry in plan.direct_entries}
            for holder, name, version in tag_pins(pkg, workspace, locked_versions(root)):
                if name not in moved:
                    changes[name] = (RangeChange(holder[name], version),)
        return changes

    def execute_update(self, plan: UpdatePlan, lock_only: bool = False) -> None:
        """Write the plan into package.json and pnpm-workspace.yaml, then `pnpm install`.

        Direct ranges go to package.json, or to the catalog entry for a `catalog:` dependency;
        transitive picks go to `overrides` in pnpm-workspace.yaml, with the record of what OSS IQ
        wrote kept in package.json. pnpm takes the newest release a range admits, which can be one
        OSS IQ refused, so the install runs with every direct pick pinned exactly; the relaxed ranges
        are then written and locked without moving anything. A failure restores package.json,
        pnpm-lock.yaml and pnpm-workspace.yaml.

        Args:
            plan: The plan to apply.
            lock_only: Write the project files only; node_modules is left alone.

        Raises:
            PackageManagerExecutionError: package.json or pnpm-workspace.yaml cannot be read as
                what they should be, pnpm is missing, or pnpm failed.
            PackageManagerUpdateIncomplete: pnpm succeeded but left some target uninstalled; the
                project files keep what was written.
        """
        root = Path(plan.project_path)
        original_manifest = (root / MANIFEST_FILE).read_text(encoding="utf-8")
        try:
            json.loads(original_manifest)
        except json.JSONDecodeError as exc:
            raise PackageManagerExecutionError(f"package.json is not valid JSON: {exc}") from exc

        workspace_path = root / WORKSPACE_FILE
        original_workspace = workspace_path.read_text(encoding="utf-8") if workspace_path.exists() else None
        load_workspace(original_workspace)  # a file that cannot be edited fails here, before any write

        locked = locked_versions(root)
        with restore_on_failure(root):
            picks = {(entry.package_name, entry.recommended_version) for entry in plan.all_entries}
            forced = {(e.package_name, e.recommended_version) for e in plan.all_entries if e.is_forced}
            cooldown = self.cooldown_for_install(plan.cooldown_period, picks, forced)
            exclusions = cooldown.exclusions if cooldown else ()
            env = cooldown.environ if cooldown else None

            def files_for(written: UpdatePlan) -> tuple[str, str | None]:
                pkg = json.loads(original_manifest)
                apply_direct_specs(pkg, written)
                add_peer_repairs(pkg, written)
                workspace_text = edit_workspace(original_workspace, pkg, written, exclusions, locked)
                return json.dumps(pkg, indent=2) + "\n", workspace_text

            def write(files: tuple[str, str | None]) -> None:
                manifest_text, workspace_text = files
                if workspace_text is not None:
                    workspace_path.write_text(workspace_text, encoding="utf-8")
                (root / MANIFEST_FILE).write_text(manifest_text, encoding="utf-8")

            pinned, relaxed = files_for(dataclasses.replace(plan, pin_all=True)), files_for(plan)
            write(pinned)
            lock_flag = ["--lockfile-only"] if lock_only else []
            run_pnpm(
                plan.project_path,
                "install",
                "--no-frozen-lockfile",
                *lock_flag,
                env=env,
                quiet=lock_only or not self.settings.verbose,
            )
            if relaxed != pinned:
                write(relaxed)
                run_pnpm(plan.project_path, "install", "--no-frozen-lockfile", "--lockfile-only", env=env, quiet=True)
        # Outside the restore: the install succeeded, so what did land stays.
        check_targets_landed(root, plan)

    def snapshot_files(self) -> tuple[str, ...]:
        """The manifest, the lockfile and pnpm-workspace.yaml, where overrides and catalogs live."""
        return PROJECT_FILES

    def sync_environment(self, installed_set: str | None = None) -> None:
        """Run `pnpm install --frozen-lockfile` so node_modules matches the lockfile as it is on disk."""
        run_pnpm(self.project_path, "install", "--frozen-lockfile", quiet=not self.settings.verbose)

    def install_package(self, package_name: str, version: str | None = None) -> int:
        """Run `pnpm add` for a package. Restores package.json, pnpm-lock.yaml and pnpm-workspace.yaml on failure.

        `pnpm add <spec>` edits package.json itself, so there is no OSS IQ-side write to validate
        first, only the outcome of the run to guard. The run holds what the package drags in to the
        cooldown. The package itself is exempt when `version` is an exact release, since OSS IQ or the
        user chose that one; a range or tag is left to pnpm's own pick.

        Raises:
            PackageManagerExecutionError: pnpm is missing, or exited non-zero.
        """
        spec = f"{package_name}@{version}" if version else package_name
        picks = {(package_name, version)} if version and semver.Version.is_valid(version) else set()
        cooldown = self.cooldown_for_install(self.settings.cooldown_period, picks)
        root = Path(self.project_path)
        with restore_on_failure(root):
            workspace_path = root / WORKSPACE_FILE
            original = workspace_path.read_text(encoding="utf-8") if workspace_path.exists() else None
            manifest_path = root / MANIFEST_FILE
            pkg = json.loads(manifest_path.read_text(encoding="utf-8"))
            declared = json.dumps(pkg)
            exclusions = cooldown.exclusions if cooldown else ()
            workspace_text = edit_for_add(original, pkg, exclusions, locked_versions(root))
            if workspace_text is not None:
                workspace_path.write_text(workspace_text, encoding="utf-8")
            if json.dumps(pkg) != declared:
                manifest_path.write_text(json.dumps(pkg, indent=2) + "\n", encoding="utf-8")
            run_pnpm(self.project_path, "add", spec, env=cooldown.environ if cooldown else None)
        return 0

    def __repr__(self) -> str:
        return f"{self.package_manager_type.name} Package Manager"
