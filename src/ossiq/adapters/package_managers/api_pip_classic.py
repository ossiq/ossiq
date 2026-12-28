"""
Support for classic pip requirements.txt files (without pyproject.toml).

This adapter handles legacy Python projects that use simple requirements.txt
files with pinned versions (package==version format).
"""

from __future__ import annotations

import dataclasses
import logging
import os
import re
import shutil
import subprocess
import tempfile
from collections import namedtuple
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.adapters.package_managers.api_pypi import pypi_credentials
from ossiq.adapters.package_managers.api_uv import PackageManagerPythonUv
from ossiq.adapters.package_managers.npm.settings import expand_npm_env
from ossiq.adapters.package_managers.pip.settings import pip_index_url, pip_indexes, pip_release_cutoff
from ossiq.adapters.package_managers.pypi_logins import pip_keyring_lookup
from ossiq.adapters.package_managers.utils import failure_output
from ossiq.domain.common import CapReach, PypiIndex, RegistryCredential
from ossiq.domain.exceptions import (
    PackageManagerExecutionError,
    PackageManagerLockfileParsingError,
)
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.packages_manager import PIP_CLASSIC, PackageManagerType
from ossiq.domain.project import ConstraintSource, Dependency, Project
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import RangeChange, UpdateEntry, UpdatePlan, group_range_changes
from ossiq.domain.version import classify_pypi_specifier, normalize_version
from ossiq.settings import Settings
from ossiq.solver.pep508 import applicable_requirements
from ossiq.solver.range_widening import lower_bounds_first

logger = logging.getLogger(__name__)

PipClassicProject = namedtuple("PipClassicProject", ["manifest"])
# `-i URL`, `--index-url URL`, `--index-url=URL` and `--extra-index-url URL`: what pip takes from a requirements file.
INDEX_OPTION_PATTERN = re.compile(r"^(-i|--index-url|--extra-index-url)(?:\s+|=)(\S+)")
# Every requirements file option that says where pip gets packages from.
SOURCE_OPTION_PATTERN = re.compile(r"\s*(-i|-f|--(index-url|extra-index-url|find-links|no-index|trusted-host))(\s|=|$)")

# Compiled regex patterns for performance (avoid recompilation in loops)
# Matches lines to skip: pip options (except -c, handled separately), VCS deps, URL deps
_SKIP_LINE_PATTERN = re.compile(
    r"^("
    r"-(?!c(?:\s|$))[a-z\-]|"  # Pip options except -c (e.g. -e, --editable, -r, --requirement)
    r"(git|hg|svn|bzr)\+|"  # VCS dependencies (git+, hg+, svn+, bzr+)
    r"(https?|file)://"  # URL dependencies (http://, https://, file://)
    r")",
    re.IGNORECASE,
)
# Matches -c <file> constraint file directives
_CONSTRAINT_FILE_PATTERN = re.compile(r"^-c\s+(.+)$", re.IGNORECASE)
# General requirement pattern: name[extras] + any PEP 440 specifier(s)
#   group 1 — package base name
#   group 2 — optional [extras] (including brackets)
#   group 3 — optional version specifier(s), e.g. "==2.31.0" or ">=2.0,<3.0"
_REQUIREMENT_PATTERN = re.compile(
    r"^([a-zA-Z0-9._\-]+)"
    r"(\[[^\]]+\])?"
    r"\s*((?:==|!=|>=|<=|~=|>|<)[^,\s;]+(?:\s*,\s*(?:==|!=|>=|<=|~=|>|<)[^,\s;]+)*)?"
)


PIP_MISSING_HINT = (
    "Activate the virtual environment the project installs into, or put pip on PATH. "
    "The project files were left as they were."
)


def requirements_indexes(manifest: str, environ: Mapping[str, str]) -> list[PypiIndex]:
    """Return the index options of a requirements file, with `${VAR}` expanded as pip does.

    pip reads these as it reads its command line: `--index-url` beats the config's, and the extras
    add to its. An unset variable stays as written, so the error names it: one in the address stops
    the scan, one in the login comes back with the refused index.

    shortcut: only this file's own lines. A `-r` include is not followed, as the rest of this adapter
    does not follow it.

    Args:
        manifest: Path to the requirements.txt.
        environ: The environment pip will run with.
    """
    try:
        lines = Path(manifest).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    found: list[PypiIndex] = []
    for line in lines:
        if not (match := INDEX_OPTION_PATTERN.match(line.strip())):
            continue
        option, raw = match.groups()
        found.append(
            PypiIndex(
                expand_npm_env(raw, environ), f"`{option}` in requirements.txt", default=option != "--extra-index-url"
            )
        )
    return found


def requirement_name(line: str) -> str | None:
    """Return the normalised name a requirements.txt line starts with; None for comments and blanks."""
    match = _REQUIREMENT_PATTERN.match(line.lstrip())
    return normalize_dist_name(match.group(1)) if match else None


def rewrite_requirement(line: str, specs: Mapping[str, str]) -> str:
    """Return the requirement line with its version specifier swapped for the one *specs* gives its package.

    A bare name gets the specifier after its extras. Markers, comments and the line ending stay as
    they were, and a line naming no package in *specs* comes back unchanged.
    """
    stripped = line.lstrip()
    match = _REQUIREMENT_PATTERN.match(stripped)
    spec = specs.get(normalize_dist_name(match.group(1))) if match else None
    if match is None or spec is None:
        return line
    name_end = match.end(2) if match.group(2) else match.end(1)
    start, end = match.span(3) if match.group(3) is not None else (name_end, name_end)
    offset = len(line) - len(stripped)
    return line[: offset + start] + spec + line[offset + end :]


def require_pip() -> None:
    """Raise when pip is not on PATH.

    Raises:
        PackageManagerExecutionError: pip is not on PATH.
    """
    if shutil.which("pip") is None:
        raise PackageManagerExecutionError("pip was not found on PATH", hint=PIP_MISSING_HINT)


def run_pip(project_path: str, *args: str, command: str = "install", quiet: bool = False) -> None:
    """Run `pip <command> *args*` in *project_path*.

    Args:
        project_path: The directory pip runs in.
        *args: Further arguments for the command.
        command: The pip command.
        quiet: Keep pip's output off the terminal and put it in the error instead.

    Raises:
        PackageManagerExecutionError: pip is not on PATH, or exited non-zero; the message carries pip's reason.
    """
    require_pip()
    # pip's refusal is captured: it is the only explanation the caller can show.
    capture: dict[str, Any] = {"stdout": subprocess.PIPE, "stdin": subprocess.DEVNULL} if quiet else {}
    try:
        subprocess.run(
            ["pip", command, *args], cwd=project_path, check=True, stderr=subprocess.PIPE, text=True, **capture
        )
    except subprocess.CalledProcessError as exc:
        detail = failure_output(exc)
        message = f"pip {command} failed (exit {exc.returncode})"
        raise PackageManagerExecutionError(f"{message}:\n{detail}" if detail else message) from exc


def pip_freeze(project_path: str) -> str:
    """The installed packages as `name==version` lines, from `pip list --format=freeze`.

    Raises:
        PackageManagerExecutionError: pip is not on PATH, or exited non-zero.
    """
    require_pip()
    try:
        done = subprocess.run(
            ["pip", "list", "--format=freeze"], cwd=project_path, check=True, capture_output=True, text=True
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip()
        message = f"pip list failed (exit {exc.returncode})"
        raise PackageManagerExecutionError(f"{message}:\n{detail}" if detail else message) from exc
    return done.stdout


def parse_freeze(text: str) -> dict[str, tuple[str, str]]:
    """Read `name==version` lines into `{canonical name: (name as pip prints it, version)}`.

    A line of any other shape (an editable install, a direct URL) is left out: `pip list` prints those
    as `name==version` too, so only a hand-written text has them.
    """
    found: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        name, separator, version = line.strip().partition("==")
        if separator and name and version:
            found[normalize_dist_name(name)] = (name, version)
    return found


class PackageManagerPythonPipClassic(AbstractPackageManagerApi):
    """
    Package Manager adapter for classic pip requirements.txt files.

    Supports simple pinned dependency format (package==version).
    Does not require pyproject.toml.
    """

    settings: Settings
    package_manager_type: PackageManagerType = PIP_CLASSIC
    project_path: str
    # requirements.txt is snapshotted and `installed_set` saves what pip has installed, so a step rolls back.
    supports_upgrade_session = True
    # No lockfile holds the version a step picked, so a wider range would let a fresh install go past it.
    default_cap_reach = CapReach.VERSION

    @staticmethod
    def project_files(project_path: str) -> PipClassicProject:
        return PipClassicProject(manifest=os.path.join(project_path, PIP_CLASSIC.primary_manifest.name))

    @staticmethod
    def has_package_manager(project_path: str) -> bool:
        """
        Detect that classic pip requirements.txt is used in a project_path.
        Only requires requirements.txt to be present.
        """
        project_files = PackageManagerPythonPipClassic.project_files(project_path)
        return os.path.exists(project_files.manifest)

    @staticmethod
    def config_indexes(project_path: str) -> list[PypiIndex]:
        """The indexes the requirements file names, then the ones pip's own config does."""
        manifest = PackageManagerPythonPipClassic.project_files(project_path).manifest
        return [*requirements_indexes(manifest, os.environ), *pip_indexes(project_path)]

    @staticmethod
    def registry_url(project_path: str) -> str | None:
        manifest = PackageManagerPythonPipClassic.project_files(project_path).manifest
        default = next((index.url for index in requirements_indexes(manifest, os.environ) if index.default), None)
        return default or pip_index_url(project_path)

    @staticmethod
    def extra_index_urls(project_path: str) -> list[str]:
        return [index.url for index in PackageManagerPythonPipClassic.config_indexes(project_path) if not index.default]

    def registry_credentials(self) -> Mapping[str, RegistryCredential]:
        return pypi_credentials(
            self.config_indexes(self.project_path), os.environ, keyring=pip_keyring_lookup(self.project_path)
        )

    def __init__(self, project_path: str, settings: Settings):
        super().__init__()
        self.settings = settings
        self.project_path = project_path

    def release_cutoff(self) -> ReleaseCutoff | None:
        """Return the `uploaded-prior-to` cutoff pip will enforce, so OSS IQ never recommends a release pip refuses."""
        return pip_release_cutoff(self.project_path, now=datetime.now(UTC))

    def read_requirements_lines(self, manifest_path: str) -> list[str]:
        """
        Read and return lines from requirements.txt file.

        Args:
            manifest_path: Path to requirements.txt file

        Returns:
            List of lines from the file

        Raises:
            PackageManagerLockfileParsingError: If file not found or decode fails
        """
        try:
            with open(manifest_path, encoding="utf-8") as f:
                return f.readlines()
        except FileNotFoundError as e:
            raise PackageManagerLockfileParsingError(f"requirements.txt not found at {manifest_path}") from e
        except UnicodeDecodeError as e:
            raise PackageManagerLockfileParsingError(f"Failed to decode requirements.txt: {e}") from e

    @staticmethod
    def parse_requirement(line: str) -> tuple[str, list[str] | None, str | None] | None:
        """
        Extract package spec, extras, and full version specifier from a requirement line.

        Args:
            line: Preprocessed requirement line (comments and whitespace already stripped)

        Returns:
            Tuple of (package_spec_with_extras, extras, version_spec) where:
                - package_spec_with_extras includes the raw extras bracket, e.g. "requests[security]"
                - extras is a parsed list like ["security", "tests"], or None
                - version_spec is the full specifier string like "==2.31.0" or ">=2.0,<3.0", or None
            Returns None if the line does not match a valid package requirement.

        Examples:
            "requests==2.31.0"            -> ("requests",           None,               "==2.31.0")
            "Django[extra]==4.2.0"        -> ("Django[extra]",      ["extra"],          "==4.2.0")
            "httpx[http2]>=0.24,<1.0"     -> ("httpx[http2]",       ["http2"],          ">=0.24,<1.0")
            "requests[sec,tests]>=2.28.0" -> ("requests[sec,tests]",["sec", "tests"],   ">=2.28.0")
            "package~=1.2"               -> ("package",            None,               "~=1.2")
            "bare-package"               -> ("bare-package",        None,               None)
        """
        match = _REQUIREMENT_PATTERN.match(line)
        if not match:
            return None
        base_name = match.group(1)
        extras_raw = match.group(2)  # e.g. "[security,tests]" or None
        version_spec = match.group(3) or None  # e.g. "==2.31.0" or None
        extras = [e.strip() for e in extras_raw[1:-1].split(",")] if extras_raw else None
        package_spec = base_name + (extras_raw or "")
        return package_spec, extras, version_spec

    @staticmethod
    def load_constraint_file(
        path: str, constraint_ranges: dict[str, list[str]], visited: set[str] | None = None
    ) -> None:
        """
        Read a pip constraints file and accumulate each package's specifiers into constraint_ranges.

        Handles recursive -c includes with a visited-file guard to prevent infinite loops. pip
        intersects every range with each requirement on the package, so the ranges are what bound a
        recommendation; a bare name maps to an empty list.
        shortcut: markers are ignored, so a range binds on every platform; honour them if one over-blocks.
        """
        if visited is None:
            visited = set()
        abs_path = os.path.realpath(path)
        if abs_path in visited:
            return
        visited.add(abs_path)

        try:
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
        except (FileNotFoundError, UnicodeDecodeError):
            return  # Silently skip unreadable constraint files

        for raw_line in lines:
            line = raw_line.split("#")[0].strip()
            if not line:
                continue
            # Recurse into nested -c includes
            c_match = _CONSTRAINT_FILE_PATTERN.match(line)
            if c_match:
                nested_path = os.path.join(os.path.dirname(path), c_match.group(1).strip())
                PackageManagerPythonPipClassic.load_constraint_file(nested_path, constraint_ranges, visited)
                continue
            # Skip all other pip options and non-package lines
            if _SKIP_LINE_PATTERN.match(line):
                continue
            try:
                req = Requirement(line)
            except InvalidRequirement:
                continue
            found = constraint_ranges.setdefault(normalize_dist_name(req.name), [])
            if req.specifier:
                found.append(str(req.specifier))

    def constraint_file_ranges(self) -> dict[str, list[str]]:
        """{normalised name: [specifier, ...]} from every `-c` file requirements.txt names."""
        manifest = self.project_files(self.project_path).manifest
        ranges: dict[str, list[str]] = {}
        for line in self.read_requirements_lines(manifest):
            c_match = _CONSTRAINT_FILE_PATTERN.match(line.split("#")[0].strip())
            if c_match:
                self.load_constraint_file(os.path.join(os.path.dirname(manifest), c_match.group(1).strip()), ranges)
        return ranges

    def installer_caps(self) -> dict[str, str]:
        """Return the `-c` files' ranges as {normalised name: range}."""
        return {name: ",".join(specs) for name, specs in self.constraint_file_ranges().items() if specs}

    def parse_requirements_txt(self) -> dict[str, Dependency]:
        """
        Parse requirements.txt for versioned dependencies.

        Handles any PEP 440 specifier (==, >=, ~=, !=, compound ranges, etc.) and
        preserves PyPI extras (e.g. requests[security]) as a structured list.
        Skips bare package names (no version specifier), editable installs, VCS and
        URL dependencies. Follows -c <file> constraint directives and records each
        constrained package's range as `ConstraintSource.constraint_range`.

        Returns:
            Dictionary of dependencies {package_name: Dependency}
        """
        project_files = self.project_files(self.project_path)
        dependencies: dict[str, Dependency] = {}
        constraint_ranges = self.constraint_file_ranges()

        lines = self.read_requirements_lines(project_files.manifest)

        for line in lines:
            # Remove inline comments
            if "#" in line:
                line = line.split("#")[0].strip()

            if not line:
                continue

            # -c <file> lines were read by constraint_file_ranges; intercepted before the general skip pattern
            if _CONSTRAINT_FILE_PATTERN.match(line):
                continue

            if _SKIP_LINE_PATTERN.match(line):
                continue

            parsed = self.parse_requirement(line)
            if not parsed:
                continue

            package_spec, extras, version_spec = parsed

            if not version_spec:
                # Bare package name with no version specifier — skip
                continue

            package_name = normalize_dist_name(package_spec)

            # Best-effort installed version: exact for ==, lower bound for ranges
            version = normalize_version(version_spec)

            if not package_name or not version:
                continue

            dependencies[package_name] = Dependency(
                name=package_spec,  # preserve original name with extras
                canonical_name=package_name,
                version_installed=version,
                version_defined=version_spec,  # full specifier including operator(s)
                extras=extras,
                categories=[],
                constraint_info=ConstraintSource(
                    type=classify_pypi_specifier(version_spec),
                    source_file="requirements.txt",
                ),
            )

        # Second pass: a constrained requirement keeps its own classification, since its line is still
        # the user's to rewrite; the cap bounds the pick (the strategy gate) and the solver (its parents' specs).
        for pkg_name, dep in dependencies.items():
            ranges = constraint_ranges.get(normalize_dist_name(pkg_name))
            if ranges is None:
                continue
            dep.parent_constraints.extend(ranges)
            dep.constraint_info = dataclasses.replace(dep.constraint_info, constraint_range=",".join(ranges) or None)

        return dependencies

    def enrich_and_build_tree(self, dependencies: dict[str, Dependency]) -> dict[str, Dependency]:
        """Fetch requires_dist for all packages, build parent->child edges,
        and return only true root packages (not required by any other listed package).
        """
        if not dependencies:
            return {}

        pkg_lookup: dict[str, Dependency] = {dep.canonical_name: dep for dep in dependencies.values()}

        packages = [(dep.canonical_name, dep.version_installed) for dep in dependencies.values()]
        registry = PackageRegistryApiPypi(self.settings, self.registry_credentials())
        requires_dist_map = registry.fetch_requires_dist(packages)

        is_child: set[str] = set()

        for dep in dependencies.values():
            raw = requires_dist_map.get((dep.canonical_name, dep.version_installed), [])
            spec_map = applicable_requirements(raw, dep.extras or ())
            for norm_name, specifier in spec_map.items():
                child = pkg_lookup.get(norm_name)
                if child is None or child.canonical_name == dep.canonical_name:
                    continue
                if child.version_defined is None and specifier:
                    child.version_defined = specifier
                    child.constraint_info = ConstraintSource(
                        type=classify_pypi_specifier(specifier),
                        source_file=child.constraint_info.source_file,
                    )
                dep.dependencies[child.canonical_name] = child
                is_child.add(child.canonical_name)

        return {name: dep for name, dep in dependencies.items() if dep.canonical_name not in is_child}

    def project_info(self) -> Project:
        """
        Extract project dependencies from requirements.txt.

        Since requirements.txt doesn't distinguish between main and optional
        dependencies, all dependencies are treated as main dependencies.
        """
        # Parse dependencies from requirements.txt
        dependencies = self.parse_requirements_txt()

        # Project name: fallback to directory basename
        project_package_name = os.path.basename(self.project_path)

        root_deps = self.enrich_and_build_tree(dependencies) if not self.settings.skip_pypi_enrichment else dependencies

        dependency_tree = Dependency(
            name=project_package_name,
            canonical_name=project_package_name,
            version_installed="",  # Not applicable for the project itself
            dependencies=root_deps,
            optional_dependencies={},
        )

        return Project(
            package_manager_type=self.package_manager_type,
            name=project_package_name,
            project_path=self.project_path,
            dependency_tree=dependency_tree,
            has_lockfile=False,
        )

    def direct_spec_rewrites(self, plan: UpdatePlan) -> Iterator[tuple[UpdateEntry, str, str]]:
        """Yield (entry, declared specifier, final specifier) for each requirement *plan* rewrites."""
        for entry in plan.direct_entries:
            new_spec = PackageManagerPythonUv.resolve_direct_specifier(entry, plan.pin_all, plan.cap_reach)
            if new_spec != entry.version_defined:
                yield entry, entry.version_defined or "", new_spec or f"=={entry.recommended_version}"

    def range_changes(self, plan: UpdatePlan) -> Mapping[str, tuple[RangeChange, ...]]:
        """The ranges `execute_update` rewrites in requirements.txt, by entry identity."""
        return group_range_changes(
            (entry, lower_bounds_first(declared.split(",")), new_spec)
            for entry, declared, new_spec in self.direct_spec_rewrites(plan)
        )

    def execute_update(self, plan: UpdatePlan, lock_only: bool = False) -> None:
        """Rewrite the direct requirements that have to move, then pip install with the plan as constraints.

        A constraint cannot override an `==` pin in requirements.txt, so a pin that moves is rewritten
        in the file; the constraints file carries the rest of the plan (ranges and transitive packages).
        With `lock_only`, pip only resolves (`--dry-run`): requirements.txt is written, nothing is installed.

        Raises:
            PackageManagerExecutionError: pip is missing or exited non-zero; requirements.txt is put back as it was.
        """
        manifest_path = Path(plan.project_path) / "requirements.txt"
        original_content = manifest_path.read_text(encoding="utf-8")
        specs = {
            normalize_dist_name(entry.package_name): new_spec for entry, _, new_spec in self.direct_spec_rewrites(plan)
        }
        content = "".join(rewrite_requirement(line, specs) for line in original_content.splitlines(keepends=True))
        if content != original_content:
            manifest_path.write_text(content, encoding="utf-8")

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as f:
            for entry in plan.all_entries:
                f.write(f"{entry.package_name}=={entry.recommended_version}\n")
            constraints_path = f.name
        try:
            trial = ["--dry-run", "--quiet"] if lock_only else []
            run_pip(
                plan.project_path,
                *trial,
                "-r",
                "requirements.txt",
                "-c",
                constraints_path,
                quiet=lock_only or not self.settings.verbose,
            )
        except PackageManagerExecutionError:
            manifest_path.write_text(original_content, encoding="utf-8")
            raise
        finally:
            os.unlink(constraints_path)

    def install_package(self, package_name: str, version: str | None = None) -> int:
        """Pip install a package, then record it in requirements.txt: its line re-pinned, or a new one added.

        Raises:
            PackageManagerExecutionError: pip is missing or exited non-zero; requirements.txt is not touched.
        """
        spec = f"=={version}" if version else ""
        run_pip(self.project_path, f"{package_name}{spec}")
        manifest_path = Path(self.project_files(self.project_path).manifest)
        content = manifest_path.read_text(encoding="utf-8")
        name = normalize_dist_name(package_name)
        lines = content.splitlines(keepends=True)
        if any(requirement_name(line) == name for line in lines):
            if spec:
                manifest_path.write_text(
                    "".join(rewrite_requirement(line, {name: spec}) for line in lines), encoding="utf-8"
                )
        else:
            separator = "\n" if content and not content.endswith("\n") else ""
            manifest_path.write_text(f"{content}{separator}{package_name}{spec}\n", encoding="utf-8")
        return 0

    def installed_set(self) -> str:
        """The installed packages as `pip list` prints them: pip has no lockfile that says what a rollback restores."""
        return pip_freeze(self.project_path)

    def sync_environment(self, installed_set: str | None = None) -> None:
        """Make the installed packages what *installed_set* lists: uninstall what was added, reinstall what changed.

        Args:
            installed_set: What `installed_set()` returned when the files being restored were snapshotted.

        Raises:
            PackageManagerExecutionError: There is no saved list, pip is missing, or pip exited non-zero.
        """
        if installed_set is None:
            raise PackageManagerExecutionError("No list of the installed packages was saved to restore.")
        wanted = parse_freeze(installed_set)
        current = parse_freeze(pip_freeze(self.project_path))
        added = [name for key, (name, _) in current.items() if key not in wanted]
        changed = [
            f"{name}=={version}" for key, (name, version) in wanted.items() if current.get(key, ("", ""))[1] != version
        ]
        if added:
            run_pip(self.project_path, "-y", *added, command="uninstall", quiet=not self.settings.verbose)
        if changed:
            # In a file, with the project's index lines: without them pip asks its default index for a private name.
            manifest = Path(self.project_files(self.project_path).manifest).read_text(encoding="utf-8")
            sources = [line for line in manifest.splitlines() if SOURCE_OPTION_PATTERN.match(line)]
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as f:
                f.write("\n".join([*sources, *changed]) + "\n")
            try:
                # Everything the list names is put back, so what a package needs is already in `changed`.
                run_pip(self.project_path, "--no-deps", "-r", f.name, quiet=not self.settings.verbose)
            finally:
                os.unlink(f.name)

    def __repr__(self):
        return f"{self.package_manager_type.name} Package Manager"
