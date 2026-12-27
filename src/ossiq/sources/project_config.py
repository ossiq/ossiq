"""Find and read the project's `.ossiq.yaml`, the policy a team commits next to its manifest."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.protocols import Validator
from ruamel.yaml.comments import CommentedMap, CommentedSeq

from ossiq.adapters.package_managers.pnpm.writer import append_entry, dump_workspace, round_trip_yaml
from ossiq.domain.common import CapReach
from ossiq.domain.exceptions import InvalidPolicyFile
from ossiq.domain.gate import GateConfig
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.policy import Policy, PolicyException, PolicyRule
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.provenance import SourceLevel, TrustTier
from ossiq.domain.update_plan import ConfigHold
from ossiq.settings import Settings

CONFIG_FILE_NAME = ".ossiq.yaml"
SUPPORTED_VERSION = 1
SCHEMA_FILE = "project_config_v1.schema.json"


class DateAsStringLoader(yaml.SafeLoader):
    """A SafeLoader that leaves `2027-01-31` a string, so the schema's `format: date` judges it."""


DateAsStringLoader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


@cache
def schema_validator() -> Validator:
    """The validator for the bundled schema; built once, since the schema never changes at runtime."""
    schema = json.loads(files("ossiq.data").joinpath(SCHEMA_FILE).read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def find_project_config(project_path: Path) -> Path | None:
    """Find the `.ossiq.yaml` that governs a project.

    Walks from the project up through its parents so a monorepo's root file covers its packages. The
    walk ends at the first directory that holds a `.git`, so a file outside the repository is never read.

    Args:
        project_path: The directory being scanned.

    Returns:
        The file's path, or None when there is none.
    """
    start = project_path.resolve()
    for directory in (start, *start.parents):
        candidate = directory / CONFIG_FILE_NAME
        if candidate.is_file():
            return candidate
        if (directory / ".git").exists():
            return None
    return None


def read_project_config(path: Path) -> Mapping[str, Any]:
    """Read and validate a `.ossiq.yaml`.

    Args:
        path: The file to read.

    Returns:
        The document, checked against the schema.

    Raises:
        InvalidPolicyFile: The file cannot be read, is not valid YAML, or breaks the schema.
    """
    try:
        raw = yaml.load(path.read_text(encoding="utf-8"), Loader=DateAsStringLoader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise InvalidPolicyFile(f"{path}: {error}") from error

    if not isinstance(raw, Mapping):
        raise InvalidPolicyFile(f"{path}: expected a mapping with a `version` key at the top level.")
    if raw.get("version") != SUPPORTED_VERSION:
        raise InvalidPolicyFile(
            f"{path}: version {raw.get('version')!r} is not supported.",
            hint=f"This OSS IQ reads `version: {SUPPORTED_VERSION}`. Upgrade OSS IQ if the file is newer.",
        )

    problems = [
        f"{'.'.join(str(part) for part in error.absolute_path) or '(top level)'}: {error.message}"
        for error in sorted(schema_validator().iter_errors(raw), key=lambda e: [str(p) for p in e.absolute_path])
    ]
    if problems:
        raise InvalidPolicyFile(f"{path}:\n  " + "\n  ".join(problems))
    return raw


def load_project_policy(path: Path, today: date) -> tuple[Policy, list[str]]:
    """Read a policy file.

    Args:
        path: The `.ossiq.yaml` to read.
        today: The date an exception's `expires` is judged against.

    Returns:
        The policy, and one warning for each exception that has expired and was therefore left out.

    Raises:
        InvalidPolicyFile: The file cannot be read, is not valid YAML, or breaks the schema.
    """
    return build_policy(read_project_config(path).get("policy") or {}, today, path)


@dataclass(frozen=True)
class UpgradeConfig:
    """The project's `upgrade:` block: the defaults for `ossiq upgrade start` (a flag on the command line
    beats them) and the packages every plan leaves out."""

    limit: int | None = None
    test_command: str | None = None
    holds: tuple[ConfigHold, ...] = ()
    raise_caps_to: CapReach | None = None
    """How far a widened range's cap rises; None leaves it to the package manager's default."""


def load_upgrade_config(project_path: Path) -> UpgradeConfig:
    """Read the `upgrade:` block of the project's `.ossiq.yaml`.

    Args:
        project_path: The directory being upgraded.

    Returns:
        The defaults it sets; empty when there is no file or no block.

    Raises:
        InvalidPolicyFile: The file exists but cannot be read or breaks the schema.
    """
    path = find_project_config(project_path)
    if path is None:
        return UpgradeConfig()
    block = read_project_config(path).get("upgrade") or {}
    holds = tuple(ConfigHold(hold["package"], hold["reason"]) for hold in block.get("holds", ()))
    reach = block.get("raise-caps-to")
    return UpgradeConfig(
        limit=block.get("limit"),
        test_command=block.get("test-command"),
        holds=holds,
        raise_caps_to=CapReach(reach) if reach else None,
    )


def append_hold(project_path: Path, hold: ConfigHold) -> Path:
    """Record `hold` under `upgrade.holds` in the project's `.ossiq.yaml`, creating the file when there is none.

    An entry for the same package takes the new reason instead of being repeated. Comments survive.

    Args:
        project_path: The directory being upgraded.
        hold: The package to hold, and why.

    Returns:
        The file written.

    Raises:
        InvalidPolicyFile: The file exists but cannot be read or breaks the schema.
    """
    path = find_project_config(project_path) or project_path / CONFIG_FILE_NAME
    if path.is_file():
        read_project_config(path)  # refuses a broken file before any of it is rewritten
        document = round_trip_yaml().load(path.read_text(encoding="utf-8"))
    else:
        document = CommentedMap(version=SUPPORTED_VERSION)
    if document.get("upgrade") is None:
        append_entry(document, "upgrade", CommentedMap())
    upgrade = document["upgrade"]
    if upgrade.get("holds") is None:
        append_entry(upgrade, "holds", CommentedSeq())
    name = normalize_dist_name(hold.package)
    existing = next((entry for entry in upgrade["holds"] if normalize_dist_name(entry["package"]) == name), None)
    if existing is None:
        upgrade["holds"].append(CommentedMap(package=hold.package, reason=hold.reason))
    else:
        existing["reason"] = hold.reason
    # Rendered whole before writing, so a failed dump cannot leave the user's file cut short.
    path.write_text(dump_workspace(document), encoding="utf-8")
    return path


def load_http_pool_size(path: Path) -> int | None:
    """Read `http.pool-size` from a `.ossiq.yaml`.

    Args:
        path: The file to read.

    Returns:
        The connections to keep open per server, or None when the file sets none.

    Raises:
        InvalidPolicyFile: The file cannot be read or breaks the schema.
    """
    return (read_project_config(path).get("http") or {}).get("pool-size")


def routed_globs(settings: Settings) -> tuple[str, ...]:
    """Return globs over the packages the project's config sends to a registry other than the default one.

    That is every npm scope routed elsewhere, and every PyPI package pinned to an index other than the
    default. Their packages live somewhere the public services have never heard of.
    """
    npm = (f"{scope}/*" for scope, url in settings.npm_scoped_registries.items() if url != settings.npm_registry_url)
    pypi = (name for name, url in settings.pypi_package_indexes.items() if url != settings.pypi_simple_url)
    return (*npm, *pypi)


def load_private_names(path: Path | None, settings: Settings) -> PrivateNames:
    """Decide which packages are private, from `registries` in a `.ossiq.yaml` and from how packages are routed.

    A package routed to a registry other than the default one is private without being listed. A scan
    clears the ones that turn out to be public mirrors (`PrivateNames.mirrored`), and `public-packages`
    clears the ones the project says are public; a name under `private-packages` is never cleared.

    Args:
        path: The `.ossiq.yaml` to read, or None when the project has none.
        settings: The run settings, with the registries the project's config routes packages to.

    Returns:
        The private names and the services that may still receive them.

    Raises:
        InvalidPolicyFile: The file cannot be read or breaks the schema.
    """
    registries = (read_project_config(path).get("registries") or {}) if path else {}
    return PrivateNames(
        patterns=tuple(registries.get("private-packages", ())),
        routed=routed_globs(settings),
        public=tuple(registries.get("public-packages", ())),
        # shortcut: "github" is accepted and ignored, so old configs load; drop it from the schema at the next major.
        shared_with=frozenset(
            EgressService(service) for service in registries.get("share-private-names-with", ()) if service != "github"
        ),
    )


def load_gate_config(path: Path | None) -> GateConfig:
    """Read the `gate:` block of a `.ossiq.yaml`.

    Args:
        path: The `.ossiq.yaml` to read, or None when the project has none.

    Returns:
        The gate settings; empty when there is no file or no block.

    Raises:
        InvalidPolicyFile: The file cannot be read, breaks the schema, or lists one signal in both
            `block` and `warn`.
    """
    gate = (read_project_config(path).get("gate") or {}) if path else {}
    block, warn = frozenset(gate.get("block", ())), frozenset(gate.get("warn", ()))
    # The schema cannot say that two lists are disjoint, and one of them would silently win.
    if both := sorted(block & warn):
        raise InvalidPolicyFile(f"{path}: gate lists {', '.join(both)} under both block and warn")
    return GateConfig(block=block, warn=warn, allow=tuple(gate.get("allow", ())), deny=tuple(gate.get("deny", ())))


def build_policy(block: Mapping[str, Any], today: date, path: Path) -> tuple[Policy, list[str]]:
    """Turn a validated `policy:` block into a Policy.

    Args:
        block: The block, already checked against the schema.
        today: The date an exception's `expires` is judged against.
        path: The file it came from, named in the expiry warnings.

    Returns:
        The policy and its expiry warnings.
    """
    warnings: list[str] = []
    exceptions: list[PolicyException] = []
    for entry in block.get("exceptions", ()):
        expires = date.fromisoformat(entry["expires"]) if "expires" in entry else None
        if expires is not None and expires < today:
            warnings.append(
                f"Policy exception for {entry['package']} expired on {expires}, so its rules apply again. "
                f"Renew or remove it in {path.name}."
            )
            continue
        exceptions.append(
            PolicyException(
                package=entry["package"],
                reason=entry["reason"],
                versions=tuple(entry.get("versions", ())),
                rules=frozenset(PolicyRule(rule) for rule in entry.get("rules", PolicyRule)),
                expires=expires,
            )
        )

    build = block.get("build", {})
    source = block.get("source")
    cooldown = block.get("cooldown")
    policy = Policy(
        no_downgrade=build.get("no-downgrade", False),
        min_build=TrustTier(build.get("minimum", TrustTier.NONE)),
        min_source=SourceLevel(source["minimum"]) if source else None,
        cooldown_days=cooldown["days"] if cooldown else None,
        exceptions=tuple(exceptions),
    )
    return policy, warnings
