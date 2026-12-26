"""The edits OSS IQ makes to a uv project's pyproject.toml."""

from __future__ import annotations

import tomllib
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import tomlkit
from packaging.requirements import InvalidRequirement, Requirement
from tomlkit import TOMLDocument
from tomlkit.items import Table

from ossiq.adapters.package_managers.uv.settings import resolve_exclude_newer
from ossiq.domain.naming import normalize_dist_name


def parse_toml_array_specs(data: dict, table_path: tuple[str, ...], key: str) -> dict[str, str]:
    """Read a `key = ["pkg==version", ...]` array under `[table_path]`, keyed by normalised name."""
    table_data: dict = data
    for part in table_path:
        table_data = table_data.get(part, {})
    specs: dict[str, str] = {}
    for spec in table_data.get(key, []):
        try:
            specs[normalize_dist_name(Requirement(spec).name)] = spec
        except InvalidRequirement:
            specs[spec] = spec
    return specs


def toml_table(doc: TOMLDocument, path: Sequence[str]) -> TOMLDocument | Table:
    """Return the table at `path` in `doc`, adding the missing ones so that only the last gets a `[header]`."""
    node: Any = doc
    for depth, part in enumerate(path):
        if part not in node:
            node[part] = tomlkit.table(is_super_table=depth < len(path) - 1)
        node = node[part]
    return node


def toml_setdefault(doc: TOMLDocument, path: Sequence[str], default: Any) -> Any:
    """Return the value at `path` in `doc`, setting it to `default` first when it is missing."""
    *parents, key = path
    owner = toml_table(doc, parents)
    if key not in owner:
        fresh = not owner
        owner[key] = default
        if fresh:
            # tomlkit may slot a new table between two others; without this it runs into the next header.
            owner.add(tomlkit.nl())
    return owner[key]


def dump_toml(doc: TOMLDocument, content: str) -> str:
    """Return `doc` as text ending in one newline, or `content` itself when the edits changed nothing."""
    text = doc.as_string()
    # A blank line belongs to the table above it, so adding or removing the last table leaves one at the end.
    return content if text == content else text.rstrip("\n") + "\n"


def upsert_toml_array(content: str, table_path: tuple[str, ...], key: str, overrides: dict[str, str]) -> str:
    """Merge forced pkg==version entries into a `key = [...]` array under `[table_path]` in pyproject.toml.

    An entry for a forced package is replaced in place and the others are kept; the table and the array
    are created when missing. The rest of the file stays as written.
    """
    if not overrides:
        return content

    doc = tomlkit.parse(content)
    existing = parse_toml_array_specs(doc, table_path, key)
    specs = toml_setdefault(doc, (*table_path, key), tomlkit.array().multiline(True))
    for name, version in overrides.items():
        norm, spec = normalize_dist_name(name), f"{name}=={version}"
        if norm in existing:
            specs[specs.index(existing[norm])] = spec
        else:
            specs.append(spec)
        existing[norm] = spec
    return dump_toml(doc, content)


def upsert_uv_override_dependencies(content: str, overrides: dict[str, str]) -> str:
    """Merge forced pkg==version entries into [tool.uv] override-dependencies in pyproject.toml."""
    return upsert_toml_array(content, ("tool", "uv"), "override-dependencies", overrides)


def exemption_instant(published_at: datetime) -> str:
    """The `exclude-newer-package` value that admits a release published at `published_at`, RFC 3339 in UTC.

    shortcut: the next UTC midnight covers wheels uploaded hours after the sdist; a release whose
    files trickle in past midnight still loses those, so widen it if users hit a missing wheel.
    """
    day = published_at.astimezone(UTC).date() + timedelta(days=1)
    return f"{day.isoformat()}T00:00:00Z"


def edit_toml_table_entries(
    doc: TOMLDocument, path: Sequence[str], set_entries: Mapping[str, object], drop: Collection[str] = ()
) -> None:
    """Set and drop entries of the table at `path` in `doc`, writing it inline (`key = { ... }`) when missing.

    A table the edit leaves empty is removed, and so is each parent table it leaves empty.

    Args:
        doc: pyproject.toml, parsed by tomlkit; edited in place.
        path: The table's dotted path, e.g. ("tool", "uv", "exclude-newer-package").
        set_entries: {name: value} to write; a value is a string or False.
        drop: Names to remove.
    """
    if not set_entries and not drop:
        return
    entries = toml_setdefault(doc, path, tomlkit.inline_table())
    entries.update(set_entries)
    for name in drop:
        entries.pop(name, None)
    for depth in range(len(path), 0, -1):
        parent = toml_table(doc, path[: depth - 1])
        if parent[path[depth - 1]]:
            break
        del parent[path[depth - 1]]


def stale_exemptions(content: str, global_cutoff: datetime | None, *, now: datetime) -> set[str]:
    """The exemptions OSS IQ recorded that the global cutoff now covers, by name as written.

    Only an entry still holding the value OSS IQ wrote counts: one the user edited or deleted is theirs.
    No global cutoff at all makes every recorded exemption redundant.
    """
    key = "exclude-newer-package"
    tool = tomllib.loads(content).get("tool", {})
    current: dict[str, Any] = tool.get("uv", {}).get(key, {})
    recorded: dict[str, Any] = tool.get("ossiq", {}).get("metadata", {}).get(key, {})
    stale: set[str] = set()
    for name, value in recorded.items():
        if current.get(name) != value:
            continue
        instant = resolve_exclude_newer(value, now=now)
        if global_cutoff is None or (instant is not None and global_cutoff >= instant):
            stale.add(name)
    return stale


def update_exclude_newer_package(
    content: str,
    exemptions: Mapping[str, datetime],
    *,
    global_cutoff: datetime | None,
    now: datetime,
    prune: bool = True,
) -> str:
    """Exempt each release from the uv cutoff, and remove the exemptions OSS IQ wrote that the global cutoff now covers.

    What OSS IQ writes to `[tool.uv] exclude-newer-package` is recorded in `[tool.ossiq.metadata]`, the way its
    override-dependencies are. Only a recorded entry still holding the value OSS IQ wrote is ever removed: one the
    user edited or deleted is theirs, so only its record goes. An entry that already admits a release (`false`, or a
    later instant) is kept as written; one that does not is moved forward to it.

    Args:
        content: pyproject.toml as text.
        exemptions: {package: publish instant of the release to admit}.
        global_cutoff: The cutoff `exclude-newer` applies to every other package; None when there is none, which
            makes every recorded exemption redundant.
        now: The instant a relative span ("7 days") counts back from.
        prune: Whether to remove the exemptions `global_cutoff` covers. False when `global_cutoff` is
            not what the files set, so it cannot say what they need.

    Returns:
        The edited text, unchanged when there is nothing to add or remove.
    """
    key = "exclude-newer-package"
    data = tomllib.loads(content).get("tool", {})
    current: dict[str, Any] = data.get("uv", {}).get(key, {})
    recorded: dict[str, Any] = data.get("ossiq", {}).get("metadata", {}).get(key, {})
    by_norm = {normalize_dist_name(name): name for name in current}

    wanted: dict[str, str] = {}
    for package, published_at in exemptions.items():
        name = by_norm.get(normalize_dist_name(package), package)
        raw = current.get(name)
        admitted = raw is False or (
            raw is not None and (cutoff := resolve_exclude_newer(raw, now=now)) is not None and cutoff >= published_at
        )
        if not admitted:
            wanted[name] = exemption_instant(published_at)

    stale = (stale_exemptions(content, global_cutoff, now=now) if prune else set()) - set(wanted)
    forgotten = {name for name, value in recorded.items() if name not in wanted and current.get(name) != value}

    doc = tomlkit.parse(content)
    edit_toml_table_entries(doc, ("tool", "uv", key), wanted, stale)
    edit_toml_table_entries(doc, ("tool", "ossiq", "metadata", key), wanted, stale | forgotten)
    return dump_toml(doc, content)


def upsert_ossiq_metadata_overrides(content: str, overrides: dict[str, str]) -> str:
    """Merge pkg==version entries into [tool.ossiq.metadata] overrides in pyproject.toml.

    Records what OSS IQ itself last wrote to [tool.uv] override-dependencies, so a later run can
    tell its own writes apart from a user-authored override (see constraint_dependencies_setting's
    is_ossiq_authored).
    """
    return upsert_toml_array(content, ("tool", "ossiq", "metadata"), "overrides", overrides)
