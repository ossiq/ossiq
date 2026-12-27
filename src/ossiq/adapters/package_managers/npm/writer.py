"""
Writing an update plan back into a decoded package.json: relaxed direct specifiers, and transitive
recommendations persisted as overrides with a record of what OSS IQ wrote.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from typing import Any

from ossiq.adapters.package_managers.npm.constants import DEP_SECTIONS, PEER_SECTION
from ossiq.adapters.package_managers.npm.overrides import (
    OverrideRule,
    holds_recorded_value,
    parse_override_rules,
    rules_governing,
    superseded_override_keys,
    user_owns_override,
)
from ossiq.adapters.package_managers.pnpm.constants import CATALOG_PROTOCOL
from ossiq.domain.common import CapReach
from ossiq.domain.update_plan import UpdateEntry, UpdatePlan
from ossiq.domain.version import split_npm_alias
from ossiq.solver.range_widening import NPM_CARET_OR_TILDE, widen_npm_range
from ossiq.solver.version_matchers import npm_version_satisfies_range


def relax_spec(
    original_spec: str,
    recommended: str,
    pin_all: bool,
    is_peer: bool = False,
    reach: CapReach = CapReach.LINE,
) -> str:
    """Return the final specifier for an updated direct dep.

    --pin-all writes the exact recommended version. Otherwise ^ and ~ keep their operator with the
    floor bumped to the recommended version, and any other range stays as written or is widened to
    admit it: pinning it would freeze the package out of later updates. An exact version, a dist-tag
    and a range that cannot be widened become the exact version. `reach` says where a widened range ends.

    A peer range (`is_peer`) is a promise to the project's own users, so it only ever gains versions:
    ^17.0.0 becomes ^17.0.0 || ^18.2.0.
    """
    s = original_spec.strip()
    if pin_all:
        return recommended
    if NPM_CARET_OR_TILDE.fullmatch(s) and not is_peer:
        capped = reach is CapReach.VERSION and not npm_version_satisfies_range(recommended, s)
        return f"{s[0]}{recommended}{f' <={recommended}' if capped else ''}"
    widened = widen_npm_range(original_spec, recommended, add=is_peer, reach=reach)
    # Not `or`: an empty specifier admits any version and is kept.
    return recommended if widened is None else widened


def final_spec(current_spec: str, entry: UpdateEntry, plan: UpdatePlan, is_peer: bool = False) -> str:
    """Return the specifier a direct dep is written back with: exact when forced, else relaxed.

    An npm alias (`npm:uuid@^7.0.0`) keeps its prefix: without it, the version would name whatever
    package is published under the alias.
    """
    alias, declared = split_npm_alias(current_spec)
    exact = entry.is_forced or plan.pin_all
    written = relax_spec(declared, entry.recommended_version, exact, is_peer, plan.cap_reach)
    return current_spec if written == declared else f"{alias}{written}"


def direct_spec_rewrites(pkg: dict[str, Any], plan: UpdatePlan) -> Iterator[tuple[UpdateEntry, str, str, str]]:
    """Yield (entry, section, name, final specifier) for each declaration in *pkg* that *plan* updates.

    Dependencies that are not in the plan, and `catalog:` specs, are left out.
    """
    # Keyed by the manifest key, which is what this loop iterates. For an npm alias
    # (`uuid-v7: "npm:uuid@^7.0.0"`) the registry name never equals the key, so keying on
    # package_name matched nothing at all — and a plain `uuid` declared alongside an aliased
    # `uuid-*` could pick up the wrong entry's version.
    direct_entries = {e.identity: e for e in plan.direct_entries}
    for section in DEP_SECTIONS:
        for name, current_spec in list(pkg.get(section, {}).items()):
            entry = direct_entries.get(name)
            # A catalog entry's range lives in pnpm-workspace.yaml, which pnpm/writer.py writes.
            if entry is None or current_spec.startswith(CATALOG_PROTOCOL):
                continue
            yield entry, section, name, final_spec(current_spec, entry, plan, is_peer=section == PEER_SECTION)


def apply_direct_specs(pkg: dict[str, Any], plan: UpdatePlan) -> None:
    """Write final direct-dep specifiers to pkg in-place."""
    for _, section, name, spec in direct_spec_rewrites(pkg, plan):
        pkg[section][name] = spec


def add_peer_repairs(pkg: dict[str, Any], plan: UpdatePlan) -> None:
    """Declare each repaired peer in *pkg*, so npm places it where its requirers resolve it.

    Goes to devDependencies when every package that needs it is a development one, else to
    dependencies. A package the project already declares anywhere is left as the user wrote it.
    """
    for repair in plan.peer_repairs:
        if any(repair.package in pkg.get(section, {}) for section in DEP_SECTIONS):
            continue
        section = "devDependencies" if repair.is_dev else "dependencies"
        pkg.setdefault(section, {})[repair.package] = repair.spec


def write_transitive_overrides(
    pkg: dict[str, Any],
    plan: UpdatePlan,
    parse: Callable[[object], list[OverrideRule]] = parse_override_rules,
) -> bool:
    """Persist transitive recommendations as overrides in *pkg*, recording what OSS IQ wrote.

    *parse* reads the `overrides` block: npm's nested form by default, pnpm's flat keys for pnpm.

    Each is keyed to the copy it replaces (`name@<installed>`), so npm rewrites only the edges whose
    range reaches that copy. A plain `name` override would force the version onto every copy of the
    name, collapsing nested copies npm kept apart on purpose.

    Never overwrites a rule the user owns: a key whose value was edited since OSS IQ wrote it, or a
    rule of theirs that already governs the same copy, is left as it is. A rule written for one copy
    is never retired by another copy's entry in the same plan.

    Also drops the overrides in `plan.unneeded_overrides`, under the same ownership rule, and
    leaves no empty `overrides` or `ossiq:metadata` block behind.

    Returns:
        Whether any override was written or dropped.
    """
    overrides: dict[str, Any] = pkg.get("overrides", {})
    metadata: dict[str, Any] = pkg.get("ossiq:metadata", {})
    tool_overrides: dict[str, Any] = metadata.get("overrides", {})

    dropped = drop_ossiq_overrides(overrides, tool_overrides, plan.unneeded_overrides)
    entries = [entry for entry in plan.all_entries if not entry.is_direct]

    written: set[str] = set()
    for entry in entries:
        key = f"{entry.package_name}@{entry.override_key or entry.current_version}"
        # A key the user deleted is free to be written again; one they edited is theirs.
        if overrides.get(key) is not None and not holds_recorded_value(overrides, tool_overrides, key):
            continue
        # Parsed per entry on purpose: earlier entries add and retire rules in `overrides`.
        governing = rules_governing(parse(overrides), entry.package_name, entry.current_version)
        if user_owns_override(governing, overrides, tool_overrides):
            continue
        for stale in superseded_override_keys(governing, overrides, tool_overrides, keep={key, *written}):
            overrides.pop(stale, None)
            tool_overrides.pop(stale, None)
        overrides[key] = entry.recommended_version
        tool_overrides[key] = entry.recommended_version
        written.add(key)

    if not (written or dropped):
        return False
    for holder, name, value in ((metadata, "overrides", tool_overrides), (pkg, "overrides", overrides)):
        if value:
            holder[name] = value
        else:
            holder.pop(name, None)
    if metadata:
        pkg["ossiq:metadata"] = metadata
    else:
        pkg.pop("ossiq:metadata", None)
    return True


def drop_ossiq_overrides(overrides: dict[str, Any], tool_overrides: dict[str, Any], keys: Iterable[str]) -> bool:
    """Remove the overrides OSS IQ wrote under *keys*, and its record of them.

    A key OSS IQ never recorded, or one whose value the user edited since, is theirs and stays. A
    recorded key the user already deleted only loses its record.

    Args:
        overrides: The manifest's `overrides` block; edited in place.
        tool_overrides: What OSS IQ last wrote (`ossiq:metadata.overrides`); edited in place.
        keys: Keys as written in `overrides`.

    Returns:
        Whether any key was dropped.
    """
    dropped = False
    for key in keys:
        if key not in tool_overrides:
            continue
        if overrides.get(key) is not None and not holds_recorded_value(overrides, tool_overrides, key):
            continue
        overrides.pop(key, None)
        del tool_overrides[key]
        dropped = True
    return dropped
