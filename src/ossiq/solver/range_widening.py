"""Widening a declared range just far enough to admit a version outside it, in the style it was written in.

    ">=1.10,<1.17" + 1.17.0  ->  ">=1.10,<1.18"

A cap is raised at its own precision, so a cap on the minor stays one, and the lower bound stays. A form
that names one release line (`~=1.16.0`, `==1.16.*`, `1.x`) moves to the line of the new version. That is
`CapReach.LINE`; the other two values end the range at the version itself, or raise caps to the next major.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

import semver
from packaging.specifiers import Specifier

from ossiq.domain.common import CapReach
from ossiq.solver.npm_range import parse_loose_semver, parse_npm_range
from ossiq.solver.version_matchers import NPM_HYPHEN_RANGE, parse_pypi_version, pypi_version_satisfies_specifier

# One npm comparator. `-0` is the only prerelease read: `<2.0.0-0` is a common way to write "below 2".
NPM_COMPARATOR = re.compile(r"([\^~]|[<>]=?|=)?v?(\d+(?:\.(?:\d+|[xX*])){0,2})(-0)?")
# A whole specifier that is one `^` or `~`: a manifest moves its floor to the new version instead.
NPM_CARET_OR_TILDE = re.compile(r"[\^~][^\s|]+")


def lower_bounds_first(clauses: Iterable[str]) -> str:
    """Join PEP 440 clauses the way people write them; `packaging` sorts by text, which puts the cap first."""
    return ",".join(sorted(clauses, key=lambda clause: not clause.startswith((">", "~", "=="))))


def next_line(bound: Sequence[int], target: Sequence[int]) -> str:
    """Return the cap just past *target* at the precision of *bound*: 1.17 -> 1.18, but 2.0.0 -> 3.0.0.

    Args:
        bound: The numbers of the current cap; its last non-zero one is the precision it is written to.
        target: The numbers of the version to admit.

    Returns:
        A version with as many parts as *bound*.
    """
    held = max((index for index, part in enumerate(bound) if part), default=0)
    padded = [*target, *[0] * len(bound)]
    return ".".join(map(str, [*padded[:held], padded[held] + 1, *[0] * (len(bound) - held - 1)]))


def raised_cap(bound: Sequence[int], target: Sequence[int], reach: CapReach) -> str:
    """Return the exclusive cap that lets *target* in; one written on the major keeps its shape (3.0.0 -> 4.0.0)."""
    return next_line(bound[:1] if reach is CapReach.MAJOR and any(bound[1:]) else bound, target)


def widen_pypi_range(specifier: str, version: str, reach: CapReach = CapReach.LINE) -> str | None:
    """Return the PEP 440 *specifier* widened until it admits *version*.

    Clauses that already admit it are kept, exclusions included.

    Args:
        specifier: The specifier as declared, such as ">=1.10,<1.17".
        version: The version it has to admit.
        reach: How far the caps rise.

    Returns:
        The widened specifier, lower bounds first; *specifier* untouched when it admits *version* already.
        None when it cannot be widened: an exact pin, an excluded version, or a prerelease, which uv only
        accepts when the manifest names it.
    """
    if pypi_version_satisfies_specifier(version, specifier):
        return specifier
    target = parse_pypi_version(version)
    if target.is_prerelease:
        return None

    clauses: list[str] = []
    for clause in map(Specifier, specifier.split(",")):
        bound = clause.version
        if reach is CapReach.VERSION and clause.operator in ("<", "<="):
            continue  # the cap added below replaces it
        if clause.contains(target, prereleases=True):
            clauses.append(str(clause))
        elif clause.operator == "<" or (clause.operator == "<=" and reach is CapReach.MAJOR):
            clauses.append(f"<{raised_cap(parse_pypi_version(bound).release, target.release, reach)}")
        elif clause.operator == "<=":
            clauses.append(f"<={target.public}")
        elif clause.operator == "~=" or bound.endswith(".*"):
            wildcard = ".*" if bound.endswith(".*") else ""
            parts = bound.removesuffix(".*").count(".") + 1
            line = [*target.release, *[0] * parts][:parts]
            clauses.append(f"{clause.operator}{'.'.join(map(str, line))}{wildcard}")
        else:
            return None
    if reach is CapReach.VERSION:
        # Only `==` may name a local version (2.0.0+cu118), and `<=2.0.0` admits that build.
        clauses.append(f"<={target.public}")
    widened = lower_bounds_first(clauses)
    return widened if pypi_version_satisfies_specifier(version, widened) else None


def widen_npm_range(spec: str, version: str, add: bool = False, reach: CapReach = CapReach.LINE) -> str | None:
    """Return the npm range *spec* widened until it admits *version*.

    Args:
        spec: The range as declared, such as ">=1.10.0 <1.17.0" or "^1 || ^2".
        version: The version it has to admit.
        add: Keep everything *spec* admits, by adding a `||` branch when moving the range would drop
            versions. A range that already has branches is always widened this way.
        reach: How far the caps rise. With *add* the range is a promise to others, not what gets
            installed, so it never ends at *version*.

    Returns:
        The widened range; *spec* untouched when it admits *version* already. An exact version becomes
        *version*. None when it cannot be widened: a dist-tag, a path or an alias.
    """
    if add and reach is CapReach.VERSION:
        reach = CapReach.LINE
    head, _, last = (part.strip() for part in spec.rpartition("||"))
    try:
        target, declared = parse_loose_semver(version), parse_npm_range(spec)
        if declared.satisfied_by(target):
            return spec
        floor = parse_npm_range(last).min_version()
        adds = bool(head or add) and not (floor and declared.pins(floor))
        # npm admits a prerelease only where a range names it, which a raised cap does not.
        branch = re.sub(r"([<>=~^])\s+", r"\1", last)
        moved = version if target.prerelease else move_npm_branch(branch, target, reach)
        if moved is None:
            return None
        # Raising a cap keeps what the branch admitted; moving `^1` or `1.x` does not.
        if adds and not (floor and parse_npm_range(moved).satisfied_by(floor)):
            widened = f"{spec.strip()} || {moved}"
        else:
            widened = f"{head} || {moved}" if head else moved
        return widened if parse_npm_range(widened).satisfied_by(target) else None
    except ValueError:
        return None


def move_npm_branch(branch: str, target: semver.Version, reach: CapReach) -> str | None:
    """Rewrite the comparators of one `||` branch that leave *target* out; None when one cannot be."""
    if hyphen := NPM_HYPHEN_RANGE.match(branch):
        low, high = hyphen.groups()
        ends = {CapReach.VERSION: str(target), CapReach.MAJOR: str(target.major)}
        moved = ends.get(reach) or move_npm_comparator(high, target, reach)
        return f"{low} - {moved}" if moved else None
    comparators: list[str] = []
    for comparator in branch.split():
        if reach is CapReach.VERSION and comparator.startswith("<"):
            continue  # the cap added below replaces it
        moved = comparator
        if not parse_npm_range(comparator).satisfied_by(target):
            moved = move_npm_comparator(comparator, target, reach)
        if moved is None:
            return None
        comparators.append(moved)
    moved_branch = " ".join(comparators)
    if reach is CapReach.VERSION and not (comparators and parse_npm_range(moved_branch).pins(target)):
        return f"{moved_branch} <={target}".strip()
    return moved_branch


def move_npm_comparator(comparator: str, target: semver.Version, reach: CapReach) -> str | None:
    """Move one comparator to *target* at its own precision; None for a lower bound and anything unreadable."""
    match = NPM_COMPARATOR.fullmatch(comparator)
    if match is None:
        return None
    operator, bound, suffix = match[1] or "", match[2].split("."), match[3] or ""
    release = (target.major, target.minor, target.patch)
    if operator == "<" or (operator == "<=" and reach is CapReach.MAJOR):
        numbers = [int(part) if part.isdigit() else 0 for part in bound]
        cap = raised_cap(numbers, release, reach)
        # `-0` belongs to a cap written in full: `<2` already leaves every 2.0.0 prerelease out.
        return f"<{cap}{suffix if len(cap.split('.')) == len(bound) else ''}"
    if operator in (">", ">=") or suffix:
        return None
    return operator + ".".join(str(new) if part.isdigit() else part for part, new in zip(bound, release, strict=False))
