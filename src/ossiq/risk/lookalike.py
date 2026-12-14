"""Is a package name a typo away from a popular one? Pure: names in, the name it resembles out."""

from collections.abc import Sequence

SHORT_NAME_DISTANCE = 1
LONG_NAME_DISTANCE = 2
# Two edits on a short name reach too many unrelated words ("chalk" and "check"); a long one has room for them.
LONG_NAME_LENGTH = 10
# Under this a name sits one edit from dozens of real packages (`pkg`, `pg`), so a match says nothing.
MIN_NAME_LENGTH = 5


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance: insertions, deletions, substitutions and adjacent swaps."""
    before_previous: list[int] = []
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            best = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b))
            if i > 1 and j > 1 and char_a == b[j - 2] and a[i - 2] == char_b:
                best = min(best, before_previous[j - 2] + 1)
            current.append(best)
        before_previous, previous = previous, current
    return previous[-1]


def lookalike(name: str, popular: Sequence[str]) -> str | None:
    """Return the popular package `name` is easily mistaken for, if any.

    Args:
        name: The package name, normalised the way `popular` is.
        popular: Popular names, most popular first; the first close one wins.

    Returns:
        The popular name within one edit (two for names of 10 or more characters), or None. A name
        that is itself popular, or shorter than `MIN_NAME_LENGTH`, is never flagged. A scoped npm name
        is also compared by its unscoped part, since `@evil/reakt` imitates `react`; a part that matches
        exactly is just a namespace.
    """
    if len(name) < MIN_NAME_LENGTH or name in set(popular):
        return None
    limit = LONG_NAME_DISTANCE if len(name) >= LONG_NAME_LENGTH else SHORT_NAME_DISTANCE
    bare = name.split("/", 1)[1] if name.startswith("@") and "/" in name else None
    for candidate in popular:
        if abs(len(candidate) - len(name)) <= limit and edit_distance(name, candidate) <= limit:
            return candidate
        if bare is not None and 0 < edit_distance(bare, candidate) <= limit:
            return candidate
    return None
