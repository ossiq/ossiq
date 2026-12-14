"""Look-alike names: plain cases, then the invariant that a popular name is never flagged."""

import json
from importlib.resources import files

import pytest

from ossiq.risk.lookalike import edit_distance, lookalike

POPULAR = ["react", "lodash", "express", "vue", "@types/node", "typescript-eslint-parser"]


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [("react", "react", 0), ("react", "reakt", 1), ("react", "raect", 1), ("react", "reac", 1), ("ab", "ba", 1)],
)
def test_edit_distance_counts_a_swap_as_one_edit(a, b, expected):
    assert edit_distance(a, b) == expected


@pytest.mark.parametrize(
    ("name", "resembles"),
    [
        ("reakt", "react"),  # substitution
        ("lodsah", "lodash"),  # transposition
        ("expres", "express"),  # deletion
        ("@types/nodee", "@types/node"),  # scoped, full compare
        ("@evil/reakt", "react"),  # scoped, unscoped part imitates a popular name
        ("typescrpt-eslint-parsr", "typescript-eslint-parser"),  # long name: two edits
    ],
)
def test_a_name_close_to_a_popular_one_names_it(name, resembles):
    assert lookalike(name, POPULAR) == resembles


@pytest.mark.parametrize(
    "name",
    [
        "react",  # popular itself
        "@sentry/react",  # an exact unscoped part is a namespace, not an imitation
        "rxjs",
        "vuei",  # short names are within an edit of too many real packages to mean anything
        "reaxxt",  # two edits on a short name
        "totally-unrelated-name",
    ],
)
def test_other_names_are_left_alone(name):
    assert lookalike(name, POPULAR) is None


@pytest.mark.parametrize("registry", ["npm", "pypi"])
def test_no_shipped_popular_name_is_flagged(registry):
    names = json.loads(files("ossiq.data").joinpath(f"popular_{registry}.json").read_text(encoding="utf-8"))
    assert names
    assert all(lookalike(name, names) is None for name in names[:300])
