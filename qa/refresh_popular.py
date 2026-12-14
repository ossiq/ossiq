#!/usr/bin/env python3
"""Rewrite src/ossiq/data/popular_{npm,pypi}.json: the most downloaded package names, most popular first.

`ossiq check` reads them to spot look-alike names. Run it rarely and commit the diff:

    uv run python qa/refresh_popular.py

PyPI comes from hugovk's top-pypi-packages (last month's downloads, from the ClickHouse PyPI
dataset); npm from the MIT-licensed npm-high-impact package, ranked by downloads. OPERATIONS.md says
when to run it. This is a QA script, not a pytest: it hits the network and is kept out of `just qa`.
"""

import json
import re
import sys
from pathlib import Path

import requests

from ossiq.domain.common import normalize_dist_name

TOP = 5000
DATA = Path(__file__).resolve().parent.parent / "src" / "ossiq" / "data"
PYPI_URL = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
NPM_URL = "https://unpkg.com/npm-high-impact@latest/lib/top-download.js"
TIMEOUT = 60


def pypi_names() -> list[str]:
    rows = requests.get(PYPI_URL, timeout=TIMEOUT).json()["rows"]
    return [normalize_dist_name(row["project"]) for row in rows]


def npm_names() -> list[str]:
    source = requests.get(NPM_URL, timeout=TIMEOUT).text
    # A flat `export const topDownload = ['a', '@b/c', ...]`, one quoted name per entry.
    return re.findall(r"^\s*'([^']+)',?\s*$", source, flags=re.MULTILINE)


def write(registry: str, names: list[str]) -> None:
    unique = list(dict.fromkeys(names))[:TOP]
    if len(unique) < TOP:
        sys.exit(f"{registry}: only {len(unique)} names came back; the source format probably changed")
    # One name per line, so a refresh reads as a diff of names.
    body = ",\n".join(json.dumps(name) for name in unique)
    (DATA / f"popular_{registry}.json").write_text(f"[\n{body}\n]\n", encoding="utf-8")
    print(f"popular_{registry}.json: {len(unique)} names, from {unique[0]} to {unique[-1]}")


if __name__ == "__main__":
    write("pypi", pypi_names())
    write("npm", npm_names())
