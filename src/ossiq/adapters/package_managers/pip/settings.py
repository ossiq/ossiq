"""
pip's own limit on how recent a release it will install: `uploaded-prior-to` (pip 26.0 and later).
"""

import logging
import re
import subprocess
from datetime import datetime, timedelta

from ossiq.domain.release_cutoff import ReleaseCutoff

logger = logging.getLogger(__name__)

UPLOADED_PRIOR_TO_SOURCE = "pip uploaded-prior-to"
UPLOADED_PRIOR_TO_KEY = "uploaded-prior-to"
INDEX_URL_KEY = "index-url"
# `pip install` reads `PIP_UPLOADED_PRIOR_TO` over its config's `[install]` section, and that over `[global]`.
SECTIONS = (":env:", "install", "global")
CONFIG_LINE_RE = re.compile(r"^(?P<section>[^.]+)\.(?P<key>[^=]+)=(?P<quote>['\"])(?P<value>.*)(?P=quote)$")
DURATION_RE = re.compile(r"P(\d+)D", re.IGNORECASE)
PROBE_TIMEOUT = 10


def pip_config_value(config_list: str, key: str) -> str | None:
    """Return the value `pip install` applies for *key*, from `pip config list` output, or None."""
    values: dict[str, str] = {}
    for line in config_list.splitlines():
        match = CONFIG_LINE_RE.match(line.strip())
        if match and match["key"] == key:
            values[match["section"]] = match["value"]
    return next((values[section] for section in SECTIONS if section in values), None)


def uploaded_prior_to(config_list: str) -> str | None:
    """Return the `uploaded-prior-to` value `pip install` applies, from `pip config list` output, or None."""
    return pip_config_value(config_list, UPLOADED_PRIOR_TO_KEY)


def release_cutoff_from_pip_setting(raw: str | None, *, now: datetime) -> ReleaseCutoff | None:
    """Build the cutoff `pip install` enforces from an `uploaded-prior-to` value.

    pip has no per-package exception to it, so `exception_setting` stays None: a CVE fix it refuses
    waits for the cutoff to pass.

    Args:
        raw: An ISO 8601 datetime, or a `P<n>D` duration in days; None when unset.
        now: The instant a duration counts back from.

    Returns:
        The cutoff, or None when the value is unset, `P0D` or not one pip reads.
    """
    value = (raw or "").strip()
    if not value:
        return None
    if match := DURATION_RE.fullmatch(value):
        days = int(match[1])
        return ReleaseCutoff(UPLOADED_PRIOR_TO_SOURCE, default=now - timedelta(days=days)) if days else None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        logger.debug("Ignoring pip uploaded-prior-to value %r: neither a datetime nor P<n>D", raw)
        return None
    # pip reads a value that names no zone, a bare date included, in local time.
    return ReleaseCutoff(UPLOADED_PRIOR_TO_SOURCE, default=parsed if parsed.tzinfo else parsed.astimezone())


def pip_release_cutoff(project_path: str, *, now: datetime) -> ReleaseCutoff | None:
    """Return the `uploaded-prior-to` cutoff of the `pip` on PATH, the one `apply` runs.

    `pip config list` resolves every config file and `PIP_*` variable that pip reads, on every
    platform. A requirements file cannot set the option, so there is nothing more to read.

    shortcut: a pip older than 26.0 ignores the setting, yet OSS IQ still holds releases to it;
    probe `pip --version` if users hit it.
    """
    return release_cutoff_from_pip_setting(uploaded_prior_to(pip_config_list(project_path)), now=now)


def pip_index_url(project_path: str) -> str | None:
    """Return the `index-url` the `pip` on PATH installs from, or None when no config sets one."""
    return pip_config_value(pip_config_list(project_path), INDEX_URL_KEY)


def pip_config_list(project_path: str) -> str:
    """Return the output of `pip config list` run in *project_path*, empty when pip cannot be run."""
    try:
        result = subprocess.run(
            ["pip", "config", "list"],
            cwd=project_path,
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("pip config probe failed: %s", exc)
        return ""
    return result.stdout
