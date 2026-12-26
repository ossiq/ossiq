"""Module systems and the engine versions a scan checks releases against."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum

from ossiq.domain.common import ProjectPackagesRegistry


class ModuleSystem(StrEnum):
    """A package release's own module format, as declared by its registry metadata (npm only).

    Derived heuristically from `type`/`exports` in the npm registry doc — not a spec-complete
    `exports`-map resolver. Always None on PyPI releases (no analogous machine-readable signal).
    """

    ESM_ONLY = "esm-only"
    CJS = "cjs"
    DUAL = "dual"


class EngineContextSource(StrEnum):
    """Which source supplied the engine versions a record's compatibility was checked against.

    Each engine is held to the stricter of the runtime and the project's own manifest floor, so
    DECLARED means that floor (Project.engine_constraints) is what binds for at least one engine,
    DETECTED that the probe (see adapters.runtime_environment) binds throughout, PROVIDED that the
    caller-stated runtime (MCP `runtime`, CLI `--engine`) binds throughout, and NONE that nothing
    was available.
    """

    DETECTED = "detected"
    PROVIDED = "provided"
    DECLARED = "declared"
    NONE = "none"


# Which engine key a registry's packages declare requirements against. Also decides which runtime
# probes are worth spawning: a pure-PyPI scan has no use for `node --version`.
ENGINE_CONTEXT_KEY_BY_REGISTRY: Mapping[ProjectPackagesRegistry, str] = {
    ProjectPackagesRegistry.NPM: "node",
    ProjectPackagesRegistry.PYPI: "python",
}


@dataclass(frozen=True)
class EngineContext:
    """The runtime versions a scan checked engine requirements against, and where they came from.

    One value rather than two parallel fields: the versions and their provenance were threaded
    separately through the pipeline and the renderers, and the pair drifted - one scan reported
    `detected` on actionable records and `none` on the rest. `versions` is a plain dict (mutable
    inside a frozen dataclass, as elsewhere in the codebase); treat it as read-only.
    """

    versions: dict[str, str] = field(default_factory=dict)
    source: EngineContextSource = EngineContextSource.NONE


@dataclass(frozen=True)
class ProvidedRuntime:
    """The runtime a caller states the project runs on, in place of probing for it.

    An agent has already built and tested the project in its real environment, so it knows the
    runtime better than a probe run from whatever PATH the MCP server inherited. `unknown` is an
    explicit "I can't say": no probe, no stated version, only the manifest floor.
    """

    versions: dict[str, str] = field(default_factory=dict)
    unknown: bool = False


@dataclass(frozen=True)
class RuntimeMismatch:
    """A version pin in the project (`.nvmrc`, `.python-version`, ...) disagreeing with the runtime.

    A value rather than a warning printed on the spot: the renderer decides how to show it. It's
    how an agent that ran `node -v` in the wrong shell gets caught.
    """

    engine: str
    pinned: str
    pin_file: str
    runtime: str
    runtime_source: EngineContextSource
