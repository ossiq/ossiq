"""A fake npm-shaped project and package manager for driving the upgrade engine on real files."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from ossiq.domain.common import ConstraintType
from ossiq.domain.exceptions import PackageManagerExecutionError
from ossiq.domain.update_plan import PeerRepair, RangeChange, UpdateEntry, UpdatePlan
from ossiq.service.update.models import PlanOptions
from ossiq.service.upgrade import describe, engine, opening
from ossiq.service.upgrade.env import UpgradeEnv
from ossiq.service.upgrade.models import StepStatus
from ossiq.service.upgrade.view import StepPreview, UpgradeView
from ossiq.settings import Settings
from ossiq.strategy.pyramid import DEFAULT_STRATEGY

# Green on the starting tree, red once vite moves: what a real suite does when an upgrade breaks it.
BREAKS_ON_UPGRADE = 'grep -q \'"vite": "1.0.0"\' package.json'
# The same, for the second step: green after vite moves, red once zod does.
BREAKS_ON_ZOD = 'grep -q \'"zod": "1.0.0"\' package.json'
FIXABLE = f"{BREAKS_ON_UPGRADE} || test -f fixed"


class FakeManager:
    """npm-shaped: package.json holds `dependencies`, and an update rewrites the versions."""

    supports_upgrade_session = True
    package_manager_type = SimpleNamespace(name="npm")

    def __init__(self, root: Path) -> None:
        self.root = root
        self.settings = Settings()
        self.synced = 0
        self.refuse = False
        self.refusal = "npm install failed (exit 1)"
        self.sync_fails = False
        self.dropped: list[str] = []
        self.environment: str | None = None
        """What `installed_set` reports: set it to play a package manager that keeps no lockfile."""
        self.restored: list[str | None] = []

    def snapshot_files(self) -> tuple[str, ...]:
        return ("package.json",)

    def execute_update(self, plan: UpdatePlan) -> None:
        self.dropped.extend(plan.unneeded_overrides)
        manifest = self.root / "package.json"
        deps = json.loads(manifest.read_text())
        for entry in plan.all_entries:
            deps[entry.identity] = entry.recommended_version
        for repair in plan.peer_repairs:
            deps[repair.package] = repair.spec
        manifest.write_text(json.dumps(deps))
        if self.refuse:
            raise PackageManagerExecutionError(self.refusal)

    def installed_set(self) -> str | None:
        return self.environment

    def sync_environment(self, installed_set: str | None = None) -> None:
        self.synced += 1
        self.restored.append(installed_set)
        if self.sync_fails:
            raise PackageManagerExecutionError("npm install failed (exit 1)")


class Project:
    """A directory of `{package: version}`, a fake manager over it, and a planner reading both."""

    def __init__(self, root: Path, installed: dict[str, str], targets: dict[str, str]) -> None:
        self.root, self.targets, self.manager = root, targets, FakeManager(root)
        self.together: list[tuple[str, str]] = []
        self.repairs: list[PeerRepair] = []
        self.widening: set[str] = set()
        self.breaking: set[str] = set()
        self.unneeded: tuple[str, ...] = ()
        self.records: list[Any] = []
        self.strategy = DEFAULT_STRATEGY
        (root / "package.json").write_text(json.dumps(installed))

    def installed(self) -> dict[str, str]:
        return json.loads((self.root / "package.json").read_text())

    def plan(self, options: PlanOptions) -> tuple[Any, Any, UpdatePlan]:
        entries = [
            UpdateEntry(
                package_name=name,
                current_version=version,
                recommended_version=self.targets[name],
                is_direct=True,
                reason=None,
                constraint_type=ConstraintType.DECLARED,
                widens_constraint=name in self.widening,
                carries_known_break=name in self.breaking,
                range_changes=(RangeChange("<2", "<3"),) if name in self.widening else (),
            )
            for name, version in sorted(self.installed().items())
            if name in self.targets and version != self.targets[name]
        ]
        plan = UpdatePlan(
            project_name="demo",
            project_path=str(self.root),
            registry_type="NPM",
            package_manager_name="npm",
            direct_entries=entries,
            transitive_entries=[],
            install_together=self.together,
            strategy=self.strategy,
            peer_repairs=[r for r in self.repairs if r.package not in self.installed()],
            unneeded_overrides=tuple(key for key in self.unneeded if key not in self.manager.dropped),
        )
        sources = SimpleNamespace(
            packages_manager=self.manager,
            packages_registry=SimpleNamespace(difference_versions=lambda a, b: SimpleNamespace(diff_index=5)),
        )
        scan = SimpleNamespace(
            production_packages=self.records, optional_packages=[], transitive_packages=[], packages_registry="NPM"
        )
        return sources, scan, plan


def make_project(tmp_path: Path, monkeypatch: Any) -> Project:
    """The fake project, with the package-manager lookup and preview pointed at fakes."""
    project = Project(tmp_path, {"vite": "1.0.0", "zod": "1.0.0"}, {"vite": "2.0.0", "zod": "2.0.0"})
    monkeypatch.setattr(engine, "find_manager", lambda settings, root, name: project.manager)
    monkeypatch.setattr(
        describe,
        "build_preview",
        lambda sources, scan, step, fetch: StepPreview(packages=(), engine_context=cast(Any, None)),
    )
    return project


def env_for(project: Project) -> UpgradeEnv:
    return UpgradeEnv(settings=cast(Any, None), plan=project.plan)


def options(project: Project) -> PlanOptions:
    return PlanOptions(project_path=str(project.root))


def start(project: Project, **kwargs: Any) -> UpgradeView:
    return opening.start(env_for(project), options(project), **kwargs)


def current(view: UpgradeView) -> tuple[int, StepStatus]:
    assert view.step is not None
    return view.step.number, view.step.status
