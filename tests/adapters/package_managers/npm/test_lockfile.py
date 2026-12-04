# pylint: disable=redefined-outer-name,unused-variable,protected-access,unused-argument
"""
Tests for npm/lockfile.py: the dependency graph built from package-lock.json, edge resolution
between nested copies, and constraint classification.
"""

import json
from pathlib import Path

import pytest

from ossiq.adapters.package_managers.api_npm import PackageManagerJsNpm
from ossiq.adapters.package_managers.npm.lockfile import NPMTreeBuilderV3
from ossiq.domain.common import ConstraintType, ProjectPackagesRegistry
from ossiq.domain.project import IncomingEdge, UnresolvedPeer
from ossiq.solver.version_matchers import version_satisfies_constraint
from tests.adapters.package_managers.npm.helpers import build_tree

TESTDATA_NPM = Path(__file__).parents[4] / "testdata" / "npm"


# ============================================================================
# Test edge resolution: which copy does a parent's requirement land on
# ============================================================================
def npm_lock(packages: dict) -> dict:
    """A minimal lockfile whose root entry is the one under key ''."""
    return {"name": "p", "lockfileVersion": 3, "packages": packages}


def test_a_package_carries_the_integrity_the_lockfile_records_for_its_tarball():
    lock = npm_lock(
        {
            "": {"name": "p", "dependencies": {"a": "^1", "b": "^1"}},
            "node_modules/a": {"version": "1.0.0", "integrity": "sha512-aaa"},
            "node_modules/b": {"version": "1.0.0"},
        }
    )

    root = build_tree(lock)

    assert (root.dependencies["a"].integrity, root.dependencies["b"].integrity) == ("sha512-aaa", None)


class TestNpmEdgeResolution:
    """npm lays the tree out so that Node's lookup from a parent finds the copy it was given."""

    def test_edge_lands_on_the_copy_the_parent_resolves_to(self):
        """eslint's ^10 requirement reaches the hoisted minimatch, not the nested copy that sorts first."""
        # Arrange: npm sorts lockfile keys, so editorconfig's nested copy precedes the hoisted one
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"eslint": "^10", "editorconfig": "^1"}},
                "node_modules/editorconfig": {"version": "1.0.7", "dependencies": {"minimatch": "^9.0.1"}},
                "node_modules/editorconfig/node_modules/minimatch": {"version": "9.0.9"},
                "node_modules/eslint": {"version": "10.2.0", "dependencies": {"minimatch": "^10.2.4"}},
                "node_modules/minimatch": {"version": "10.2.5"},
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        hoisted = root.dependencies["eslint"].dependencies["minimatch"]
        nested = root.dependencies["editorconfig"].dependencies["minimatch"]
        assert (hoisted.version_installed, hoisted.parent_constraints) == ("10.2.5", ["^10.2.4"])
        assert (nested.version_installed, nested.parent_constraints) == ("9.0.9", ["^9.0.1"])

    def test_copies_remember_which_parent_asked_for_what(self):
        """parent_edges carries the requirer next to the spec, which parent_constraints drops."""
        # Arrange
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"eslint": "^10", "editorconfig": "^1"}},
                "node_modules/editorconfig": {"version": "1.0.7", "dependencies": {"minimatch": "^9.0.1"}},
                "node_modules/editorconfig/node_modules/minimatch": {"version": "9.0.9"},
                "node_modules/eslint": {"version": "10.2.0", "dependencies": {"minimatch": "^10.2.4"}},
                "node_modules/minimatch": {"version": "10.2.5"},
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        assert root.dependencies["eslint"].dependencies["minimatch"].parent_edges == [
            IncomingEdge("eslint", "10.2.0", "^10.2.4")
        ]
        assert root.dependencies["editorconfig"].dependencies["minimatch"].parent_edges == [
            IncomingEdge("editorconfig", "1.0.7", "^9.0.1")
        ]

    def test_inner_copy_shadows_outer_copies_across_three_levels(self):
        """Each parent resolves to the nearest enclosing node_modules that holds the name."""
        # Arrange
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"a": "^1", "x": "^1"}},
                "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1", "x": "^2"}},
                "node_modules/a/node_modules/b": {"version": "1.0.0", "dependencies": {"c": "^1", "x": "^3"}},
                "node_modules/a/node_modules/b/node_modules/c": {"version": "1.0.0", "dependencies": {"x": "^3"}},
                "node_modules/a/node_modules/b/node_modules/x": {"version": "3.0.0"},
                "node_modules/a/node_modules/x": {"version": "2.0.0"},
                "node_modules/x": {"version": "1.0.0"},
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        a = root.dependencies["a"]
        b = a.dependencies["b"]
        c = b.dependencies["c"]
        assert root.dependencies["x"].version_installed == "1.0.0"
        assert a.dependencies["x"].version_installed == "2.0.0"
        assert b.dependencies["x"].version_installed == "3.0.0"
        assert c.dependencies["x"] is b.dependencies["x"]

    def test_scoped_package_parent_resolves_from_its_own_directory(self):
        """A nested `@scope/name` parent is one path segment pair, so it walks up past both."""
        # Arrange
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"a": "^1"}},
                "node_modules/a": {"version": "1.0.0", "dependencies": {"@s/inner": "^1"}},
                "node_modules/a/node_modules/@s/inner": {"version": "1.0.0", "dependencies": {"leaf": "^2"}},
                "node_modules/a/node_modules/leaf": {"version": "2.0.0"},
                "node_modules/leaf": {"version": "1.0.0"},
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        inner = root.dependencies["a"].dependencies["@s/inner"]
        assert inner.dependencies["leaf"].version_installed == "2.0.0"

    def test_alias_is_resolved_by_its_lockfile_key(self):
        """An alias is keyed by the name the dependent uses, so nested aliases resolve like any other copy."""
        # Arrange
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"a": "^1", "lodash-tilde": "npm:lodash@~4.17.0"}},
                "node_modules/a": {"version": "1.0.0", "dependencies": {"lodash-tilde": "npm:lodash@^4.0.0"}},
                "node_modules/a/node_modules/lodash-tilde": {"name": "lodash", "version": "4.0.1"},
                "node_modules/lodash-tilde": {"name": "lodash", "version": "4.17.23"},
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        assert root.dependencies["lodash-tilde"].version_installed == "4.17.23"
        nested = root.dependencies["a"].dependencies["lodash-tilde"]
        assert (nested.version_installed, nested.canonical_name) == ("4.0.1", "lodash")

    def test_peer_requirement_lands_on_the_copy_the_peer_resolves_to(self):
        """A peer is looked up from where its requirer sits, so the nested host takes the requirement."""
        # Arrange
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"host": "^2", "other": "^1"}},
                "node_modules/host": {"version": "2.0.0"},
                "node_modules/other": {"version": "1.0.0", "dependencies": {"plugin": "^1", "host": "^1"}},
                "node_modules/other/node_modules/host": {"version": "1.0.0"},
                "node_modules/other/node_modules/plugin": {"version": "1.0.0", "peerDependencies": {"host": "^1"}},
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        hoisted = root.dependencies["host"]
        nested = root.dependencies["other"].dependencies["host"]
        assert hoisted.peer_requirements == []
        assert [(r.requirer_name, r.spec) for r in nested.peer_requirements] == [("plugin", "^1")]
        assert nested.parent_edges[-1] == IncomingEdge("plugin", "1.0.0", "^1", is_peer=True)

    def test_entry_the_lookup_cannot_place_falls_back_to_matching_by_name(self):
        """A lockfile that doesn't follow the layout still links by name rather than dropping the edge."""
        # Arrange: x is nowhere on a's lookup path, only under an unrelated directory
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"a": "^1"}},
                "node_modules/a": {"version": "1.0.0", "dependencies": {"x": "^1"}},
                "node_modules/z/node_modules/x": {"version": "1.0.0"},
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        assert root.dependencies["a"].dependencies["x"].version_installed == "1.0.0"

    def test_peer_that_nothing_installed_links_nothing(self):
        """An optional peer npm left out of the tree adds no edge and no peer requirement."""
        # Arrange
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"a": "^1"}},
                "node_modules/a": {"version": "1.0.0", "peerDependencies": {"missing": "^1"}},
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        assert "missing" not in root.dependencies["a"].optional_dependencies

    def test_peer_edge_does_not_overwrite_what_the_root_declared(self):
        """typescript stays at the manifest's ~6.0.3; a plugin's looser peer range is not its declaration."""
        # Arrange: the peer-declaring package is listed after the root, the order npm writes
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"typescript": "~6.0.3", "plugin": "^1"}},
                "node_modules/plugin": {"version": "1.0.0", "peerDependencies": {"typescript": ">=5.0.0"}},
                "node_modules/typescript": {"version": "6.0.3"},
            }
        )

        # Act
        typescript = build_tree(lock).dependencies["typescript"]

        # Assert: the peer is still recorded as a requirement, just not as the declaration
        assert typescript.version_defined == "~6.0.3"
        assert typescript.version_constraint_declared == "~6.0.3"
        assert [(r.requirer_name, r.spec) for r in typescript.peer_requirements] == [("plugin", ">=5.0.0")]
        assert typescript.parent_constraints == ["~6.0.3", ">=5.0.0"]

    def test_peer_edge_seen_first_does_not_outlive_a_pinned_root_declaration(self):
        """A pin equal to the installed version records nothing, but must still displace an earlier peer spec."""
        # Arrange: plugin precedes the root, so its peer edge is processed first
        lock = npm_lock(
            {
                "node_modules/plugin": {"version": "1.0.0", "peerDependencies": {"typescript": ">=5.0.0"}},
                "node_modules/typescript": {"version": "6.0.3"},
                "": {"name": "p", "dependencies": {"typescript": "6.0.3", "plugin": "^1"}},
            }
        )

        # Act
        typescript = build_tree(lock).dependencies["typescript"]

        # Assert
        assert typescript.version_defined is None
        assert typescript.constraint_info.type == ConstraintType.PINNED

    def test_package_reached_only_through_peers_keeps_the_peer_spec(self):
        """With no real requirer to go on, the peer spec remains the node's fallback declaration."""
        # Arrange
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"plugin": "^1"}},
                "node_modules/plugin": {"version": "1.0.0", "peerDependencies": {"host": "^2"}},
                "node_modules/host": {"version": "2.1.0"},
            }
        )

        # Act
        host = build_tree(lock).dependencies["plugin"].optional_dependencies["host"]

        # Assert
        assert host.version_defined == "^2"

    def test_optional_peer_installed_only_out_of_reach_is_unresolved_not_linked(self):
        """The frontend/ vitest break: test-utils can't load the server-renderer nested under vue."""
        # Arrange: the only server-renderer sits under vue, where test-utils' lookup never goes
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"vue": "~3.5.43"}, "devDependencies": {"@vue/test-utils": "^2"}},
                "node_modules/vue": {"version": "3.5.43", "dependencies": {"@vue/server-renderer": "3.5.43"}},
                "node_modules/vue/node_modules/@vue/server-renderer": {"version": "3.5.43"},
                "node_modules/@vue/test-utils": {
                    "version": "2.5.1",
                    "peerDependencies": {"@vue/server-renderer": "3.x", "vue": "3.x"},
                    "peerDependenciesMeta": {"@vue/server-renderer": {"optional": True}},
                },
            }
        )

        # Act
        root = build_tree(lock)

        # Assert
        test_utils = root.optional_dependencies["@vue/test-utils"]
        nested = root.dependencies["vue"].dependencies["@vue/server-renderer"]
        assert "@vue/server-renderer" not in test_utils.optional_dependencies
        assert nested.peer_requirements == []
        assert test_utils.unresolved_peers == [
            UnresolvedPeer("@vue/server-renderer", "3.x", optional=True, installed_elsewhere=("3.5.43",))
        ]

    def test_peer_optional_flag_comes_from_the_requirers_meta(self):
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"host": "^1", "plugin": "^1"}},
                "node_modules/host": {"version": "1.0.0"},
                "node_modules/plugin": {
                    "version": "1.0.0",
                    "peerDependencies": {"host": "^1"},
                    "peerDependenciesMeta": {"host": {"optional": True}},
                },
            }
        )

        host = build_tree(lock).dependencies["host"]

        assert host.parent_edges[-1] == IncomingEdge("plugin", "1.0.0", "^1", is_peer=True, optional=True)
        assert host.peer_requirements[-1].optional is True

    def test_required_peer_installed_nowhere_is_recorded_missing(self):
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"plugin": "^1"}},
                "node_modules/plugin": {"version": "1.0.0", "peerDependencies": {"host": "^1"}},
            }
        )

        plugin = build_tree(lock).dependencies["plugin"]

        assert plugin.unresolved_peers == [UnresolvedPeer("host", "^1")]

    def test_optional_peer_installed_nowhere_needs_no_record(self):
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"plugin": "^1"}},
                "node_modules/plugin": {
                    "version": "1.0.0",
                    "peerDependencies": {"host": "^1"},
                    "peerDependenciesMeta": {"host": {"optional": True}},
                },
            }
        )

        assert build_tree(lock).dependencies["plugin"].unresolved_peers == []

    def test_an_ordinary_edge_still_falls_back_to_matching_by_name(self):
        """Only peers lose the fallback: a hand-edited or linked lockfile still links its dependencies."""
        lock = npm_lock(
            {
                "": {"name": "p", "dependencies": {"a": "^1"}},
                "node_modules/a": {"version": "1.0.0", "dependencies": {"x": "^1"}},
                "node_modules/z/node_modules/x": {"version": "1.0.0"},
            }
        )

        assert build_tree(lock).dependencies["a"].dependencies["x"].version_installed == "1.0.0"

    @pytest.mark.parametrize("fixture", ["project1", "project3", "version-constrained"])
    def test_every_edge_in_a_real_lockfile_lands_on_a_copy_that_satisfies_it(self, fixture):
        """npm only installs a copy for an edge it satisfies, so no edge may end up on another copy."""
        # Arrange
        lock = json.loads((TESTDATA_NPM / fixture / "package-lock.json").read_text())
        builder = NPMTreeBuilderV3(lock)

        # Act
        root = builder.build_graph(lock["name"])

        # Assert
        unsatisfied = [
            (node.name, node.version_installed, edge.requirer_name, edge.spec)
            for node in builder.registry.values()
            if node is not root
            for edge in node.parent_edges
            if not edge.spec.startswith("npm:")
            and not version_satisfies_constraint(node.version_installed, edge.spec, ProjectPackagesRegistry.NPM)
        ]
        assert unsatisfied == []

    def test_project3_keeps_each_react_is_copy_to_its_own_requirers(self):
        """rc-util 5 takes its nested react-is 18; prop-types and the rc-util 4 copies take the hoisted 16."""
        # Arrange
        lock = json.loads((TESTDATA_NPM / "project3" / "package-lock.json").read_text())
        builder = NPMTreeBuilderV3(lock)

        # Act
        builder.build_graph(lock["name"])

        # Assert
        nested = builder.registry[("react-is", "18.3.1")]
        hoisted = builder.registry[("react-is", "16.13.1")]
        assert nested.parent_constraints == ["^18.2.0"]
        assert set(hoisted.parent_constraints) == {"^16.13.1", "^16.12.0"}
        assert len(hoisted.parent_constraints) == 5

    def test_project3_keeps_each_color_copy_to_its_own_requirers(self):
        """form-render's color 3 is its own nested copy, apart from the hoisted color 4."""
        # Arrange
        lock = json.loads((TESTDATA_NPM / "project3" / "package-lock.json").read_text())
        builder = NPMTreeBuilderV3(lock)

        # Act
        builder.build_graph(lock["name"])

        # Assert
        assert builder.registry[("color", "3.2.1")].parent_constraints == ["^3.1.2"]
        assert builder.registry[("color", "4.2.3")].parent_constraints == ["^4.2.3"]


# ============================================================================
# Integration test against testdata/npm/project3 (real lockfile with aliases)
# ============================================================================
class TestNpmProject3Integration:
    """Integration tests using the real project3 lockfile (alias-heavy project)."""

    @pytest.fixture
    def project3_path(self):
        """Return path to testdata/npm/project3."""
        path = TESTDATA_NPM / "project3"
        if not path.exists():
            pytest.skip("testdata/npm/project3 not found")
        return str(path)

    def test_alias_packages_present_in_tree(self, project3_path, settings):
        """Test that all npm alias dependencies appear in the dependency tree."""
        # Arrange
        npm_manager = PackageManagerJsNpm(project3_path, settings)

        # Act
        project = npm_manager.project_info()
        deps = project.dependency_tree.dependencies

        # Assert — all aliases declared in package.json must be linked
        for alias in ["lodash-range-tilde", "lodash-range-caret", "ms-zero-caret", "ms-zero-tilde"]:
            assert alias in deps, f"Expected alias '{alias}' in dependency tree"

    def test_chalk_and_chalk_legacy_are_separate_entries(self, project3_path, settings):
        """Test that chalk and chalk-legacy coexist as separate dependencies."""
        # Arrange
        npm_manager = PackageManagerJsNpm(project3_path, settings)

        # Act
        project = npm_manager.project_info()
        deps = project.dependency_tree.dependencies

        # Assert — both the alias and the non-alias version must be present
        assert "chalk" in deps, "Expected 'chalk' (v5) in dependency tree"
        assert "chalk-legacy" in deps, "Expected 'chalk-legacy' alias in dependency tree"
        assert deps["chalk"] is not deps["chalk-legacy"]


# ============================================================================
# Test constraint classification for npm specifiers
# ============================================================================
class TestConstraintClassification:
    """Test that constraint_info.type is set correctly based on version specifiers."""

    @pytest.mark.parametrize(
        "dep_key,dep_section,expected_type",
        [
            ("express", "dependencies", ConstraintType.DECLARED),  # "^4.18.0"
            ("lodash", "dependencies", ConstraintType.DECLARED),  # "~4.17.21"
            ("jest", "optional_dependencies", ConstraintType.NARROWED),  # ">=29.0.0"
        ],
    )
    def test_constraint_type_from_specifier(
        self, dep_key, dep_section, expected_type, npm_project_with_lockfile, settings
    ):
        """Caret/tilde → DECLARED; comparison operator → NARROWED."""
        project = PackageManagerJsNpm(npm_project_with_lockfile, settings).project_info()
        dep = getattr(project.dependency_tree, dep_section)[dep_key]
        assert dep.constraint_info.type == expected_type

    def test_bare_exact_version_is_pinned(self, temp_project_dir, settings):
        """Bare x.y.z (no operator) should be PINNED."""
        pkg_json = Path(temp_project_dir) / "package.json"
        lockfile = Path(temp_project_dir) / "package-lock.json"
        pkg_json.write_text(
            json.dumps(
                {
                    "name": "pin-test",
                    "version": "1.0.0",
                    "dependencies": {"lodash": "4.17.21"},
                }
            )
        )
        lockfile.write_text(
            json.dumps(
                {
                    "name": "pin-test",
                    "version": "1.0.0",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "pin-test", "version": "1.0.0", "dependencies": {"lodash": "4.17.21"}},
                        "node_modules/lodash": {"version": "4.17.21"},
                    },
                }
            )
        )
        project = PackageManagerJsNpm(temp_project_dir, settings).project_info()
        lodash = project.dependency_tree.dependencies["lodash"]
        assert lodash.constraint_info.type == ConstraintType.PINNED
