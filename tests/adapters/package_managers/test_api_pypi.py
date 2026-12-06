"""Tests for the PyPI helpers of the package manager adapters: enrichment, and the logins they send."""

import base64
from unittest.mock import MagicMock
from urllib.parse import urlsplit

import pytest

from ossiq.adapters.package_managers.api_pypi import enrich_registry_constraints, pypi_credentials
from ossiq.domain.common import ConstraintType, PypiIndex, RegistryCredential
from ossiq.domain.project import ConstraintSource, Dependency


def dep(name: str, version: str, **fields) -> Dependency:
    return Dependency(name=name, canonical_name=name, version_installed=version, **fields)


def registry_of(*nodes: Dependency) -> dict[frozenset, Dependency]:
    return {frozenset((node.name, node.version_installed)): node for node in nodes}


def enrich(registry, requires, **options):
    fetch = MagicMock(return_value=requires)
    enrich_registry_constraints(registry, fetch, **options)
    return fetch


class TestEveryParentIsRecorded:
    """A lockfile edge carries no specifier, so each parent's metadata is the only source."""

    REQUIRES = {
        ("django-oauth-toolkit", "3.4.1"): ["oauthlib>=3.3.0"],
        ("django-allauth", "65.19.4"): ['oauthlib<4,>=3.3.0; extra == "socialaccount"'],
    }

    @staticmethod
    def graph(parent_order: list[str]):
        oauthlib = dep("oauthlib", "3.3.1")
        toolkit = dep("django-oauth-toolkit", "3.4.1", dependencies={"oauthlib": oauthlib})
        allauth = dep(
            "django-allauth",
            "65.19.4",
            extras=["socialaccount"],
            optional_dependencies={"oauthlib": oauthlib},
        )
        parents = {"django-oauth-toolkit": toolkit, "django-allauth": allauth}
        return oauthlib, registry_of(oauthlib, *(parents[name] for name in parent_order))

    @pytest.mark.parametrize(
        "order", [["django-oauth-toolkit", "django-allauth"], ["django-allauth", "django-oauth-toolkit"]]
    )
    def test_the_child_ends_up_with_both_specifiers_whichever_parent_comes_first(self, order):
        oauthlib, registry = self.graph(order)

        enrich(registry, self.REQUIRES)

        assert sorted(oauthlib.parent_constraints) == ["<4,>=3.3.0", ">=3.3.0"]

    def test_the_first_parent_fills_the_single_declared_constraint(self):
        oauthlib, registry = self.graph(["django-oauth-toolkit", "django-allauth"])

        enrich(registry, self.REQUIRES)

        assert oauthlib.version_defined == ">=3.3.0"

    def test_a_spec_two_parents_share_is_kept_once_per_parent(self):
        # update_impact removes one occurrence when it swaps out the spec a single parent imposed
        child = dep("idna", "3.20")
        parents = [
            dep("requests", "2.34.2", dependencies={"idna": child}),
            dep("httpx", "0.30", dependencies={"idna": child}),
        ]
        requires = {("requests", "2.34.2"): ["idna<4,>=2.5"], ("httpx", "0.30"): ["idna<4,>=2.5"]}

        enrich(registry_of(child, *parents), requires)

        assert child.parent_constraints == ["<4,>=2.5", "<4,>=2.5"]

    def test_a_dependency_already_declared_keeps_its_declared_constraint(self):
        child = dep("oauthlib", "3.3.1", version_defined="~=3.3")
        parent = dep("django-oauth-toolkit", "3.4.1", dependencies={"oauthlib": child})

        enrich(registry_of(child, parent), {("django-oauth-toolkit", "3.4.1"): ["oauthlib>=3.3.0"]})

        assert child.version_defined == "~=3.3"
        assert child.parent_constraints == [">=3.3.0"]

    def test_an_additive_constraint_type_is_never_downgraded(self):
        child = dep(
            "oauthlib", "3.3.1", constraint_info=ConstraintSource(type=ConstraintType.ADDITIVE, source_file="x")
        )
        parent = dep("django-oauth-toolkit", "3.4.1", dependencies={"oauthlib": child})

        enrich(registry_of(child, parent), {("django-oauth-toolkit", "3.4.1"): ["oauthlib>=3.3.0"]})

        assert child.constraint_info.type == ConstraintType.ADDITIVE


class TestExtrasAndMarkers:
    def test_a_requirement_gated_on_an_extra_the_parent_enables_is_recorded(self):
        child = dep("oauthlib", "3.3.1")
        parent = dep("django-allauth", "65.19.4", extras=["socialaccount"], optional_dependencies={"oauthlib": child})

        enrich(registry_of(child, parent), {("django-allauth", "65.19.4"): ['oauthlib<4; extra == "socialaccount"']})

        assert child.version_defined == "<4"

    def test_an_extra_the_parent_does_not_enable_records_nothing(self):
        child = dep("oauthlib", "3.3.1")
        parent = dep("django-allauth", "65.19.4", optional_dependencies={"oauthlib": child})

        enrich(registry_of(child, parent), {("django-allauth", "65.19.4"): ['oauthlib<4; extra == "socialaccount"']})

        assert child.version_defined is None
        assert child.parent_constraints == []

    @pytest.mark.parametrize(("floor", "recorded"), [("3.12", False), ("3.10", True), (None, True)])
    def test_the_python_floor_decides_whether_an_older_python_requirement_counts(self, floor, recorded):
        child = dep("tomli", "2.4.1")
        parent = dep("pylint", "4.0.9", dependencies={"tomli": child})

        enrich(
            registry_of(child, parent),
            {("pylint", "4.0.9"): ['tomli>=1.1; python_version < "3.11"']},
            python_floor=floor,
        )

        assert bool(child.parent_constraints) is recorded


class TestWhatIsFetched:
    def test_the_project_root_is_never_fetched(self):
        # PyPI may hold an unrelated package of the same name as the project
        child = dep("django", "6.0.7")
        root = dep("ossiq-pro", "0.1.5", dependencies={"django": child})
        parent = dep("wagtail", "7.4.2", dependencies={"django": child})

        fetch = enrich(registry_of(child, root, parent), {("wagtail", "7.4.2"): ["django>=5.2"]}, root=root)

        assert fetch.call_args.args[0] == [("wagtail", "7.4.2")]

    def test_nothing_is_fetched_when_no_package_has_children(self):
        fetch = enrich(registry_of(dep("click", "8.5.0")), {})

        fetch.assert_not_called()

    def test_a_failed_fetch_leaves_the_graph_untouched(self):
        child = dep("oauthlib", "3.3.1")
        parent = dep("django-oauth-toolkit", "3.4.1", dependencies={"oauthlib": child})

        enrich(registry_of(child, parent), {})

        assert child.version_defined is None
        assert child.parent_constraints == []

    def test_an_unconstrained_requirement_records_no_constraint(self):
        child = dep("regex", "2026.7.19")
        parent = dep("tiktoken", "0.14.0", dependencies={"regex": child})

        enrich(registry_of(child, parent), {("tiktoken", "0.14.0"): ["regex"]})

        assert child.parent_constraints == []
        assert child.version_defined is None


def lookup(*pairs: tuple[str, str]):
    """A `~/.netrc` stand-in: the login for a URL whose host is listed."""
    entries = dict(pairs)
    return lambda url: (entries[urlsplit(url).hostname], "netrc-secret") if urlsplit(url).hostname in entries else None


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class TestPypiCredentials:
    """The login a package manager sends to an index, found where that package manager finds it."""

    ENV: dict[str, str] = {}
    NO_NETRC = staticmethod(lookup())

    def test_the_userinfo_of_the_index_url_is_a_basic_login_for_the_index_and_its_host(self):
        indexes = [PypiIndex("https://__token__:s3%2Fcret@pkgs.test/artifactory/api/pypi/py/simple", "`PIP_INDEX_URL`")]

        credentials = pypi_credentials(indexes, self.ENV, self.NO_NETRC)

        assert set(credentials) == {"//pkgs.test/artifactory/api/pypi/py", "//pkgs.test"}
        credential = credentials["//pkgs.test"]
        assert credential.authorization == basic("__token__", "s3/cret")
        assert credential.source == "the userinfo of `PIP_INDEX_URL`"

    def test_a_secret_never_shows_in_the_credentials_repr(self):
        credentials = pypi_credentials([PypiIndex("https://u:hunter2@pkgs.test/simple", "x")], self.ENV, self.NO_NETRC)

        assert "hunter2" not in repr(credentials)

    def test_a_named_uv_index_logs_in_with_its_two_variables(self):
        env = {"UV_INDEX_MY_CORP_USERNAME": "ci", "UV_INDEX_MY_CORP_PASSWORD": "tok"}

        credentials = pypi_credentials([PypiIndex("https://pkgs.test/simple", "x", "my-corp")], env, self.NO_NETRC)

        assert credentials["//pkgs.test"].authorization == basic("ci", "tok")
        assert credentials["//pkgs.test"].source == "`UV_INDEX_MY_CORP_USERNAME` and `UV_INDEX_MY_CORP_PASSWORD`"

    def test_a_username_without_its_password_names_the_variable_to_set(self):
        env = {"UV_INDEX_ACME_USERNAME": "ci"}

        credential = pypi_credentials([PypiIndex("https://pkgs.test/simple", "x", "acme")], env, self.NO_NETRC)[
            "//pkgs.test"
        ]

        assert credential.authorization is None
        assert credential.missing_variable == "UV_INDEX_ACME_PASSWORD"

    def test_netrc_is_the_last_resort(self):
        credentials = pypi_credentials(
            [PypiIndex("https://pkgs.test/simple", "x")], self.ENV, lookup(("pkgs.test", "robot"))
        )

        assert credentials["//pkgs.test"].authorization == basic("robot", "netrc-secret")
        assert credentials["//pkgs.test"].source == "the `~/.netrc` entry for `pkgs.test`"

    def test_the_url_wins_over_the_variables_and_those_over_netrc(self):
        env = {"UV_INDEX_ACME_USERNAME": "env-user", "UV_INDEX_ACME_PASSWORD": "env-pass"}
        netrc = lookup(("pkgs.test", "robot"))

        by_url = pypi_credentials([PypiIndex("https://u:p@pkgs.test/simple", "x", "acme")], env, netrc)
        by_env = pypi_credentials([PypiIndex("https://pkgs.test/simple", "x", "acme")], env, netrc)

        assert by_url["//pkgs.test"].authorization == basic("u", "p")
        assert by_env["//pkgs.test"].authorization == basic("env-user", "env-pass")

    def test_an_index_with_no_login_adds_nothing(self):
        assert pypi_credentials([PypiIndex("https://pypi.org/simple", "x")], self.ENV, self.NO_NETRC) == {}

    def test_the_first_login_for_a_host_is_the_one_its_other_files_get(self):
        indexes = [
            PypiIndex("https://a:1@pkgs.test/one/simple", "x"),
            PypiIndex("https://b:2@pkgs.test/two/simple", "x"),
        ]

        credentials = pypi_credentials(indexes, self.ENV, self.NO_NETRC)

        assert credentials["//pkgs.test/one"].authorization == basic("a", "1")
        assert credentials["//pkgs.test/two"].authorization == basic("b", "2")
        assert credentials["//pkgs.test"].authorization == basic("a", "1")


class TestStoredAndKeyringLogins:
    """After the URL, the variables and netrc, uv's credentials store and then a keyring, as uv does."""

    NO_NETRC = staticmethod(lookup())

    @staticmethod
    def finds(source: str, user: str, secret: str, seen: list | None = None):
        def lookup_login(url: str, username: str | None) -> RegistryCredential:
            if seen is not None:
                seen.append((url, username))
            return RegistryCredential(source, basic(user, secret))

        return lookup_login

    @staticmethod
    def finds_nothing(seen: list):
        return lambda url, username: seen.append((url, username))

    def test_a_username_in_the_url_is_completed_from_the_keyring_and_is_what_it_is_asked_about(self):
        seen: list = []
        indexes = [PypiIndex("https://oauth2accesstoken@pkgs.test/simple", "`index-url`")]

        credentials = pypi_credentials(indexes, {}, self.NO_NETRC, keyring=self.finds("your keyring", "u", "k", seen))

        assert credentials["//pkgs.test"].authorization == basic("u", "k")
        assert seen == [("https://oauth2accesstoken@pkgs.test/simple", "oauth2accesstoken")]

    def test_the_store_is_asked_before_the_keyring_and_the_keyring_not_at_all_when_it_answers(self):
        asked: list = []
        indexes = [PypiIndex("https://pkgs.test/simple", "x")]

        credentials = pypi_credentials(
            indexes,
            {},
            self.NO_NETRC,
            stored=self.finds("the store", "s", "1"),
            keyring=self.finds("your keyring", "k", "2", asked),
        )

        assert credentials["//pkgs.test"].authorization == basic("s", "1")
        assert asked == []

    def test_netrc_beats_the_store(self):
        credentials = pypi_credentials(
            [PypiIndex("https://pkgs.test/simple", "x")],
            {},
            lookup(("pkgs.test", "robot")),
            stored=self.finds("the store", "s", "1"),
        )

        assert credentials["//pkgs.test"].authorization == basic("robot", "netrc-secret")

    def test_a_username_in_the_url_ignores_a_netrc_entry_for_someone_else(self):
        credentials = pypi_credentials(
            [PypiIndex("https://alice@pkgs.test/simple", "x")], {}, lookup(("pkgs.test", "robot"))
        )

        assert credentials["//pkgs.test"].authorization == basic("alice", "")

    def test_a_half_set_variable_pair_is_completed_by_the_store_before_it_is_an_error(self):
        env = {"UV_INDEX_ACME_USERNAME": "ci"}
        seen: list = []

        credentials = pypi_credentials(
            [PypiIndex("https://pkgs.test/simple", "x", "acme")],
            env,
            self.NO_NETRC,
            stored=self.finds("the store", "ci", "stored", seen),
        )

        assert credentials["//pkgs.test"].authorization == basic("ci", "stored")
        assert seen == [("https://pkgs.test/simple", "ci")]

    def test_a_half_set_pair_still_names_the_variable_when_nothing_completes_it(self):
        seen: list = []

        credential = pypi_credentials(
            [PypiIndex("https://pkgs.test/simple", "x", "acme")],
            {"UV_INDEX_ACME_USERNAME": "ci"},
            self.NO_NETRC,
            stored=self.finds_nothing(seen),
            keyring=self.finds_nothing(seen),
        )["//pkgs.test"]

        assert credential.missing_variable == "UV_INDEX_ACME_PASSWORD"
        assert len(seen) == 2

    def test_pypi_org_is_never_looked_up(self):
        seen: list = []

        credentials = pypi_credentials(
            [PypiIndex("https://pypi.org/simple", "x")],
            {},
            self.NO_NETRC,
            stored=self.finds_nothing(seen),
            keyring=self.finds_nothing(seen),
        )

        assert credentials == {} and seen == []
