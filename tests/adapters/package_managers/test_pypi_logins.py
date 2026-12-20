"""Tests for the logins read from uv's credentials store and from a keyring, against real files and commands."""

import base64
import os
import stat
import sys
from pathlib import Path

import pytest

from ossiq.adapters.package_managers import pypi_logins
from ossiq.adapters.package_managers.pypi_logins import (
    clear_login_caches,
    keyring_credential,
    keyring_with_username,
    pip_keyring_lookup,
    uv_keyring_lookup,
    uv_stored_credential,
)

URL = "https://pkgs.test/team/py/simple"


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


@pytest.fixture(autouse=True)
def fresh_caches():
    clear_login_caches()
    yield
    clear_login_caches()


@pytest.fixture
def store(tmp_path, monkeypatch):
    """Point uv's credentials store at a temporary directory and return a writer for its file."""
    monkeypatch.setenv("UV_CREDENTIALS_DIR", str(tmp_path))

    def write(text: str) -> None:
        (tmp_path / "credentials.toml").write_text(text)

    return write


class TestUvStoredCredential:
    def test_a_basic_entry_covering_the_index_is_its_login(self, store):
        store(
            '[[credential]]\nservice = "https://pkgs.test/team"\nusername = "ci"\nscheme = "basic"\npassword = "pw"\n'
        )

        credential = uv_stored_credential(URL, None)

        assert credential is not None
        assert credential.authorization == basic("ci", "pw")
        assert credential.source == "the uv credentials store (`uv auth login`)"

    def test_the_entry_with_the_longest_path_wins(self, store):
        store(
            '[[credential]]\nservice = "https://pkgs.test"\nusername = "ci"\npassword = "host"\n'
            '[[credential]]\nservice = "https://pkgs.test/team/py"\nusername = "ci"\npassword = "repo"\n'
        )

        credential = uv_stored_credential(URL, "ci")

        assert credential is not None and credential.authorization == basic("ci", "repo")

    def test_the_username_must_match_when_the_index_names_one(self, store):
        store('[[credential]]\nservice = "https://pkgs.test"\nusername = "alice"\npassword = "pw"\n')

        assert uv_stored_credential(URL, "bob") is None
        assert uv_stored_credential(URL, "alice") is not None

    def test_a_bearer_entry_is_a_bearer_login(self, store):
        store('[[credential]]\nservice = "https://pkgs.test"\nscheme = "bearer"\ntoken = "tok"\n')

        credential = uv_stored_credential(URL, None)

        assert credential is not None and credential.authorization == "Bearer tok"

    @pytest.mark.parametrize(
        "service", ["https://other.test", "http://pkgs.test", "https://pkgs.test:8443", "https://pkgs.test/teamx"]
    )
    def test_an_entry_for_another_origin_or_path_does_not_cover_the_index(self, store, service):
        store(f'[[credential]]\nservice = "{service}"\nusername = "ci"\npassword = "pw"\n')

        assert uv_stored_credential(URL, None) is None

    def test_the_default_port_is_the_same_as_none(self, store):
        store('[[credential]]\nservice = "https://pkgs.test:443"\nusername = "ci"\npassword = "pw"\n')

        assert uv_stored_credential(URL, None) is not None

    def test_a_missing_or_unreadable_store_is_no_login(self, store, tmp_path):
        assert uv_stored_credential(URL, None) is None
        store("this is not toml [[")
        assert uv_stored_credential(URL, None) is None

    def test_a_secret_never_shows_in_the_credentials_repr(self, store):
        store('[[credential]]\nservice = "https://pkgs.test"\nusername = "ci"\npassword = "hunter2"\n')

        assert "hunter2" not in repr(uv_stored_credential(URL, None))


@pytest.fixture
def keyring_on_path(tmp_path, monkeypatch):
    """Put a fake `keyring` command first on PATH and return a writer for its script; it logs its arguments."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "keyring.log"
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    def write(body: str) -> Path:
        # On Windows shutil.which finds only PATHEXT names; the sh body never runs there.
        script = bin_dir / ("keyring.bat" if sys.platform == "win32" else "keyring")
        script.write_text(f'#!/bin/sh\necho "$@" >> "{log}"\n{body}\n')
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        return log

    return write


@pytest.mark.skipif(sys.platform == "win32", reason="the fake keyring is a POSIX shell script")
class TestKeyringCredential:
    def test_with_a_username_it_asks_for_the_password_of_that_user(self, keyring_on_path):
        log = keyring_on_path('echo "s3cret"')

        credential = keyring_credential(URL, "oauth2accesstoken")

        assert credential is not None
        assert credential.authorization == basic("oauth2accesstoken", "s3cret")
        assert log.read_text().splitlines() == [f"get {URL} oauth2accesstoken"]

    def test_without_a_username_it_asks_for_both_and_reads_two_lines(self, keyring_on_path):
        log = keyring_on_path('echo "robot"; echo "s3cret"')

        credential = keyring_credential(URL, None)

        assert credential is not None and credential.authorization == basic("robot", "s3cret")
        assert log.read_text().splitlines() == [f"get {URL} --mode creds"]

    def test_the_host_is_asked_when_the_full_url_has_nothing(self, keyring_on_path):
        log = keyring_on_path('[ "$2" = "pkgs.test" ] && echo "s3cret" || exit 1')

        credential = keyring_credential("https://u@pkgs.test/team/py/simple", "u")

        assert credential is not None and credential.authorization == basic("u", "s3cret")
        # The userinfo is not part of the service the keyring is asked about.
        assert log.read_text().splitlines() == [f"get {URL} u", "get pkgs.test u"]

    def test_a_keyring_with_nothing_for_it_is_no_login(self, keyring_on_path):
        keyring_on_path("exit 1")

        assert keyring_credential(URL, "u") is None

    def test_one_answer_with_no_password_is_no_login(self, keyring_on_path):
        keyring_on_path('echo "only-a-username"')

        assert keyring_credential(URL, None) is None

    def test_a_missing_command_is_no_login(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", str(tmp_path))

        assert keyring_credential(URL, "u") is None

    def test_a_keyring_that_does_not_answer_in_time_is_no_login(self, keyring_on_path, monkeypatch):
        keyring_on_path("sleep 5")
        monkeypatch.setattr(pypi_logins, "KEYRING_TIMEOUT", 0.2)

        assert keyring_credential(URL, "u") is None

    def test_it_is_never_given_a_terminal_to_ask_on(self, keyring_on_path, tmp_path):
        keyring_on_path(f'[ -t 0 ] && echo tty > "{tmp_path}/tty"; echo ok')

        keyring_credential(URL, "u")

        assert not (tmp_path / "tty").exists()

    def test_an_answer_is_asked_for_once_per_scan(self, keyring_on_path):
        log = keyring_on_path('echo "s3cret"')

        keyring_credential(URL, "u")
        keyring_credential(URL, "u")

        assert len(log.read_text().splitlines()) == 1


class TestUvKeyringLookup:
    def test_the_default_provider_asks_no_keyring(self, keyring_on_path):
        keyring_on_path("exit 1")

        assert uv_keyring_lookup([{}], {}) is None

    def test_the_subprocess_provider_from_the_settings_does(self, keyring_on_path):
        keyring_on_path("exit 1")

        assert uv_keyring_lookup([{"keyring-provider": "subprocess"}], {}) is keyring_with_username

    def test_the_highest_layer_that_sets_it_decides(self, keyring_on_path):
        keyring_on_path("exit 1")
        layers = [{"keyring-provider": "disabled"}, {"keyring-provider": "subprocess"}]

        assert uv_keyring_lookup(layers, {}) is None

    def test_the_environment_beats_the_settings(self, keyring_on_path):
        keyring_on_path("exit 1")

        assert uv_keyring_lookup([{}], {"UV_KEYRING_PROVIDER": "subprocess"}) is keyring_with_username

    def test_no_keyring_command_means_no_lookup(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", str(tmp_path))

        assert uv_keyring_lookup([{"keyring-provider": "subprocess"}], {}) is None

    def test_uv_asks_the_keyring_only_with_a_username(self, keyring_on_path):
        log = keyring_on_path('echo "s3cret"')

        assert keyring_with_username(URL, None) is None
        assert not log.exists()


class TestPipKeyringLookup:
    @staticmethod
    def configure(monkeypatch, *lines: str) -> None:
        monkeypatch.setattr(pypi_logins, "pip_config_list", lambda path: "\n".join(lines))

    def test_auto_is_the_default_and_asks_the_keyring(self, keyring_on_path, monkeypatch):
        keyring_on_path("exit 1")
        self.configure(monkeypatch)

        assert pip_keyring_lookup(".") is keyring_credential

    def test_disabled_asks_no_keyring(self, keyring_on_path, monkeypatch):
        keyring_on_path("exit 1")
        self.configure(monkeypatch, "global.keyring-provider='disabled'")

        assert pip_keyring_lookup(".") is None

    def test_auto_respects_no_input_but_a_named_provider_does_not(self, keyring_on_path, monkeypatch):
        keyring_on_path("exit 1")
        self.configure(monkeypatch, "global.no-input='true'")
        assert pip_keyring_lookup(".") is None

        self.configure(monkeypatch, "global.no-input='true'", "global.keyring-provider='subprocess'")
        assert pip_keyring_lookup(".") is keyring_credential

    def test_no_keyring_command_means_no_lookup(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", str(tmp_path))
        self.configure(monkeypatch)

        assert pip_keyring_lookup(".") is None
