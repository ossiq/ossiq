from __future__ import annotations

import sys
from unittest.mock import patch

import pytest

from ossiq.service.upgrade.runner import TAIL_LINES, run_command


def python(code: str) -> str:
    # cmd.exe has no `;` separator, so multi-statement commands go through Python to run the same on Windows.
    return f'"{sys.executable}" -c "{code}"'


def test_a_passing_command_reports_exit_zero_and_its_output(tmp_path) -> None:
    run = run_command("echo hello", tmp_path)

    assert (run.exit_code, run.output_tail) == (0, "hello")


def test_a_failing_command_reports_its_exit_code_and_both_streams(tmp_path) -> None:
    run = run_command(python("import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"), tmp_path)

    assert run.exit_code == 3
    assert set(run.output_tail.splitlines()) == {"out", "err"}


def test_a_passing_command_sends_only_its_own_line(tmp_path) -> None:
    lines: list[str] = []
    command = python("print('a'); print('b')")

    run_command(command, tmp_path, lines.append)

    assert lines == [f"$ {command}"]


def test_a_failing_command_sends_all_it_printed(tmp_path) -> None:
    lines: list[str] = []
    command = python("import sys; print('a'); print('b'); sys.exit(1)")

    run_command(command, tmp_path, lines.append)

    assert lines == [f"$ {command}", "a", "b"]


def test_an_interrupted_command_sends_what_it_had_printed(tmp_path) -> None:
    def stuck():
        yield "a\n"
        raise KeyboardInterrupt

    lines: list[str] = []
    with patch("subprocess.Popen") as popen, pytest.raises(KeyboardInterrupt):
        popen.return_value.__enter__.return_value.stdout = stuck()
        run_command("hangs", tmp_path, lines.append)

    assert lines == ["$ hangs", "a"]


def test_a_live_run_sends_the_output_of_a_passing_command(tmp_path) -> None:
    lines: list[str] = []
    command = python("print('a')")

    run_command(command, tmp_path, lines.append, live=True)

    assert lines == [f"$ {command}", "a"]


def test_a_command_that_asks_a_question_gets_end_of_input(tmp_path) -> None:
    assert run_command(python("input()"), tmp_path).exit_code != 0


def test_the_command_runs_in_the_project_directory(tmp_path) -> None:
    (tmp_path / "marker").write_text("")

    assert run_command("test -f marker", tmp_path).exit_code == 0


def test_only_the_tail_of_a_long_output_is_kept(tmp_path) -> None:
    run = run_command(f"seq 1 {TAIL_LINES * 3}", tmp_path)

    lines = run.output_tail.splitlines()
    assert len(lines) == TAIL_LINES
    assert lines[-1] == str(TAIL_LINES * 3)
