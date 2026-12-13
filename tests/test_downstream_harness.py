"""Unit tests for the downstream gate logic in ``tests/downstream/run_downstream.py``."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

_HARNESS = Path(__file__).parent / "downstream" / "run_downstream.py"


def _load_harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location("run_downstream", _HARNESS)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


harness = _load_harness()

_OUTPUT = """\
=========================== short test summary info ============================
FAILED tests/test_a.py::test_one[x-y] - AssertionError
FAILED tests/test_a.py::test_two
ERROR tests/test_b.py::test_three - fixture error
2 failed, 10 passed
"""


def test_failed_ids_reads_failed_and_error_lines() -> None:
    assert harness.failed_ids(_OUTPUT) == {
        "tests/test_a.py::test_one[x-y]",
        "tests/test_a.py::test_two",
        "tests/test_b.py::test_three",
    }


def test_load_expected_skips_comments_and_blanks(tmp_path: Path) -> None:
    f = tmp_path / "expected.txt"
    f.write_text("# why\n\ntests/test_a.py::test_two\n  tests/test_b.py::test_three  \n", "utf-8")
    assert harness.load_expected(f) == {"tests/test_a.py::test_two", "tests/test_b.py::test_three"}


@pytest.fixture
def expected_file(tmp_path: Path) -> Path:
    f = tmp_path / "expected.txt"
    f.write_text(
        "tests/test_a.py::test_one[x-y]\ntests/test_a.py::test_two\n"
        "tests/test_b.py::test_three\ntests/test_gone.py::test_fixed\n",
        "utf-8",
    )
    return f


def test_judge_passes_when_failures_are_all_expected(
    expected_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert harness.judge(1, _OUTPUT, expected_file) == 0
    out = capsys.readouterr().out
    assert "now passes" in out
    assert "tests/test_gone.py::test_fixed" in out


def test_judge_fails_on_a_new_failure(
    expected_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = _OUTPUT + "FAILED tests/test_c.py::test_new\n"
    assert harness.judge(1, extra, expected_file) == 1
    assert "NEW FAILURE: tests/test_c.py::test_new" in capsys.readouterr().out


def test_judge_fails_when_pytest_crashes(expected_file: Path) -> None:
    assert harness.judge(2, "", expected_file) == 2
    assert harness.judge(5, "", expected_file) == 5


def test_judge_without_list_returns_pytest_exit_code() -> None:
    assert harness.judge(1, _OUTPUT, None) == 1
    assert harness.judge(0, "", None) == 0
