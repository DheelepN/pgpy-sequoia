"""Unit tests for the pure parsing helpers in ``scripts/adoption_watch.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPT = Path(__file__).parent.parent / "scripts" / "adoption_watch.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("adoption_watch", _SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses needs the module registered
    spec.loader.exec_module(module)
    return module


watch = _load()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('python-version: ["3.11", "3.12"]', False),
        ('python-version: ["3.12", "3.13"]', True),
        ("python-version: 3.14", True),
        ('        python-version:\n          - "3.12"\n', False),
        ('        python-version:\n          - "3.12"\n          - "3.13"\n', True),
        ('    "Programming Language :: Python :: 3.12",', False),
        ('    "Programming Language :: Python :: 3.13",', True),
        ("black==23.13.0", False),
        ("idna from 3.13 to 3.15", False),
        ("python-version: 3.2", False),
    ],
)
def test_mentions_new_python(text: str, expected: bool) -> None:
    assert watch.mentions_new_python(text) is expected


def test_pinned_version_normalizes_names() -> None:
    text = (
        "django==5.2.1\n"
        "PGPy==0.6.0\n"
        "    # via edx-enterprise\n"
        "pgpy-sequoia==0.6.1 ; python_version > '3.9'\n"
    )
    assert watch.pinned_version(text, "pgpy") == "0.6.0"
    assert watch.pinned_version(text, "pgpy-sequoia") == "0.6.1"
    assert watch.pinned_version(text, "pgpy_sequoia") == "0.6.1"
    assert watch.pinned_version(text, "absent") is None


def test_render_handles_missing_data() -> None:
    out = watch.render({"pgpy-sequoia": None, "pgpy": {"last_day": 1}}, None, {"k": 1}, [])
    assert "Not available" in out
    assert "| pgpy-sequoia | n/a | n/a | n/a |" in out
    assert "None." in out


def test_render_reports_partial_search_results() -> None:
    out = watch.render({}, (["a/b"], 2), {}, [])
    assert "- a/b" in out
    assert "2 of 5 searches failed" in out
    assert "None found." not in out
    assert "None found." in watch.render({}, ([], 0), {}, [])
