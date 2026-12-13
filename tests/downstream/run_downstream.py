"""Harness to validate pgpy-sequoia against pinned downstream suites in a throwaway env.

NOTE: Do not invoke without explicit approval to execute third-party test suites.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

PINNED_TARGETS = {
    "apprise": {
        "repo": "https://github.com/caronc/apprise.git",
        "commit": "9d71fe7a2a5da81cbefbe82453ab5e8d4c75398e",
        "tests": [
            "tests/test_utils_pgp.py",
            "tests/test_plugin_email.py",
            "tests/test_plugin_deltachat.py",
        ],
    },
    "gemato": {
        "repo": "https://github.com/gentoo/gemato.git",
        "commit": "3fb1ce97da9546fbd7b079884403f95537fb6e3f",
        "tests": ["tests/test_openpgp.py"],
    },
    # edx-enterprise has no PGP test of its own (checked at the pinned commit). Its only
    # PGPy call is validate_pgp_key(); our own test reproduces that exact try/except.
    "edx-enterprise": {
        "repo": "https://github.com/openedx/edx-enterprise.git",
        "commit": "e392fb55ad19ee5e43c2b8afa3408eba120407c4",
        "own_test": "tests/downstream/test_edx_pgp_validator.py",
    },
}


def run_own_test(spec: dict[str, Any], wheel_path: Path, expected: Path | None) -> int:
    """Run a test that lives in this repository against the wheel in a throwaway venv."""
    uv = shutil.which("uv")
    if uv is None:
        raise RuntimeError("uv is required")
    test_file = ROOT / str(spec["own_test"])
    with tempfile.TemporaryDirectory(prefix="pgpy-downstream-own-") as tmp:
        tmp_path = Path(tmp)
        venv_dir = tmp_path / "venv"
        subprocess.run([uv, "venv", str(venv_dir)], check=True)
        win_py = venv_dir / "Scripts/python.exe"
        py = win_py if win_py.exists() else venv_dir / "bin/python"
        subprocess.run(
            [uv, "pip", "install", "--python", str(py), str(wheel_path), "pytest", "cryptography"],
            check=True,
        )
        shutil.copy(test_file, tmp_path / test_file.name)
        return run_pytest(py, [test_file.name], tmp_path, expected)


_RESULT_LINE = re.compile(r"^(?:FAILED|ERROR) (\S+)")


def load_expected(path: Path) -> set[str]:
    """Read expected-failure test ids; blank lines and ``#`` comments are ignored."""
    ids = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            ids.add(line)
    return ids


def failed_ids(pytest_output: str) -> set[str]:
    """Collect the test ids reported by ``pytest -rf`` as FAILED or ERROR."""
    return {m.group(1) for line in pytest_output.splitlines() if (m := _RESULT_LINE.match(line))}


def judge(returncode: int, output: str, expected_path: Path | None) -> int:
    """Turn a pytest run into the gate result.

    Without an expected-failure list the pytest exit code is returned unchanged. With a list, only
    failures outside the list fail the gate; listed tests that now pass are reported so the list
    can be trimmed when an upstream gap closes.
    """
    if expected_path is None:
        return returncode
    if returncode not in (0, 1):
        print(f"GATE FAIL: pytest did not complete normally (exit code {returncode}).")
        return returncode
    expected = load_expected(expected_path)
    failed = failed_ids(output)
    new = sorted(failed - expected)
    fixed = sorted(expected - failed)
    print(
        f"GATE: {len(failed)} failed, {len(expected)} expected, {len(new)} new, {len(fixed)} fixed"
    )
    for test_id in fixed:
        print(f"  now passes (remove from {expected_path.name}): {test_id}")
    for test_id in new:
        print(f"  NEW FAILURE: {test_id}")
    return 1 if new else 0


def run_pytest(py: Path, tests: list[str], cwd: Path, expected: Path | None) -> int:
    """Run pytest in *cwd*, echo its output, and return the gate result."""
    cmd = [str(py), "-m", "pytest", *tests, "-p", "no:cacheprovider"]
    if expected is not None:
        cmd += ["-rfE", "--tb=no"]
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    print(proc.stdout)
    print(proc.stderr)
    return judge(proc.returncode, proc.stdout, expected)


def run_target(
    name: str, wheel_path: Path, commit: str | None, expected: Path | None = None
) -> int:
    uv = shutil.which("uv")
    git = shutil.which("git")
    if uv is None or git is None:
        raise RuntimeError("uv and git are required")
    spec = PINNED_TARGETS[name]
    if "own_test" in spec:
        return run_own_test(spec, wheel_path, expected)
    resolved_commit = commit or spec.get("commit")
    with tempfile.TemporaryDirectory(prefix=f"pgpy-downstream-{name}-") as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / name
        subprocess.run([git, "clone", "--depth", "1", spec["repo"], str(repo_dir)], check=True)
        if resolved_commit:
            subprocess.run(
                [git, "-C", str(repo_dir), "fetch", "--depth", "1", "origin", resolved_commit],
                check=True,
            )
            subprocess.run([git, "-C", str(repo_dir), "checkout", resolved_commit], check=True)
        venv_dir = tmp_path / "venv"
        subprocess.run([uv, "venv", str(venv_dir)], check=True)
        win_py = venv_dir / "Scripts/python.exe"
        py = win_py if win_py.exists() else venv_dir / "bin/python"
        extra_target = f"{repo_dir}[all-plugins]" if name == "apprise" else str(repo_dir)
        extra_deps = ["pytest", "mock", "pytest-mock"] if name == "apprise" else ["pytest"]
        subprocess.run(
            [uv, "pip", "install", "--python", str(py), extra_target, *extra_deps],
            check=True,
        )
        subprocess.run(
            [uv, "pip", "uninstall", "--python", str(py), "PGPy", "pgpy13", "PGPym"],
            check=False,
        )
        subprocess.run(
            [uv, "pip", "install", "--python", str(py), "--force-reinstall", str(wheel_path)],
            check=True,
        )
        return run_pytest(py, list(spec["tests"]), repo_dir, expected)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=sorted(PINNED_TARGETS))
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--commit", default=None)
    parser.add_argument(
        "--expected-failures",
        type=Path,
        default=None,
        help="File of known-failing test ids; only failures outside it fail the run.",
    )
    parser.add_argument("--i-approve-third-party-exec", action="store_true", required=True)
    args = parser.parse_args()
    return run_target(args.target, args.wheel, args.commit, args.expected_failures)


if __name__ == "__main__":
    raise SystemExit(main())
