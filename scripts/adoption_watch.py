"""Weekly adoption watch for pgpy-sequoia (standard library only).

Reports public signals that someone depends on, or is about to need, this package:

* PyPI download counts for pgpy-sequoia and the PGPy forks it competes with.
* Public repositories that declare ``pgpy-sequoia`` (GitHub code search; needs a token).
* Open edX: does ``edx-platform`` pin ``pgpy-sequoia`` yet, and does its CI already test
  Python 3.13 or newer (the point where PGPy 0.6.0 breaks and our outreach becomes useful).

Run ``python scripts/adoption_watch.py --help``. Markdown goes to stdout, so a workflow can
append it to ``$GITHUB_STEP_SUMMARY``. A trigger is a one-time event worth acting on; with
``--open-issues`` each new trigger becomes an issue in this repository (deduplicated by title).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass

OWN_REPO = "DheelepN/pgpy-sequoia"
PACKAGES = ("pgpy-sequoia", "pgpy", "pgpy13", "pgpym")
EDX_REPO = "openedx/edx-platform"
DEPENDENT_QUERIES = (
    "pgpy-sequoia filename:requirements.txt",
    "pgpy-sequoia filename:requirements.in",
    "pgpy-sequoia filename:pyproject.toml",
    "pgpy-sequoia filename:setup.py",
    "pgpy-sequoia filename:Pipfile",
)
# A Python version >= 3.13 written as a CI matrix entry, a setup-python value, or a classifier.
_NEW_PYTHON = re.compile(
    r"""(?:python-version\s*:\s*\[?[^\n]*|^\s*-\s*|Python\s*::\s*)["']?3\.(?:1[3-9]|[2-9]\d)\b""",
    re.IGNORECASE | re.MULTILINE,
)
_PIN = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+)==(?P<version>[^\s;#]+)", re.MULTILINE)


@dataclass
class Trigger:
    """A one-time event that should make the owner act."""

    id: str
    title: str
    body: str


def http_json(url: str, token: str | None = None, attempts: int = 3) -> object | None:
    """GET *url* and decode JSON; retry network errors, return None when all attempts fail."""
    headers = {"User-Agent": "pgpy-sequoia-adoption-watch", "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(attempts):
        request = urllib.request.Request(url, headers=headers)  # noqa: S310
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code < 500 and exc.code != 429:
                return None  # a client error will not fix itself on retry
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            pass
        if attempt + 1 < attempts:
            time.sleep(2 * (attempt + 1))
    return None


def pinned_version(requirements_text: str, package: str) -> str | None:
    """Return the pinned version of *package* in a compiled requirements file, if any."""
    wanted = package.lower().replace("_", "-")
    for match in _PIN.finditer(requirements_text):
        if match.group("name").lower().replace("_", "-") == wanted:
            return match.group("version")
    return None


def mentions_new_python(text: str) -> bool:
    """Return True if *text* lists Python 3.13 or newer as a tested or supported version."""
    return _NEW_PYTHON.search(text) is not None


def github_file(repo: str, path: str, token: str | None) -> str | None:
    """Read a text file from a repository's default branch through the contents API."""
    data = http_json(f"https://api.github.com/repos/{repo}/contents/{path}", token)
    if not isinstance(data, dict) or "content" not in data:
        return None
    return base64.b64decode(data["content"]).decode("utf-8", "replace")


def github_dir(repo: str, path: str, token: str | None) -> list[str]:
    data = http_json(f"https://api.github.com/repos/{repo}/contents/{path}", token)
    if not isinstance(data, list):
        return []
    return [item["path"] for item in data if isinstance(item, dict) and "path" in item]


def downloads(token: str | None) -> dict[str, dict[str, int] | None]:
    del token
    result: dict[str, dict[str, int] | None] = {}
    for package in PACKAGES:
        data = http_json(f"https://pypistats.org/api/packages/{package}/recent")
        recent = data.get("data") if isinstance(data, dict) else None
        result[package] = recent if isinstance(recent, dict) else None
    return result


def dependents(token: str | None) -> tuple[list[str], int] | None:
    """Public repositories that declare pgpy-sequoia plus the number of failed queries.

    Returns None when no token is available (code search needs authentication).
    """
    if not token:
        return None
    repos: set[str] = set()
    failed = 0
    for query in DEPENDENT_QUERIES:
        url = "https://api.github.com/search/code?per_page=50&q=" + urllib.request.quote(query)
        data = http_json(url, token)
        if isinstance(data, dict):
            for item in data.get("items", []):
                name = item.get("repository", {}).get("full_name", "")
                if name and name.lower() != OWN_REPO.lower():
                    repos.add(name)
        else:
            failed += 1
        time.sleep(7)  # code search allows about 10 requests per minute
    return sorted(repos), failed


def open_edx(token: str | None) -> tuple[dict[str, object], list[Trigger]]:
    """Collect the Open edX signals and the triggers they produce."""
    base = github_file(EDX_REPO, "requirements/edx/base.txt", token)
    facts: dict[str, object] = {
        "pgpy_pin": pinned_version(base, "pgpy") if base else None,
        "pgpy_sequoia_pin": pinned_version(base, "pgpy-sequoia") if base else None,
        "base_txt_readable": base is not None,
    }
    triggers: list[Trigger] = []
    if facts["pgpy_sequoia_pin"]:
        triggers.append(
            Trigger(
                id="edx-adopted",
                title="Adoption: edx-platform now pins pgpy-sequoia",
                body=f"`{EDX_REPO}` `requirements/edx/base.txt` pins pgpy-sequoia "
                f"{facts['pgpy_sequoia_pin']}. Check for regressions and thank the maintainers.",
            )
        )
    texts = [github_file(EDX_REPO, "pyproject.toml", token) or ""]
    for path in github_dir(EDX_REPO, ".github/workflows", token):
        if path.endswith((".yml", ".yaml")):
            texts.append(github_file(EDX_REPO, path, token) or "")
    new_python = any(mentions_new_python(text) for text in texts)
    facts["edx_platform_tests_python_313_plus"] = new_python
    if new_python and facts["pgpy_pin"] == "0.6.0":
        triggers.append(
            Trigger(
                id="edx-python-313",
                title="Trigger: edx-platform now tests Python 3.13+ while pinning pgpy 0.6.0",
                body="PGPy 0.6.0 fails to import on Python 3.13 (`No module named 'imghdr'`). "
                "This is the moment to send draft 4 in `docs/drafts/` to `openedx/edx-enterprise` "
                "(after correcting it as noted in that file).",
            )
        )
    return facts, triggers


def render(
    downloads_: dict[str, dict[str, int] | None],
    dependents_: tuple[list[str], int] | None,
    facts: dict[str, object],
    triggers: list[Trigger],
) -> str:
    lines = ["## pgpy-sequoia adoption watch", "", "### PyPI downloads (pypistats)", ""]
    lines += ["| package | last day | last week | last month |", "|---|---|---|---|"]
    for package, recent in downloads_.items():
        if recent is None:
            lines.append(f"| {package} | n/a | n/a | n/a |")
        else:
            lines.append(
                f"| {package} | {recent.get('last_day', 'n/a')} | "
                f"{recent.get('last_week', 'n/a')} | {recent.get('last_month', 'n/a')} |"
            )
    lines += ["", "### Public repositories declaring pgpy-sequoia (code search)", ""]
    if dependents_ is None:
        lines.append("Not available (no token).")
    else:
        repos, failed = dependents_
        lines += [f"- {name}" for name in repos] or ["None found."]
        if failed:
            lines.append(
                f"\n{failed} of {len(DEPENDENT_QUERIES)} searches failed; result is partial."
            )
    lines += ["", "### Open edX", ""]
    lines += [f"- {key}: {value}" for key, value in facts.items()]
    lines += ["", "### Triggers", ""]
    lines += [f"- {t.title}" for t in triggers] or ["None."]
    return "\n".join(lines) + "\n"


def _gh(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["gh", *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )


def open_issues(triggers: list[Trigger]) -> None:
    """Create one issue per trigger, skipping titles that already exist."""
    for trigger in triggers:
        found = _gh(
            "issue", "list", "--state", "all", "--search", f"{trigger.title} in:title",
            "--json", "title",
        )  # fmt: skip
        existing = json.loads(found.stdout or "[]") if found.returncode == 0 else []
        if any(item.get("title") == trigger.title for item in existing):
            continue
        _gh("issue", "create", "--title", trigger.title, "--body", trigger.body)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-out", help="write the collected data to this JSON file")
    parser.add_argument("--open-issues", action="store_true", help="open an issue per new trigger")
    args = parser.parse_args()
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    downloads_ = downloads(token)
    dependents_ = dependents(token)
    facts, triggers = open_edx(token)
    sys.stdout.write(render(downloads_, dependents_, facts, triggers))
    if args.json_out:
        payload = {
            "downloads": downloads_,
            "dependents": dependents_,
            "open_edx": facts,
            "triggers": [asdict(t) for t in triggers],
        }
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
    if args.open_issues:
        open_issues(triggers)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
