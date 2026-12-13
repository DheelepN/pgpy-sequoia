"""Engine watch: fail when pysequoia gains an API that closes a documented gap.

These tests are excluded from the default run (see ``addopts`` in ``pyproject.toml``).
The weekly engine workflow runs them with ``pytest -m engine_watch``. A failure here is a
to-do, not a bug: the engine can now do something we refuse today, so implement it natively,
remove the fail-closed gate, and update ``docs/api-matrix.md`` and ``docs/decisions.md``.
"""

from __future__ import annotations

import pysequoia as sq
import pytest

_PROTECT_NAMES = (
    "protect",
    "encrypt_secret_keys",
    "encrypt_secret_key",
    "set_password",
    "change_password",
    "set_secret_password",
)
_SUBKEY_NAMES = (
    "add_subkey",
    "add_subkeys",
    "bind_subkey",
    "generate_subkey",
    "add_signing_subkey",
    "add_encryption_subkey",
)


def _signature(obj: object) -> str:
    return getattr(obj, "__text_signature__", None) or ""


def _present(owner: object, names: tuple[str, ...]) -> list[str]:
    return [n for n in names if hasattr(owner, n)]


@pytest.mark.engine_watch
def test_secret_key_protection_gap_is_still_open() -> None:
    found = [f"Tsk.{n}" for n in _PROTECT_NAMES if hasattr(sq.Tsk, n)]
    found += [f"Cert.{n}" for n in _PROTECT_NAMES if hasattr(sq.Cert, n)]
    if "password" in _signature(sq.Tsk.generate):
        found.append("Tsk.generate(password=...)")
    assert not found, f"pysequoia can now protect secret keys: {found}. Implement PGPKey.protect()."


@pytest.mark.engine_watch
def test_subkey_attachment_gap_is_still_open() -> None:
    found = [
        f"{owner}.{n}"
        for owner, cls in (("Tsk", sq.Tsk), ("Cert", sq.Cert))
        for n in _present(cls, _SUBKEY_NAMES)
    ]
    assert not found, f"pysequoia can now attach subkeys: {found}. Implement PGPKey.add_subkey()."


@pytest.mark.engine_watch
def test_subkey_revocation_gap_is_still_open() -> None:
    found = [
        f"{owner}.revoke_subkey"
        for owner, cls in (("Tsk", sq.Tsk), ("Cert", sq.Cert))
        if hasattr(cls, "revoke_subkey")
    ]
    assert not found, f"pysequoia can now revoke subkeys: {found}. Drop the sq CLI fallback."


@pytest.mark.engine_watch
def test_revocation_reason_gap_is_still_open() -> None:
    sig = _signature(sq.Cert.revoke)
    assert "reason" not in sig, "Cert.revoke now takes a reason; pass reason and comment through."
