"""PGPKeyring: a short ID or key ID shared by two keys must not silently select one.

Regression tests for an audit finding (13 December 2026). A 32-bit short ID is cheap to forge,
so a key loaded later could take over the short-ID alias of a trusted key.
"""

from __future__ import annotations

from typing import Any

import pytest

from pgpy import Fingerprint, PGPKeyring
from pgpy.errors import PGPKeyLookupError

pytestmark = pytest.mark.security

TRUSTED = Fingerprint("A" * 32 + "DEADBEEF")
FORGED = Fingerprint("B" * 32 + "DEADBEEF")  # same short ID, different key
UNRELATED = Fingerprint("C" * 40)


class _StubKey:
    """The few attributes PGPKeyring reads from a key."""

    def __init__(self, fp: Fingerprint) -> None:
        self.fingerprint = fp
        self.subkeys: dict[str, Any] = {}
        self.userids: list[Any] = []
        self.is_public = True
        self.is_primary = True


def _ring(*fps: Fingerprint) -> PGPKeyring:
    ring = PGPKeyring()
    for fp in fps:
        ring._register_single(_StubKey(fp))  # type: ignore[arg-type]
    return ring


def test_unique_ids_resolve_by_fingerprint_key_id_and_short_id() -> None:
    ring = _ring(TRUSTED, UNRELATED)
    for alias in (str(TRUSTED), TRUSTED.keyid, TRUSTED.shortid):
        with ring.key(alias) as key:
            assert key.fingerprint == TRUSTED


def test_shared_short_id_is_ambiguous_not_last_loaded_wins() -> None:
    ring = _ring(TRUSTED, FORGED)
    assert TRUSTED.shortid == FORGED.shortid
    with pytest.raises(PGPKeyLookupError, match="more than one"), ring.key(TRUSTED.shortid):
        pass
    assert TRUSTED.shortid not in ring


def test_full_fingerprints_stay_unambiguous_when_short_ids_collide() -> None:
    ring = _ring(TRUSTED, FORGED)
    with ring.key(str(TRUSTED)) as trusted, ring.key(str(FORGED)) as forged:
        assert trusted.fingerprint == TRUSTED
        assert forged.fingerprint == FORGED


def test_ambiguity_is_independent_of_load_order() -> None:
    for first, second in ((TRUSTED, FORGED), (FORGED, TRUSTED)):
        ring = _ring(first, second)
        with pytest.raises(PGPKeyLookupError), ring.key(TRUSTED.shortid):
            pass


def test_unloading_one_colliding_key_makes_the_id_usable_again() -> None:
    ring = _ring(TRUSTED, FORGED)
    ring.unload(str(FORGED))
    with ring.key(TRUSTED.shortid) as key:
        assert key.fingerprint == TRUSTED
    assert len(ring) == 1


def test_lookup_error_is_a_key_error_for_existing_callers() -> None:
    ring = _ring(TRUSTED, FORGED)
    with pytest.raises(KeyError), ring.key(TRUSTED.shortid):
        pass
