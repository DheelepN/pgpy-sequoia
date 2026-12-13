"""Downstream check for Open edX ``edx-enterprise`` ``validate_pgp_key``.

edx-enterprise has no PGP test of its own. Its only PGPy use is this function in
``src/enterprise/validators.py`` (pinned commit e392fb55ad19ee5e43c2b8afa3408eba120407c4)::

    def validate_pgp_key(pgp_key):
        try:
            pgpy.PGPKey.from_blob(pgp_key)
        except (ValueError, TypeError, UnsupportedAlgorithm) as error:
            raise ValidationError('Invalid PGP Key provided.') from error

The function below reproduces that exact try/except with a stand-in ``ValidationError``
so the test does not need Django. The same file runs against PGPy 0.6.0 (baseline) and
against pgpy-sequoia; both must give the same accept/reject decision for every case.
"""

from __future__ import annotations

import pytest

import pgpy
from pgpy.constants import CompressionAlgorithm, HashAlgorithm, KeyFlags, PubKeyAlgorithm
from pgpy.constants import SymmetricKeyAlgorithm as Cipher

try:  # edx-enterprise has cryptography installed; pgpy-sequoia itself does not need it.
    from cryptography.exceptions import UnsupportedAlgorithm
except ImportError:  # pragma: no cover

    class UnsupportedAlgorithm(Exception):
        """Stand-in when ``cryptography`` is not installed."""


class ValidationError(Exception):
    """Stand-in for ``django.core.exceptions.ValidationError``."""


def validate_pgp_key(pgp_key):  # type: ignore[no-untyped-def]
    try:
        pgpy.PGPKey.from_blob(pgp_key)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise ValidationError("Invalid PGP Key provided.") from error


@pytest.fixture(scope="module")
def public_key_text() -> str:
    key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(
        pgpy.PGPUID.new("Edx Test", email="edx@example.org"),
        usage={KeyFlags.Sign},
        hashes=[HashAlgorithm.SHA256],
        ciphers=[Cipher.AES256],
        compression=[CompressionAlgorithm.ZLIB],
    )
    return str(key.pubkey)


def test_valid_public_key_text_is_accepted(public_key_text: str) -> None:
    validate_pgp_key(public_key_text)


def test_valid_public_key_bytes_are_accepted(public_key_text: str) -> None:
    validate_pgp_key(public_key_text.encode("ascii"))


@pytest.mark.parametrize(
    "bad",
    [
        "not a pgp key",
        "",
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
    ],
)
def test_malformed_key_text_is_rejected(bad: str) -> None:
    with pytest.raises(ValidationError):
        validate_pgp_key(bad)


@pytest.mark.parametrize("bad", [None, 123, 1.5, ["x"], {"k": "v"}])
def test_wrong_type_is_rejected(bad: object) -> None:
    with pytest.raises(ValidationError):
        validate_pgp_key(bad)


def test_truncated_key_is_rejected(public_key_text: str) -> None:
    with pytest.raises(ValidationError):
        validate_pgp_key(public_key_text[: len(public_key_text) // 2])
