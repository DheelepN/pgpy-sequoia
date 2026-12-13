"""Cleartext signatures: the text shown must be the text that was verified.

Regression tests for an audit finding (13 December 2026): a hand-written cleartext parser showed
a different text than the one Sequoia verified. Removing the unsigned ``Hash:`` header made the
display drop everything before the first blank line of the body while ``verify`` stayed true.
"""

from __future__ import annotations

import pytest

from pgpy import PGPUID, PGPKey, PGPMessage
from pgpy._compat import canonical_cleartext, dash_escape, dash_unescape, parse_clearsigned_blob
from pgpy.constants import HashAlgorithm, KeyFlags, PubKeyAlgorithm
from pgpy.errors import PGPInputError

pytestmark = pytest.mark.security

TWO_PARAGRAPHS = "Paragraph ONE: do NOT deploy.\n\nParagraph TWO: deploy the fix."


@pytest.fixture(scope="module")
def key() -> PGPKey:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    k.add_uid(
        PGPUID.new("Cleartext Signer", email="clear@example.org"),
        usage={KeyFlags.Sign},
        hashes=[HashAlgorithm.SHA256],
    )
    return k


def _clearsign(key: PGPKey, text: str) -> str:
    msg = PGPMessage.new(text, cleartext=True)
    msg |= key.sign(msg)
    return str(msg)


def _shown_and_verified(key: PGPKey, blob: str) -> tuple[str | bytes, bool]:
    msg = PGPMessage.from_blob(blob)
    return msg.message, bool(key.pubkey.verify(msg))


def test_removing_the_unsigned_hash_header_does_not_change_the_shown_text(key: PGPKey) -> None:
    blob = _clearsign(key, TWO_PARAGRAPHS)
    stripped = "\n".join(line for line in blob.split("\n") if not line.startswith("Hash:"))
    assert "Hash:" not in stripped
    shown, verified = _shown_and_verified(key, stripped)
    assert verified
    assert shown == TWO_PARAGRAPHS


def test_unknown_armor_headers_do_not_change_the_shown_text(key: PGPKey) -> None:
    blob = _clearsign(key, TWO_PARAGRAPHS).replace("\n\n", "\nX-Note: hello\n\n", 1)
    shown, verified = _shown_and_verified(key, blob)
    assert verified
    assert shown == TWO_PARAGRAPHS


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_line_ending_style_does_not_change_the_shown_text(key: PGPKey, newline: str) -> None:
    blob = _clearsign(key, TWO_PARAGRAPHS).replace("\n", newline)
    shown, verified = _shown_and_verified(key, blob)
    assert verified
    assert shown == TWO_PARAGRAPHS


def test_trailing_whitespace_is_ignored_by_the_signature_and_still_verifies(key: PGPKey) -> None:
    blob = _clearsign(key, TWO_PARAGRAPHS).replace("do NOT deploy.", "do NOT deploy. \t")
    shown, verified = _shown_and_verified(key, blob)
    assert verified
    assert canonical_cleartext(str(shown)) == TWO_PARAGRAPHS


def test_signature_marker_inside_the_body_is_signed_shown_and_verified(key: PGPKey) -> None:
    text = "keep this\n-----BEGIN PGP SIGNATURE-----\nand this after\n- dash line"
    blob = _clearsign(key, text)
    shown, verified = _shown_and_verified(key, blob)
    assert verified
    assert shown == text


def test_unicode_line_separators_are_not_line_breaks(key: PGPKey) -> None:
    text = "first\u2028- second\x0b-third\u0085-fourth\n- real dash line"
    blob = _clearsign(key, text)
    shown, verified = _shown_and_verified(key, blob)
    assert verified
    assert shown == text


def test_body_with_blank_lines_and_no_hash_header_is_shown_in_full(key: PGPKey) -> None:
    text = "a\n\nb\n\nc"
    blob = _clearsign(key, text).replace("Hash: SHA512\n", "").replace("Hash: SHA256\n", "")
    shown, verified = _shown_and_verified(key, blob)
    assert verified
    assert shown == text


def test_verify_fails_when_the_shown_text_is_not_the_signed_text(key: PGPKey) -> None:
    """Defense in depth: even if a parser bug showed other text, verify must not say True."""
    msg = PGPMessage.from_blob(_clearsign(key, TWO_PARAGRAPHS))
    assert key.pubkey.verify(msg)
    msg._payload = b"Paragraph TWO: deploy the fix."  # simulate a display/verify parser difference
    assert not key.pubkey.verify(msg)


def test_changing_the_signed_body_still_fails(key: PGPKey) -> None:
    blob = _clearsign(key, TWO_PARAGRAPHS).replace("do NOT deploy", "do deploy")
    _, verified = _shown_and_verified(key, blob)
    assert not verified


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nhello\n", "hello"),
        ("-----BEGIN PGP SIGNED MESSAGE-----\n\nhello\n", "hello"),
        ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n\nhello\n", "\nhello"),
        ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n- - x\n- -y\nz\n", "- x\n-y\nz"),
    ],
)
def test_parser_extracts_the_body_line_by_line(raw: str, expected: str) -> None:
    sig = "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"
    plaintext, _hash, armor = parse_clearsigned_blob((raw + sig).encode())
    assert plaintext == expected
    assert armor.startswith(b"-----BEGIN PGP SIGNATURE-----")


@pytest.mark.parametrize(
    "raw",
    [
        "no header at all\n-----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\n",
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n",
        "-----BEGIN PGP SIGNED MESSAGE-----\nnot a header line\n\nbody\n"
        "-----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\n",
        "-----BEGIN PGP SIGNED MESSAGE-----\n\nbody\n- -----BEGIN PGP SIGNATURE-----\n",
    ],
)
def test_parser_rejects_malformed_framing(raw: str) -> None:
    with pytest.raises(PGPInputError):
        parse_clearsigned_blob(raw.encode())


def test_dash_escaping_only_uses_newline_as_a_line_break() -> None:
    text = "-a\n-b\u2028-c\n--d"
    assert dash_escape(text) == "- -a\n- -b\u2028-c\n- --d"
    assert dash_unescape(dash_escape(text)) == text
