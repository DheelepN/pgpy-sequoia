"""PGPy formatting, fingerprint, UID parsing, and cleartext compatibility helpers.

This module intentionally does not import pysequoia.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import timedelta
from typing import TYPE_CHECKING, Any, NamedTuple

from .errors import PGPInputError, PGPInputTypeError

if TYPE_CHECKING:
    from .constants import (
        CompressionAlgorithm,
        Features,
        HashAlgorithm,
        KeyServerPreferences,
        PubKeyAlgorithm,
        RevocationKeyClass,
        RevocationReason,
        SymmetricKeyAlgorithm,
    )

_UID_RE = re.compile(r"^(.*?)(?:\s+\(([^()]*)\))?(?:\s+<([^<>]*)>)?$")


class Fingerprint(str):
    """PGPy-compatible OpenPGP fingerprint string.

    ``str(fp)`` returns plain uppercase hex with no spaces (matching PGPy 0.6.0).
    ``repr(fp)`` returns ``Fingerprint(XXXX XXXX ...  XXXX ...)``.
    Comparisons and hashing normalize whitespace and ASCII case.
    """

    def __new__(cls, value: str | bytes) -> Fingerprint:
        if isinstance(value, (bytes, bytearray)):
            normalized = bytes(value).hex().upper()
        elif isinstance(value, str):
            normalized = re.sub(r"\s+", "", value).upper()
        else:
            raise PGPInputTypeError(
                f"Expected str or bytes for fingerprint, got {type(value).__name__}"
            )
        if not normalized or len(normalized) % 2 != 0 or not re.fullmatch(r"[0-9A-F]+", normalized):
            raise PGPInputError("Invalid OpenPGP fingerprint hex string")
        return super().__new__(cls, normalized)

    @property
    def keyid(self) -> str:
        """Return the 16-character uppercase OpenPGP key ID."""
        return str(self)[-16:]

    @property
    def shortid(self) -> str:
        """Return the 8-character uppercase short key ID."""
        return str(self)[-8:]

    def __bytes__(self) -> bytes:
        return bytes.fromhex(str(self))

    def __repr__(self) -> str:
        s = str(self)
        groups = [s[i : i + 4] for i in range(0, len(s), 4)]
        if len(groups) == 10:
            formatted = " ".join(groups[:5]) + "  " + " ".join(groups[5:])
        else:
            formatted = " ".join(groups)
        return f"Fingerprint({formatted})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return str(self) == re.sub(r"\s+", "", other).upper()
        return NotImplemented

    def __hash__(self) -> int:
        return hash(str(self))


def coerce_blob(blob: str | bytes | bytearray) -> bytes:
    """Convert str/bytes/bytearray input to bytes or raise PGPInputTypeError."""
    if isinstance(blob, str):
        return blob.encode("utf-8")
    if isinstance(blob, (bytes, bytearray)):
        return bytes(blob)
    raise PGPInputTypeError(f"Expected str, bytes, or bytearray, got {type(blob).__name__}")


def parse_userid_string(raw: str) -> tuple[str, str, str]:
    """Parse an RFC 2822-style User ID into ``(name, comment, email)``."""
    stripped = raw.strip()
    if stripped.startswith("<") and stripped.endswith(">"):
        return ("", "", stripped[1:-1])
    match = _UID_RE.match(stripped)
    if not match:
        return (stripped, "", "")
    name = (match.group(1) or "").strip()
    comment = (match.group(2) or "").strip()
    email = (match.group(3) or "").strip()
    return (name, comment, email)


def format_userid_string(name: str, comment: str = "", email: str = "") -> str:
    """Format name, comment, and email into a canonical OpenPGP User ID string."""
    parts: list[str] = []
    if name:
        parts.append(name)
    if comment:
        parts.append(f"({comment})")
    if email:
        parts.append(f"<{email}>")
    return " ".join(parts)


_LINE_START_DASH = re.compile(r"^-", re.MULTILINE)
_LINE_START_ESCAPED_DASH = re.compile(r"^- ", re.MULTILINE)


def dash_escape(text: str) -> str:
    """Apply RFC 4880 / RFC 9580 Section 7.1 dash-escaping to cleartext lines.

    Only ``\\n`` ends a line. ``str.splitlines`` is not used because it also splits on
    U+2028, U+0085, ``\\x0b`` and similar, which are not OpenPGP line breaks.
    """
    return _LINE_START_DASH.sub("- -", text)


def dash_unescape(text: str) -> str:
    """Remove RFC 4880 / RFC 9580 Section 7.1 dash-escaping from cleartext lines."""
    return _LINE_START_ESCAPED_DASH.sub("", text)


_CLEARSIGN_HEADER = "-----BEGIN PGP SIGNED MESSAGE-----"
_SIG_BEGIN = "-----BEGIN PGP SIGNATURE-----"
_SIG_END = "-----END PGP SIGNATURE-----"


def is_clearsigned_blob(data: bytes) -> bool:
    """Return True if *data* starts with an OpenPGP clearsigned message header."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return _CLEARSIGN_HEADER in text and _SIG_BEGIN in text and _SIG_END in text


def parse_clearsigned_blob(data: bytes) -> tuple[str, str, bytes]:
    """Extract ``(plaintext, hash_name, signature_armor_bytes)`` from a clearsigned message.

    Follows RFC 9580 Section 7 line by line: the signature section starts at the first line
    that begins with ``-----BEGIN PGP SIGNATURE-----`` (a dash-escaped line starts with
    ``- `` and never matches), and only ``\\n`` ends a line. Raises PGPInputError if the
    framing is malformed. The text returned here is for display; ``PGPKey.verify`` also
    compares it with the content Sequoia verified.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PGPInputError("Clearsigned message is not valid UTF-8") from exc

    lines = text.replace("\r\n", "\n").split("\n")
    start = next((n for n, line in enumerate(lines) if line.rstrip() == _CLEARSIGN_HEADER), None)
    if start is None:
        raise PGPInputError("Malformed OpenPGP clearsigned message")

    pos = start + 1
    hash_name = "SHA256"
    while pos < len(lines) and lines[pos].strip() != "":
        name, sep, value = lines[pos].partition(":")
        if not sep:
            raise PGPInputError("Malformed clearsigned header line")
        if name.strip().lower() == "hash":
            hash_name = value.strip()
        pos += 1
    if pos >= len(lines):
        raise PGPInputError("Missing blank line separating clearsigned headers and body")
    pos += 1  # the blank separator line

    body: list[str] = []
    while pos < len(lines) and not lines[pos].startswith(_SIG_BEGIN):
        line = lines[pos]
        body.append(line[2:] if line.startswith("- ") else line)
        pos += 1
    if pos >= len(lines):
        raise PGPInputError("Malformed clearsigned signature section")

    sig_start = pos
    sig_end = next(
        (n for n in range(sig_start, len(lines)) if lines[n].rstrip() == _SIG_END),
        None,
    )
    if sig_end is None:
        raise PGPInputError("Malformed clearsigned signature section")
    sig_armor = "\n".join(lines[sig_start : sig_end + 1]) + "\n"
    return ("\n".join(body), hash_name, sig_armor.encode("ascii"))


def canonical_cleartext(text: str) -> str:
    """Return *text* as an OpenPGP cleartext signature covers it.

    Line endings become ``\\n``, trailing spaces and tabs are dropped from every line (the
    signature does not cover them), and trailing blank lines are ignored.
    """
    lines = text.replace("\r\n", "\n").split("\n")
    return "\n".join(line.rstrip(" \t") for line in lines).rstrip("\n")


def build_clearsigned_text(plaintext: str, hash_name: str, sig_armor: str) -> str:
    """Assemble an RFC 4880 / RFC 9580 clearsigned message."""
    escaped = dash_escape(plaintext)
    sep = "" if escaped.endswith("\n") or escaped == "" else "\n"
    sig_clean = sig_armor.strip()
    return f"{_CLEARSIGN_HEADER}\nHash: {hash_name}\n\n{escaped}{sep}{sig_clean}\n"


def decode_message_payload(payload: bytes, prefer_text: bool = True) -> str | bytes:
    """Decode decrypted/literal payload following PGPy conventions."""
    if not prefer_text:
        return payload
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return payload


def extract_armor_header(blob: bytes) -> str | None:
    """Return the first ASCII armor header line if present."""
    try:
        head = blob[:128].decode("ascii", errors="ignore")
    except Exception:
        return None
    for line in head.splitlines():
        s = line.strip()
        if s.startswith("-----BEGIN PGP ") and s.endswith("-----"):
            return s
    return None


def safe_repr_omitting_secrets(cls_name: str, **attrs: Any) -> str:
    """Format a safe repr string without secret material."""
    parts = [f"{k}={v!r}" for k, v in attrs.items()]
    return f"<{cls_name} {' '.join(parts)}>"


class ReasonForRevocation(NamedTuple):
    """Reason code and UTF-8 explanation from OpenPGP subpacket 29."""

    code: RevocationReason
    comment: str


class RevocationKey(NamedTuple):
    """Designated revoker entry from OpenPGP subpacket 12."""

    revocation_class: RevocationKeyClass
    algorithm: PubKeyAlgorithm
    fingerprint: Fingerprint


class SignaturePacketDetails(NamedTuple):
    """RFC 4880 / RFC 9580 subpacket attributes decoded from a signature packet body."""

    cipherprefs: tuple[SymmetricKeyAlgorithm, ...] = ()
    hashprefs: tuple[HashAlgorithm, ...] = ()
    compprefs: tuple[CompressionAlgorithm, ...] = ()
    features: frozenset[Features] = frozenset()
    notation: tuple[tuple[str, str | bytes], ...] = ()
    intended_recipients: tuple[Fingerprint, ...] = ()
    key_expiration: timedelta | None = None
    keyserver: str = ""
    keyserverprefs: tuple[KeyServerPreferences, ...] = ()
    policy_uri: str = ""
    revocable: bool = True
    revocation_key: RevocationKey | None = None
    revocation_reason: ReasonForRevocation | None = None
    exportable: bool = True
    embedded_sig_bytes: bytes | None = None
    attested_certs_raw: bytes | None = None
    hash2: bytes = b""


def _iter_subpackets(area: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield ``(subpacket_type, payload_bytes)`` pairs from a raw subpacket area."""
    pos = 0
    total = len(area)
    while pos < total:
        first = area[pos]
        if first < 192:
            sublen = first
            hdr_len = 1
        elif first < 255:
            if pos + 1 >= total:
                break
            sublen = ((first - 192) << 8) + area[pos + 1] + 192
            hdr_len = 2
        else:
            if pos + 5 > total:
                break
            sublen = int.from_bytes(area[pos + 1 : pos + 5], "big")
            hdr_len = 5
        start = pos + hdr_len
        end = start + sublen
        if sublen < 1 or end > total:
            break
        yield area[start] & 0x7F, area[start + 1 : end]
        pos = end


def _decode_enum_seq(raw: bytes, enum_cls: Any) -> list[Any]:
    out: list[Any] = []
    for byte_val in raw:
        try:
            out.append(enum_cls(byte_val))
        except ValueError:
            continue
    return out


def parse_signature_packet_fields(body: bytes) -> SignaturePacketDetails:
    """Decode RFC 4880 v4 / RFC 9580 v6 signature subpackets and hash2 from packet body."""
    from .constants import (
        CompressionAlgorithm,
        Features,
        HashAlgorithm,
        KeyServerPreferences,
        PubKeyAlgorithm,
        RevocationKeyClass,
        RevocationReason,
        SymmetricKeyAlgorithm,
    )

    if not body:
        return SignaturePacketDetails()
    ver = body[0]
    if ver == 3:
        hash2 = body[17:19] if len(body) >= 19 else b""
        return SignaturePacketDetails(hash2=hash2)
    if ver == 4 and len(body) >= 8:
        hlen = int.from_bytes(body[4:6], "big")
        hstart = 6
        hend = hstart + hlen
        if hend + 2 > len(body):
            return SignaturePacketDetails()
        ulen = int.from_bytes(body[hend : hend + 2], "big")
        ustart = hend + 2
        uend = ustart + ulen
    elif ver == 6 and len(body) >= 12:
        hlen = int.from_bytes(body[4:8], "big")
        hstart = 8
        hend = hstart + hlen
        if hend + 4 > len(body):
            return SignaturePacketDetails()
        ulen = int.from_bytes(body[hend : hend + 4], "big")
        ustart = hend + 4
        uend = ustart + ulen
    else:
        return SignaturePacketDetails()

    if uend > len(body):
        return SignaturePacketDetails()

    hashed_area = body[hstart:hend]
    unhashed_area = body[ustart:uend]
    hash2 = body[uend : uend + 2]

    cipherprefs: list[SymmetricKeyAlgorithm] = []
    hashprefs: list[HashAlgorithm] = []
    compprefs: list[CompressionAlgorithm] = []
    features: set[Features] = set()
    notation: list[tuple[str, str | bytes]] = []
    intended: list[Fingerprint] = []
    key_expiration: timedelta | None = None
    keyserver = ""
    keyserverprefs: list[KeyServerPreferences] = []
    policy_uri = ""
    revocable = True
    revocation_key: RevocationKey | None = None
    revocation_reason: ReasonForRevocation | None = None
    exportable = True
    embedded_sig_bytes: bytes | None = None
    attested_certs_raw: bytes | None = None

    for stype, data in _iter_subpackets(hashed_area):
        if stype == 4 and data:
            exportable = bool(data[0])
        elif stype == 7 and data:
            revocable = bool(data[0])
        elif stype == 9 and len(data) == 4:
            secs = int.from_bytes(data, "big")
            key_expiration = timedelta(seconds=secs) if secs > 0 else None
        elif stype == 11:
            cipherprefs = _decode_enum_seq(data, SymmetricKeyAlgorithm)
        elif stype == 12 and len(data) >= 22:
            try:
                rcls = RevocationKeyClass(data[0])
                ralg = PubKeyAlgorithm(data[1])
                rfp = Fingerprint(data[2:])
                revocation_key = RevocationKey(rcls, ralg, rfp)
            except ValueError:
                pass
        elif stype == 20 and len(data) >= 8:
            flags = int.from_bytes(data[:4], "big")
            nlen = int.from_bytes(data[4:6], "big")
            vlen = int.from_bytes(data[6:8], "big")
            if 8 + nlen + vlen <= len(data):
                name = data[8 : 8 + nlen].decode("utf-8", errors="replace")
                raw_val = data[8 + nlen : 8 + nlen + vlen]
                val: str | bytes = (
                    raw_val.decode("utf-8", errors="replace") if flags & 0x80000000 else raw_val
                )
                notation.append((name, val))
        elif stype == 21:
            hashprefs = _decode_enum_seq(data, HashAlgorithm)
        elif stype == 22:
            compprefs = _decode_enum_seq(data, CompressionAlgorithm)
        elif stype == 23 and data:
            keyserverprefs = [f for f in KeyServerPreferences if data[0] & int(f)]
        elif stype == 24:
            keyserver = data.decode("utf-8", errors="replace")
        elif stype == 26:
            policy_uri = data.decode("utf-8", errors="replace")
        elif stype == 27 and data:
            features = {f for f in Features if data[0] & int(f)}
        elif stype == 29 and data:
            try:
                rcode = RevocationReason(data[0])
            except ValueError:
                rcode = RevocationReason.NotSpecified
            revocation_reason = ReasonForRevocation(
                code=rcode,
                comment=data[1:].decode("utf-8", errors="replace"),
            )
        elif stype == 32 and data:
            embedded_sig_bytes = encode_rfc4880_packet(2, data)
        elif stype == 35 and len(data) > 1:
            try:
                intended.append(Fingerprint(data[1:]))
            except PGPInputError:
                pass
        elif stype == 37:
            attested_certs_raw = data

    # RFC 4880 permits EmbeddedSignature inside unhashed subpackets of subkey binding sigs.
    if embedded_sig_bytes is None:
        for stype, data in _iter_subpackets(unhashed_area):
            if stype == 32 and data:
                embedded_sig_bytes = encode_rfc4880_packet(2, data)
                break

    return SignaturePacketDetails(
        cipherprefs=tuple(cipherprefs),
        hashprefs=tuple(hashprefs),
        compprefs=tuple(compprefs),
        features=frozenset(features),
        notation=tuple(notation),
        intended_recipients=tuple(intended),
        key_expiration=key_expiration,
        keyserver=keyserver,
        keyserverprefs=tuple(keyserverprefs),
        policy_uri=policy_uri,
        revocable=revocable,
        revocation_key=revocation_key,
        revocation_reason=revocation_reason,
        exportable=exportable,
        embedded_sig_bytes=embedded_sig_bytes,
        attested_certs_raw=attested_certs_raw,
        hash2=hash2,
    )


def encode_rfc4880_packet(tag: int, body: bytes) -> bytes:
    """Frame *body* in an OpenPGP new-format packet header (RFC 4880 Section 4.2)."""
    hdr = 0xC0 | tag
    length = len(body)
    if length < 192:
        len_bytes = bytes([length])
    elif length < 8384:
        adj = length - 192
        len_bytes = bytes([(adj >> 8) + 192, adj & 0xFF])
    else:
        len_bytes = b"\xff" + length.to_bytes(4, "big")
    return bytes([hdr]) + len_bytes + body


def build_literal_packet_bytes(
    payload: bytes, *, filename: str = "", literal_format: str = "u"
) -> bytes:
    """Build a raw RFC 4880 LiteralData (Tag 11) packet."""
    fmt_byte = literal_format[:1].encode("ascii") if literal_format else b"u"
    if fmt_byte not in (b"b", b"t", b"u"):
        fmt_byte = b"b"
    fname_bytes = filename.encode("utf-8")[:255]
    lit_body = fmt_byte + bytes([len(fname_bytes)]) + fname_bytes + b"\x00\x00\x00\x00" + payload
    return encode_rfc4880_packet(11, lit_body)


def compress_openpgp_packets(inner_packets: bytes, alg: CompressionAlgorithm) -> bytes:
    """Wrap *inner_packets* in an RFC 4880 Tag 8 CompressedData packet."""
    from .constants import CompressionAlgorithm

    if alg == CompressionAlgorithm.Uncompressed:
        return inner_packets
    if alg == CompressionAlgorithm.ZIP:
        import zlib

        comp = zlib.compressobj(level=6, wbits=-15)
        compressed = comp.compress(inner_packets) + comp.flush()
    elif alg == CompressionAlgorithm.ZLIB:
        import zlib

        compressed = zlib.compress(inner_packets)
    elif alg == CompressionAlgorithm.BZ2:
        from .errors import not_implemented

        raise not_implemented(
            "PGPMessage.new(compression=BZ2)",
            "pysequoia prebuilt wheels disable bzip2 compression; use Uncompressed, ZIP, or ZLIB",
        )
    else:
        raise PGPInputError(f"Unsupported compression algorithm: {alg!r}")
    return encode_rfc4880_packet(8, bytes([int(alg)]) + compressed)
