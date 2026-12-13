# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.2] - 2026-12-13

### Security
- **Cleartext signatures: the text shown now always matches the text that was verified.** In 0.5.0 to
  0.6.1 the hand-written cleartext parser could show a different text than the one Sequoia
  verified. Removing the optional `Hash:` header, which the signature does not cover, made
  `PGPMessage.message` drop the first paragraph of the body while `PGPKey.verify()` stayed true.
  The parser now follows RFC 9580 Section 7 line by line, and `PGPKey.verify()` returns a failed
  result unless the displayed text equals the content Sequoia verified. Upgrade from 0.5.0 to 0.6.1.
- A signed body that contains a `-----BEGIN PGP SIGNATURE-----` line can now be signed and shown in
  full. Before, signing it failed with `Malformed OpenPGP signature`.
- Dash-escaping treats only `\n` as a line break, not U+2028, U+0085 or `\x0b`.
- `PGPKeyring` raises `PGPKeyLookupError` when a short ID or key ID is shared by two loaded keys,
  instead of returning the key loaded last. Use the full fingerprint.
- The release workflow pins every action to a commit SHA. `sq key subkey revoke` receives its
  message as `--message=<text>`.

### Added
- `docs/audit-readiness.md`: scope, method, findings, accepted risks, and a reviewer reading order for
  the maintainer self-review (not an independent audit).

## [0.6.1] - 2026-12-13

### Added
- Python 3.15 is supported and tested: classifier, CI matrix entry, and a full test run on a 3.15
  build. `pysequoia` 0.1.37 ships `cp315` wheels for Linux, Windows, and macOS.
- `scripts/adoption_watch.py` and a weekly `Adoption Watch` workflow. They report PyPI downloads,
  public repositories that declare `pgpy-sequoia`, and whether Open edX has started testing
  Python 3.13 or newer. A new trigger opens one issue in this repository.

### Notice
- Python 3.10 reached end of life on 1 October 2026. Support for it ends in 0.7.0
  (`requires-python` becomes `>=3.11`).
- The source distribution now includes `scripts/`.

## [0.6.0] - 2026-12-13

### Changed
- Documentation and error messages now say that `pysequoia` 0.1.36 and 0.1.37 both lack
  secret-key protection, extra-subkey attachment, standalone subkey binding, designated
  revokers, and subkey revocation.
- The upstream link for custom key creation times pointed at `pysequoia#110` (the protection
  request). It now points at `pysequoia#94`, which added `creation_time`.
- The source distribution no longer includes `docs/drafts/` (unsent outreach drafts).

### Added
- `PGPKey.new(created=...)` now works on `pysequoia` 0.1.37 and newer. The adapter detects
  `creation_time` support from the engine call signature, so `pysequoia` 0.1.36 still raises
  `WontImplementError`. A naive `datetime` is read as UTC. An absolute `key_expiration` datetime is
  counted from the creation time, as Sequoia counts validity.
- Downstream gate results for Apprise, Gentoo `gemato`, and Open edX `edx-enterprise` in
  `tests/downstream/RESULTS.md`, and an `edx-enterprise` `validate_pgp_key` test
  (`tests/downstream/test_edx_pgp_validator.py`) that runs identically on PGPy 0.6.0.
- `docs/decisions.md`: design decisions D1 to D5 with the event that should reopen each one.
- Engine watch: `pytest -m engine_watch` (run weekly) fails when `pysequoia` gains an API that
  closes a documented gap (secret-key protection, subkey attachment, subkey revocation,
  revocation reason). Excluded from the default test run.
- CI job `min-engine` runs the whole suite on the oldest supported engine (`pysequoia` 0.1.36).
- Nightly downstream workflow now runs Apprise, gemato, and the edx-enterprise validator test,
  and fails only on tests outside `tests/downstream/expected_failures/`.
- `docs/differences.md` items 10 and 11: invalid User IDs are not listed, and `verify(uid)` is
  `False` for revoked keys.

## [0.5.0] - 2026-12-13

### Added
- Initial beta release of `pgpy-sequoia` exposing the `pgpy` compatibility
  namespace over `pysequoia>=0.1.36,<0.2`.
- Tier 1 compatibility surface: `PGPKey` (`from_blob`, `from_file`, `new`,
  `add_uid`, `fingerprint`, `is_public`, `pubkey`, `userids`, `created`,
  `expires_at`, `is_expired`, `is_revoked`, `key_algorithm`, `key_size`,
  `sign`, `verify`, `encrypt`, `decrypt`, `unlock`, `is_protected`,
  `is_unlocked`, `__str__`, `__bytes__`), `PGPUID`, `PGPMessage`,
  `PGPSignature`, `SignatureVerification`, `Fingerprint`, `constants`, `errors`.
- Tier 2 compatibility surface: `PGPKeyring` (indexed by fingerprint, key ID,
  short ID, and User ID name/email/comment), `subkeys`, `parent`, `is_primary`,
  `get_uid`, `del_uid` (raising `PGPKeyLookupError`, a subclass of `PGPKeyError`
  and `KeyError`), `certify`, `self_verify`, `check_management`, `check_primitives`,
  `check_soundness`, `is_considered_insecure`, `self_signatures`, `revocation_keys`,
  `signers`, `revoke` (primary key, User ID, and opt-in subkey fallback),
  `revocation_signatures`, `PGPUID.image`, `PGPUID.signers`,
  `PGPUID.third_party_certifications`, `PGPUID.attested_third_party_certifications`,
  `PGPMessage` packet inspection (`is_encrypted`, `is_signed`, `is_compressed`,
  `is_sensitive`, `filename`, `signers`, `issuers`, `encrypters`), Tag 8 literal
  compression (`ZIP`/`ZLIB`/`BZ2`), binary `format="b"` fidelity, cleartext
  signatures with dash escaping/unescaping, symmetric passphrase encryption
  and decryption, and `PGPSignature` RFC 4880/9580 subpacket metadata (`notation`,
  `features`, `exportable`, `revocable`, `policy_uri`, `intended_recipients`,
  `key_expiration`, `hashprefs`, `cipherprefs`, `compprefs`, `revocation_reason`,
  `revocation_key`, `hash2`, `parent`).
- Legacy module & constant compatibility shims: all 21 `pgpy.constants` tables
  (including `PacketTag`, `Features`, `TrustFlags`, `TrustLevel`, `SecurityIssues.OK`,
  `FlagEnum`, `SAFE_CURVES`, `MINIMUM_ASYMMETRIC_KEY_LENGTHS`, `X25519`),
  `pgpy.types` (`PGPObject`, `Armorable` with pure-Python `ascii_unarmor` &
  `crc24`, `ParentRef`, `Field`, `Fingerprint`, `SignatureVerification`),
  `pgpy.decorators` (`sdmethod`, `sdproperty`, `classproperty`, `KeyAction`),
  plus gated `pgpy.packet` (including `types`, `fields`, `packets`, `subpackets`)
  and `pgpy.symenc` shims with fast mixed-install detection in `pgpy.__init__`.
- Strict-by-default Sequoia policy with explicit opt-in legacy algorithm policy
  helpers (`pgpy.set_policy`, `pgpy.reset_policy`, `pgpy.policy_context`) for
  SHA-1 and RSA-1024 legacy material (revocation and expiration remain enforced).
- Post-quantum OpenPGP extension in `pgpy.pq` (`MLDSA65_Ed25519`,
  `MLDSA87_Ed448`, `MLKEM768_X25519`, `MLKEM1024_X448` key generation,
  signing, verification, encryption, and decryption via RFC 9580/9980 profiles).
- Normative RFC 9580 (v4/v6 keys, Argon2, AEAD-EAX/OCB/GCM) and RFC 9980
  (`MLDSA65_Ed25519`, `MLDSA87_Ed448`, `MLKEM768_X25519`, `MLKEM1024_X448`) test
  vectors, adapted PGPy 0.6.0 public tests, 3-oracle differential tests
  (`PGPy 0.6.0`, `pgpy13`, `PGPym 0.6.2`), GnuPG/`sq` CLI interop tests,
  fail-closed security tests, engine contract tests, and Hypothesis fuzz tests.

### Known Limitations
- `PGPKey.protect()` raises `WontImplementError` (`NotImplementedError`) by default
  because `pysequoia` 0.1.36 does not expose native secret-key encryption on save
  (tracked in [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110));
  an explicit opt-in `sq` CLI fallback (`allow_sq_fallback=True` or
  `PGPY_SEQUOIA_SQ_FALLBACK=1`) is available, and reading/unlocking existing
  protected keys works natively.
- `PGPKey.add_subkey()` raises `WontImplementError` because `pysequoia` 0.1.36
  does not attach extra subkeys to an existing certificate (keys initialized via
  `add_uid()` already include Sequoia's default signing and encryption subkeys).
