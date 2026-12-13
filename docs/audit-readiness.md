# Security Self-Review and Audit Readiness (December 2026)

This is a maintainer self-review. It is **not an independent security audit**, and
`pgpy-sequoia` must not be described as audited. The page records what was reviewed, what was found
and fixed, what risk remains, and where an outside reviewer should start.

Review date: 13 December 2026. Code reviewed: `main` at release 0.6.1.

## Scope

In scope: the adapter code in `src/pgpy/` (about 5,300 lines). Everything cryptographic is delegated
to `pysequoia` and Sequoia PGP, so the review asks whether the adapter uses the engine correctly,
fails closed, and shows the user what the engine verified.

Out of scope: the cryptography inside Sequoia and `pysequoia`, the Python interpreter, and the host.
Whether Sequoia has a published independent audit was not checked.

## Method

- Read the security-relevant paths: signature verification and its result object, cleartext
  signature parsing, the keyring, passphrase handling, the policy controls, the import guard, key
  and subkey operations, and both `sq` command-line fallbacks.
- Searched all of `src/` for dangerous constructs: `pickle`, `eval`, `exec`, `yaml`, `marshal`,
  dynamic imports, `shell=True`, `os.system`, and decompression. None are used. Every subprocess
  call passes a list of arguments and no shell. Compression is only ever applied, never unpacked.
- Probed suspected issues with real inputs and kept only findings reproduced with a script.
- Reviewed the release workflow for supply-chain risk.

Not read line by line: the large mechanical parts of `pgp.py` and `_engine.py` (property accessors,
enum mapping, signature subpacket decoding) and the compatibility stubs under `pgpy/packet/`.

## Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | Medium (CVSS 5.3) | A cleartext message could show different text than the signature covered | Fixed in 0.6.2 |
| F2 | Medium | Signing text that contains a signature marker line failed | Fixed in 0.6.2 |
| F3 | Medium | A shared short ID or key ID silently picked the last-loaded key | Fixed in 0.6.2 |
| F4 | Low | Unicode line separators were treated as line breaks in dash-escaping | Fixed in 0.6.2 |
| F5 | Low | The release workflow used movable action tags while publishing to PyPI | Fixed in 0.6.2 |
| F6 | Low | `sq` option value `--message` passed as a separate argument | Fixed in 0.6.2 |

### F1. Cleartext display did not match what was verified (Medium, CVSS 5.3)

`PGPMessage.from_blob()` split a cleartext-signed message with its own parser, while
`PGPKey.verify()` handed the raw message to Sequoia. The two parsers disagreed. The parser took
everything up to the first blank line as headers, so for a message without a `Hash:` header the first
paragraph of the body was treated as a header and dropped from `message`. The `Hash:` header is not
covered by the signature, so an attacker who can modify the message in transit could delete it.

Reproduced: a signed message `Paragraph ONE: do NOT deploy.` and `Paragraph TWO: deploy the fix.`
with the `Hash:` line removed still verified as true and showed only `Paragraph TWO: deploy the fix.`

CVSS 3.1 vector: `AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N`. The attacker must be able to modify the
message in transit and the reader must act on the shown text, hence the high attack complexity.

**Fix.** The parser now follows RFC 9580 Section 7 line by line (`parse_clearsigned_blob`). In
addition, `PGPKey.verify()` compares the text it shows with the content Sequoia verified and returns
a failed verification if they differ (`displayed_matches_verified`). A future parser difference
cannot show unsigned text as verified. Tests: `tests/security/test_cleartext_binding.py`.

### F2. A signature marker line inside the body broke signing (Medium)

The parser found `-----BEGIN PGP SIGNATURE-----` as a substring, so a dash-escaped line
`- -----BEGIN PGP SIGNATURE-----` was taken for the real signature. Signing such text raised
`Malformed OpenPGP signature`, and shown text would stop at that line. Fixed by the F1 parser, which
only accepts the marker at the start of a line.

### F3. Key ID collisions picked the last key loaded (Medium)

`PGPKeyring` indexed keys by 32-bit short ID and 64-bit key ID and let a later key overwrite an
earlier one. A short ID can be forged cheaply, so a key loaded later could take over the short ID of
a trusted key. Now a shared ID raises `PGPKeyLookupError`, and only the full fingerprint resolves.
Tests: `tests/security/test_keyring_ambiguity.py`.

Related, kept and documented: User ID aliases (name, e-mail) are claims anyone can put on a key. The
last key loaded still wins, as in PGPy. Do not choose a key to trust by User ID.

### F4. Unicode line separators (Low)

`str.splitlines()` also splits at U+2028, U+0085 and `\x0b`. Dash-escaping used it and could add or
remove `- ` in the middle of a line. Now only `\n` is a line break. Covered by the F1 tests.

### F5. Mutable action tags in the release workflow (Low)

`release.yml` publishes to PyPI through OIDC. It used `@v7` style tags and the moving branch
`pypa/gh-action-pypi-publish@release/v1`. All of its actions are now pinned to commit SHAs, with the
version in a comment. Dependabot keeps them current.

### F6. Option value passed as a separate argument (Low)

`sq key subkey revoke --message <comment>` could misread a comment that starts with `-` as an option.
It is now `--message=<comment>`. No shell is involved, so this was robustness, not code execution.

## Accepted residual risks

- **Passphrases are Python strings.** They cannot be wiped from memory, and timing is not constant.
- **The `sq` fallback writes the unprotected secret key to a private temporary directory** while
  `sq key password` runs, then removes the directory. It is not securely wiped. The passphrase goes
  through a file, never the command line. The fallback is off unless the caller opts in.
- **`sq` is found through `PATH`.** Only used when the caller opts in.
- **`PGPKey.decrypt()` does not verify embedded signatures**, as in PGPy. Verify the result.
- **`PGPKeyring.load(str)` reads a file if the string is a path to an existing file**, as in PGPy.
  Do not pass untrusted strings without checking what they are.
- **A `PGPKey` object is not thread-safe.** `unlock()` keeps the passphrase on the object while the
  `with` block runs. The policy context manager is per-thread and per-task (`contextvars`).
- **Strictness depends on Sequoia's policy.** `set_policy()` is process-wide by design.

## Where an outside reviewer should start

1. `PGPKey.verify()` in `pgp.py`, `verify_data_with_payload()` and `displayed_matches_verified()` in
   `_engine.py`, and `parse_clearsigned_blob()` in `_compat.py`.
2. `PGPKeyring` in `pgp.py`.
3. `_policy.py` and `get_active_policy()` in `_engine.py` (legacy-algorithm opt-in).
4. The two `sq` fallbacks in `_engine.py` (`sq_protect_tsk`, `sq_revoke_subkey`).
5. `release.yml` and the PEP 740 attestation steps.

Supporting material: `docs/security-model.md`, `docs/differences.md`, `docs/decisions.md`, the
`tests/security/` suite, the differential tests against PGPy 0.6.0, the Hypothesis fuzz tests, the
SBOM attached to each release, and the CodeQL and `bandit` runs in CI.

## Reproduce the checks

```bash
pytest tests/security -q                     # regression tests for F1 to F4
pytest -m differential                       # needs: python scripts/setup_oracle.py --oracle all
ruff check src tests scripts && mypy src && bandit -r src
```
