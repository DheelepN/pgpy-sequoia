# Draft Upstream Issues & Downstream Outreach (DO NOT SEND WITHOUT APPROVAL)

Sections 2 to 5 are **drafts only** for user review; none has been sent. Section 1 was filed upstream (see below).

---

## 1. Issue for `wiktor-k/pysequoia`: password-protecting `Tsk` keys (FILED)

**Status:** filed on 13 December 2026 as [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110), open, no comments yet. The text was edited the same day: code formatting fixed, the `creation_time` request removed (already in 0.1.37), and requests added for subkey attachment and `Cert.revoke_subkey`.

---

## 2. Draft Outreach for Apprise (`caronc/apprise`)

**Status: ON HOLD until `add_subkey` works** (decision D1 in `docs/decisions.md`: it stays fail-closed until `pysequoia` can attach subkeys; the weekly `engine_watch` test announces that). Numbers below come from `tests/downstream/RESULTS.md` (13 December 2026).

**Subject / Issue Title:** Compatibility report: `pgpy-sequoia` against Apprise's PGP tests on Python 3.13+

**Body:**
Hi Apprise maintainers,

We noticed `apprise/utils/pgp.py` currently injects an `imghdr` shim so legacy `PGPy==0.6.0` can import on Python 3.13+.

We built `pgpy-sequoia` (Apache-2.0), an `import pgpy` compatibility layer backed by `pysequoia` (Sequoia PGP) that imports on Python 3.10–3.15 without `imghdr` and enforces self-signatures, revocations, and expiration.

We ran your PGP tests (`test_utils_pgp.py`, `test_plugin_email.py`, `test_plugin_deltachat.py` at `9d71fe7`) against it. With PGPy 0.6.0, 216 of 217 pass and 1 is skipped. With `pgpy-sequoia` 0.5.0, 192 pass, 24 fail, and 1 is skipped. The failures come from two methods we do not support yet: `PGPKey.add_subkey()` (22 tests, and 1 more through key generation) and `PGPKey.protect()` (1 test). `pysequoia` 0.1.36 and 0.1.37 cannot attach an extra subkey or protect a secret key. Apprise's key generation and autocrypt tests need both, so `pgpy-sequoia` is not a drop-in replacement for Apprise today.

We would like to close this gap first. If you have thoughts on how Apprise uses subkeys, we would value them. We will not open a pull request until the tests pass.

---

## 3. Draft Outreach for Gentoo `gemato` (`gentoo/gemato`)

**Status: ready for owner approval.** Numbers below come from `tests/downstream/RESULTS.md` (13 December 2026). Decisions D2 and D3 in `docs/decisions.md` keep the strict behavior as the default.

**Subject / Issue Title:** `pgpy-sequoia` results against `tests/test_openpgp.py` (`PGPyEnvironment`)

**Body:**
Hi `gemato` maintainers,

We ran `tests/test_openpgp.py` at `3fb1ce9` against `pgpy-sequoia` (an Apache-2.0 `pgpy` compatibility layer over `pysequoia` / Sequoia PGP) and against PGPy 0.6.0.

With PGPy 0.6.0, 59 of 509 tests fail (for example `PGPyEnvironment` has no `list_keys`). With `pgpy-sequoia`, 70 fail. 55 failures are the same on both sides, 4 fail only with PGPy, and 15 fail only with `pgpy-sequoia`.

The 15 come from two intended differences. Sequoia lists no User ID for a key whose self-signature is forged, missing, or malformed, so the per-User-ID loop in `import_key` has nothing to reject (the later signature check still fails with `Bad signature`). And `key.verify(uid)` is `False` for a revoked key, so the import fails before `OpenPGPRevokedKeyFailure` can be raised.

We keep the strict behavior as the default, because a forged User ID in `key.userids` is an identity-spoofing risk for callers that forget to verify it. If `gemato` needs PGPy's listing, tell us and we will add an explicit opt-in switch.

---

## 4. Draft Outreach for Open edX (`openedx/edx-enterprise`)

**Status: HOLD until `edx-platform` tests Python 3.13 or newer.** Facts checked on 13 December 2026:
`edx-enterprise` declares `PGPy` in `pyproject.toml` and supports Python 3.11 and 3.12 only;
`edx-platform` pins `pgpy==0.6.0` in `requirements/edx/base.txt` "via edx-enterprise", requires
Python 3.12 or newer, and tests only 3.12. PGPy 0.6.0 imports fine there, so today there is no
break to fix. The weekly Adoption Watch workflow opens an issue named "Trigger: edx-platform now
tests Python 3.13+ while pinning pgpy 0.6.0" when that changes. The body below is already corrected
for these facts; re-check them before sending.

**Subject / Issue Title:** Python 3.13+ drop-in option for `PGPy` key validation in `edx-enterprise`

**Body:**
Hi `edx-enterprise` maintainers,

`edx-enterprise` declares `PGPy` (and `edx-platform` pins `pgpy==0.6.0` through it) and uses `pgpy.PGPKey.from_blob(pgp_key)` in `src/enterprise/validators.py` (catching `ValueError, TypeError, UnsupportedAlgorithm`). Because `PGPy==0.6.0` fails to import on Python 3.13 (`No module named 'imghdr'`), we wanted to let you know about `pgpy-sequoia` (Apache-2.0, backed by `pysequoia`), which implements `PGPKey.from_blob` on Python 3.10–3.15 and raises `PGPInputError(PGPError, ValueError)` / `PGPInputTypeError(PGPError, TypeError)` on invalid keys so existing `except (ValueError, TypeError, ...)` blocks continue working unchanged.

*(Pinned validation commits in `tests/downstream/run_downstream.py`: `caronc/apprise` `@ 9d71fe7a2a5da81cbefbe82453ab5e8d4c75398e`, `gentoo/gemato` `@ 3fb1ce97da9546fbd7b079884403f95537fb6e3f`, `openedx/edx-enterprise` `@ e392fb55ad19ee5e43c2b8afa3408eba120407c4`.)*

---

## 5. Draft Entries for Python / OpenPGP Awesome Lists & Ecosystem Directories

**Status: NOT ELIGIBLE YET.** `vinta/awesome-python` requires a stable (not beta) project with
admission decided mainly by PyPI download counts, allows at most 3 obvious choices and 2 challengers
per use case, and its Cryptography section already holds the main libraries. This package is Beta,
new, and has no download history. Do not submit. Revisit after 1.0 and real download numbers.

**Target PR:** `vinta/awesome-python` (Cryptography) and OpenPGP / Sequoia ecosystem docs

**Suggested Entry:**
```markdown
* [pgpy-sequoia](https://github.com/DheelepN/pgpy-sequoia) - Maintained PGPy-compatible OpenPGP library over Sequoia PGP (`pysequoia`) for Python 3.10–3.15 with strict verification and RFC 9580/9980 post-quantum support.
```
