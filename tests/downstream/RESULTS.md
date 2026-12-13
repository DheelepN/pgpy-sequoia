# Downstream gate results (B-G2)

Run date: 13 December 2026. Package under test: `pgpy-sequoia` 0.5.0 wheel built from `main`
(commit `6fc052e`), with `pysequoia` 0.1.37. Each suite ran in a throwaway virtual environment
created by `tests/downstream/run_downstream.py`, at the pinned commit listed below.

The baseline for every suite is the same tests run with real PGPy 0.6.0. A failure that also
occurs on the baseline is pre-existing and not caused by this package.

## Summary

| Suite (pinned commit) | PGPy 0.6.0 baseline | pgpy-sequoia 0.5.0 | Gate status |
|---|---|---|---|
| Apprise `9d71fe7` (3 PGP test files, 217 tests) | 216 passed, 1 skipped | 192 passed, 24 failed, 1 skipped (same on Windows and Linux) | **Scope cut (D1).** Unsupported API: `add_subkey`, `protect`. |
| Gentoo `gemato` `3fb1ce9` (`tests/test_openpgp.py`, 509 tests) | 59 failed, 428 passed, 18 skipped, 4 xfailed | 70 failed, 417 passed, 18 skipped, 4 xfailed | **Kept strict (D2, D3).** 15 new failures from documented strictness; 4 baseline failures now pass. |
| Open edX `edx-enterprise` `e392fb5` (`validate_pgp_key`) | 11 passed | 11 passed | Passed. |

## Gate decision

`BUILD_PLAN.md` accepts a failure only when it is fixed or attributed to the environment, an
unrelated test, or a known PGPy bug. The Apprise and gemato failures below are caused by this
package, so the gate is **not passed as written**. It is closed by decision instead of by fix, and
every decision has a recorded reason and a revisit trigger in `docs/decisions.md`:

- D1: `add_subkey` and `protect` stay fail-closed. Apprise is out of scope until the engine can
  attach subkeys. The weekly `engine_watch` test announces when that changes.
- D2 and D3: strict handling of invalid and revoked keys stays the default.
- D5: the nightly job runs all three suites against `tests/downstream/expected_failures/`. A new
  failure fails the job; a listed test that now passes is reported so the list shrinks over time.

Outreach to Apprise stays on hold until its expected-failure list is empty.

## Apprise (24 failures)

Environment: Windows 10, Python 3.13.5. Apprise injects its own `imghdr` shim, so PGPy 0.6.0 runs.

| Count | Test cause | Evidence |
|---|---|---|
| 22 | `PGPKey.add_subkey()` raises `WontImplementError`. Apprise key generation and its autocrypt tests call it. | Error text in the log. |
| 1 | `PGPKey.protect()` raises `WontImplementError` (`test_plugin_pgp`). The nightly workflow sets `PGPY_SEQUOIA_SQ_FALLBACK=1` with `sq` installed, which may avoid this one. | Error text in the log. |
| 1 | `test_plugin_email_pgp_encrypt_self_send_autogens_key` returns `notify() == False`. Apprise swallows the key generation error. | With `add_subkey` replaced by a no-op in a throwaway experiment, this test passes. |

Experiment note: replacing `add_subkey` with a no-op does not fix Apprise. 16 tests still fail,
because Apprise's autocrypt header code needs a real, separate encryption subkey that the
engine does not attach. Accepting and discarding the argument is therefore not a valid fix, and
`add_subkey()` stays fail-closed.

## gemato (70 failures: 55 shared with baseline, 15 new)

Environment: WSL Ubuntu 22.04 (`gemato` imports `fcntl`, so it cannot run on Windows).
`pgpy-sequoia` ran on Python 3.13; the baseline ran PGPy 0.6.0 on Python 3.12.

- **55 failures occur on both sides.** They come from `gemato` at this commit: for example
  `PGPyEnvironment` has no `list_keys`, and its signature data type has no `len()`. Pre-existing.
- **4 tests fail on the baseline and pass here** (`TWO_SIGNATURE_MANIFEST` with
  `SECOND_VALID_PUBLIC_KEY`). On the baseline they fail with a bare `AssertionError`.
- **15 tests fail only here.** Both causes are intended strictness, documented as items 10 and
  11 in `docs/differences.md`:
  - 11 tests (forged, unsigned, malformed keys): PGPy lists User IDs whose self-signature is
    forged or missing; Sequoia lists none, so `gemato`'s per-User-ID import check has nothing to
    reject. The later signature check still fails closed (`Bad signature made by key ...`), so
    no bad signature is accepted. Only the exception type and the failure point change.
  - 4 tests (revoked key): `key.verify(uid)` is `False` for a revoked key here and `True` in PGPy.
    `gemato` expects the import to succeed and then raise `OpenPGPRevokedKeyFailure`.

## edx-enterprise

The pinned commit has no PGP test. Its only PGPy call is `validate_pgp_key()`
(`pgpy.PGPKey.from_blob` inside `except (ValueError, TypeError, UnsupportedAlgorithm)`).
`tests/downstream/test_edx_pgp_validator.py` reproduces that exact clause and checks a valid key,
malformed text, wrong types and a truncated key. All 11 cases give the same result on PGPy 0.6.0
and on `pgpy-sequoia`.

## How to reproduce

Add `--expected-failures tests/downstream/expected_failures/<target>.txt` to get the nightly
pass/fail rule (fail only on tests outside the list).

```bash
python -m build --wheel
python tests/downstream/run_downstream.py apprise --wheel dist/<wheel> --i-approve-third-party-exec
python tests/downstream/run_downstream.py gemato --wheel dist/<wheel> --i-approve-third-party-exec   # Linux or WSL
python tests/downstream/run_downstream.py edx-enterprise --wheel dist/<wheel> --i-approve-third-party-exec
```

For the baseline, install each suite with PGPy 0.6.0 (Python 3.12 for `gemato`) and run the same
test files without the `pgpy-sequoia` wheel.
