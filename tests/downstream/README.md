# Downstream Test Suites (Gate B-G2)

Per `BUILD_PLAN.md` Section 3, third-party downstream suites (`apprise`, `gemato`) are cloned
and executed at pinned commits in an isolated throwaway virtual environment, and only after
explicit approval from the project owner.

- `apprise`: runs on Windows, Linux and macOS.
- `gemato`: imports `fcntl`, so it needs Linux (WSL works).
- `edx-enterprise`: has no PGP test of its own at the pinned commit. The harness runs
  `test_edx_pgp_validator.py`, which reproduces its only PGPy call, `validate_pgp_key()`.

Run `python tests/downstream/run_downstream.py --help` after reviewing and approving execution.

Results, baselines against PGPy 0.6.0, and the cause of every failure are in `RESULTS.md`.
