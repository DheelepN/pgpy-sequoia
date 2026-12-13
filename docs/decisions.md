# Design Decisions and Revisit Triggers

This page records the choices that shape `pgpy-sequoia`, why each was made, and the event that
should make us reconsider it. The first review used the downstream results in
`tests/downstream/RESULTS.md` (13 December 2026).

## D1. Fail closed instead of faking unsupported API

**Decision.** `PGPKey.add_subkey()`, `PGPKey.protect()` (without opt-in), `PGPKey.bind()`,
`PGPKey.revoker()` and subkey revocation raise `WontImplementError`. They never accept a call and
silently do something different.

**Why.** `add_subkey(subkey)` receives key material from the caller. The engine cannot attach it, so
a no-op would drop that key without telling anyone. We tested this against Apprise: a no-op moved
24 failures to 16, so it would not even deliver compatibility, and it would hide a security-relevant
difference.

**Cost.** Apprise's key generation and autocrypt tests fail (24 of 217). `pgpy-sequoia` is not a
drop-in replacement for Apprise today.

**Revisit when.** `pysequoia` exposes any of these (the weekly `engine_watch` test fails and names
the new API). Then implement natively and remove the gate. Upstream request:
[`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110).

## D2. Invalid User IDs are hidden, not listed

**Decision.** `PGPKey.userids` lists only User IDs that Sequoia accepts. PGPy also lists User IDs
whose self-signature is missing or forged.

**Why.** Reading `key.userids[0].email` is the usual way to learn who owns a key. If forged User IDs
appear in that list, a caller that forgets to call `verify(uid)` trusts an attacker-chosen identity.
PGPy has this weakness. This package exists to remove it, so the safe behavior is the default.

**Cost.** Code that validates a key by looping over `userids` (Gentoo `gemato`) sees nothing to reject.
It still fails later, at signature verification. Rule for callers: reject a key when
`not key.userids`. Documented in `differences.md` item 10.

**Revisit when.** Two or more real downstream projects need PGPy's listing. The planned form is an
explicit opt-in (a `policy_context`-style switch), never the default.

## D3. `verify(uid)` is false for a revoked key

**Decision.** A revoked key does not verify its own User IDs.

**Why.** PGPy never checked revocation, so a revoked key stayed trusted. Treating revocation as
"not valid" is the fail-closed reading. Callers can still inspect `key.is_revoked`.

**Cost.** `gemato` raises an import error where it expects a revoked-key error (4 tests).

**Revisit when.** Same trigger as D2.

## D4. Engine feature detection, not version checks

**Decision.** Optional engine features (currently `creation_time` for `PGPKey.new(created=...)`) are
detected from the engine's call signature, and a `pysequoia` floor of 0.1.36 stays.

**Why.** New engine releases arrive weekly. A feature probe keeps older engines working and turns on
new features without a code change. CI runs the oldest supported engine (`min-engine` job) and the
newest one (every other job) so both paths stay tested.

**Revisit when.** Maintaining the 0.1.36 path costs more than it saves. Then raise the floor in
`pyproject.toml` and delete the probe.

## D5. Downstream gate uses expected-failure lists

**Decision.** The nightly downstream job compares each suite's failures with a recorded list in
`tests/downstream/expected_failures/`. A new failure fails the job. A listed test that now passes is
reported, so the list is trimmed when an upstream gap closes.

**Why.** A job that is red every night teaches people to ignore it. A job that is red only on
regressions, and that announces progress, stays useful.

**Revisit when.** The Apprise gap closes (D1). Then the Apprise list should be empty.

## D6. Python support follows CPython's calendar

**Decision.** A new CPython release is added to CI and the classifiers within one patch release of
the engine shipping wheels for it. A version is dropped in the minor release after it reaches end of
life. Python 3.10 reached end of life on 1 October 2026, so 0.7.0 requires Python 3.11 or newer.

**Why.** Supporting end-of-life interpreters is a stated non-goal in `BUILD_PLAN.md`, and security
fixes for them no longer exist. Testing the newest release early is what this package sells: it
exists because PGPy broke on Python 3.13.

**Revisit when.** A large downstream user is stuck on an end-of-life Python and asks for more time.

