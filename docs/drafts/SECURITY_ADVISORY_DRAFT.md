# Draft GitHub Security Advisory (DO NOT PUBLISH WITHOUT OWNER APPROVAL)

Paste into Security → Advisories → New draft security advisory on `DheelepN/pgpy-sequoia`. Request a
CVE from GitHub if the owner agrees. `SECURITY.md` promises a yank and an advisory for a
signature-verification bypass, so the owner should decide whether this finding meets that bar.

**Title:** Cleartext-signed message can show text that the signature does not cover

**Ecosystem / package:** pip / `pgpy-sequoia`

**Affected versions:** `>= 0.5.0, < 0.6.2`

**Patched version:** `0.6.2`

**Severity:** the owner decides; the maintainers' view is Moderate to High (integrity of displayed
content; the attacker must be able to modify a signed message in transit).

**Weaknesses:** CWE-347 (Improper Verification of Cryptographic Signature), CWE-451 (User Interface
Misrepresentation of Critical Information).

**Description:**
`PGPMessage.from_blob()` parsed cleartext-signed messages with its own parser, while
`PGPKey.verify()` verified the raw message with Sequoia. The parsers disagreed. If the optional
`Hash:` armor header was removed, which the signature does not cover, the parser treated the first
paragraph of the body as a header and left it out of `PGPMessage.message`. `PGPKey.verify()` still
returned a true result. A caller that verified a message and then used `message.message` could act on
text that was missing the signed first paragraph.

Related defects fixed in the same release: a dash-escaped signature marker line inside the body ended
the displayed text early, and Unicode line separators were handled as line breaks.

**Impact:** an attacker who can modify a cleartext-signed message in transit, without access to the
signing key, can remove the leading part of the signed text while verification still succeeds. The review found no equivalent problem for detached signatures, inline binary signatures, or encrypted messages.

**Patches:** 0.6.2 parses the message line by line (RFC 9580 Section 7) and `PGPKey.verify()` now
returns a failed result unless the text shown equals the text Sequoia verified.

**Workarounds:** none for earlier versions. Upgrade to 0.6.2.

**Credit:** found in the maintainers' self-review of December 2026 (`docs/audit-readiness.md`).
