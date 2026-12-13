# Bounded C17 attested TLS application protocol

The bounded, GC-free C17 application protocol implements canonical wire
codecs, local evidence issuance and a single-attempt appraiser. It consumes a
protected session-context record. The production connection to a qualified TLS
stack remains part of M6.9. [Implementation](src/attested_tls.c),
[public API](include/vos_attested_tls.h),
[attested session model](../../proofs/AttestedSession.v),
[credential model](../../proofs/CredentialHandles.v),
[protocol contract](../../docs/implementation/attested-tls-protocol.md).

## Protocol surfaces

- **Canonical wire codecs**: `Challenge` (`VOSATLC1`, domain
  `FreeHold/Q22c/TLS-attestation/v1`), `Evidence` (`VOSATLE1` with
  SHA-256/HMAC-SHA-256 seal), `ObjectFetchRequest` (`VOSATLR1`), and
  `ObjectFetchReply` (`VOSATLP1`). Positive composition bounds are checked
  before parsing, and trailing bytes or non-canonical lengths are refused.
- **Protected local broker issuance (`vos_atls_issue_local`)**: Accepts no
  caller-supplied exporter argument. Reads measured generation, principal,
  origin, exporter, and optional origin-scoped unit alias strictly from the
  protected context and broker state after checking sealed credential custody
  and seven-part authorization, consuming one credential use on success.
- **Single-attempt appraiser (`vos_atls_begin_appraisal`, `vos_atls_decide`,
  `vos_atls_fetch_one`, `vos_atls_reconnect`)**: Enforces complete server-authenticated
  non-early-data non-resumed TLS contexts, spent context-ID and nonce history
  (refusing A-to-B-to-A cycles even with a fresh nonce), strict monotonic
  deadlines (`now < deadline`), software-only vs. origin-scoped unit-alias
  policies, and one bounded fetch before closing with no unauthenticated fallback.

## Validation

Use `python tools/run.py test --only test_attested_tls_c` on Windows and
`python3 tools/run.py test --only test_attested_tls_c` on Linux. Both run the
Python oracle and structural checks. Linux also runs strict Clang C17, GCC
ASan/UBSan and compiled mutation controls.
[Test driver](../../tools/tests/test_attested_tls_c.py)
