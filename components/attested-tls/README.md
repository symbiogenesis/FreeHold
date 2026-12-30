# Bounded C17 attested TLS application protocol

The [appraiser](src/attested_tls.c) allows one object fetch after a successful
attestation. It consumes a protected session record. Connecting it to an
admitted TLS stack remains [M6.9 work](../../docs/implementation/attested-tls-protocol.md#implementation-entry-condition).
[Public API](include/vos_attested_tls.h) · [Session model](../../proofs/AttestedSession.v) ·
[Credential model](../../proofs/CredentialHandles.v)

## Protocol surfaces

- **Wire format.** The codecs check composition bounds before parsing
  challenges, evidence, fetch requests or replies. They reject noncanonical
  lengths and trailing bytes.
- **Local evidence.** `vos_atls_issue_local` reads the exporter and measured
  generation from protected state. It checks the sealed credential and
  charges one use on success. The caller cannot supply an exporter.
- **Appraisal.** The [exchange](../../docs/implementation/attested-tls-protocol.md#bounded-exchange-and-lifecycle)
  requires a complete, server-authenticated handshake without early data or
  resumption. A used context stays spent even after an intervening connection
  and a fresh nonce. Evidence must arrive before the deadline and satisfy
  the selected [software or unit policy](../../docs/implementation/attested-tls-protocol.md#appraisal-and-refusal).
  The connection closes after one fetch or any refusal.

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_attested_tls_c`](../../tools/tests/test_attested_tls_c.py).
