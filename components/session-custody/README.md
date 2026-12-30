# Bounded C17 attested TLS session-custody vault

This bounded, GC-free C17 vault tests session-context registration, key
custody and handle retirement at the boundary between the crypto core and
the attested application protocol. The public header declares the opaque
handles, status codes and entry points for `vos_sc_vault` and `vos_sc_session`.
[Implementation](src/session_custody.c), [Public header](include/vos_session_custody.h)

The C fixture accepts a context record with supplied traffic-key bytes and
handshake status. Its channel-binding stand-in is a 32-byte HMAC-SHA-256
value under that key. The production protocol requires a qualified TLS stack
to supply `tls-exporter` from its completed handshake. That export uses the
TLS 1.3 HKDF exporter with label `EXPORTER-Channel-Binding` and an empty context.
[Attested TLS contract](../../docs/implementation/attested-tls-protocol.md),
[RFC 9846 Section 7.5](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.5),
[RFC 9266 Section 2](https://www.rfc-editor.org/rfc/rfc9266.html#section-2)

The companion statements define the custody and attestation boundaries.
[AttestedCustodyBridge.v](../../proofs/AttestedCustodyBridge.v),
[AttestedDelivery.v](../../proofs/AttestedDelivery.v),
[AttestedSession.v](../../proofs/AttestedSession.v),
[CredentialHandles.v](../../proofs/CredentialHandles.v)

## Custody and protocol boundaries

- **Context registration (`vos_sc_register_tls_context`)** requires a record
  indicating a completed, server-authenticated TLS 1.3 handshake without
  resumption or early data. It checks `expected_config_digest` and rejects an
  all-zero traffic key before computing the fixture's binding and sealing a
  `vos_sc_context_handle` with a MAC. The version 2 MAC includes the channel
  binding. A fresh channel key separates connections even when the vault
  restarts with the same public identifiers.
- **Authenticated credential binding (`vos_sc_quote_session`)**: Accepts no
  caller-supplied exporter argument. Authenticates both the opaque context handle
  and the delegated or root `vos_sc_cred_handle`, enforces unit ownership and
  seven-part account ceilings, and drives `vos_atls_issue_local`.
- **Monotonic teardown and spent-context enforcement (`vos_sc_teardown_context`,
  `vos_sc_advance_lifecycle`, `vos_sc_retire_unit_generation`,
  `vos_sc_session_reconnect`)**: Wipes traffic keys and derived exporters on
  teardown, retires active handles on generation or lifecycle changes, rejects
  cross-unit alias collisions, and retains spent context identities across
  reconnects so A-to-B-to-A reuse fails even with a fresh nonce.
  Each native session uses the context history of its embedded connection.
  It starts empty and checks the vault's separate spent set on open, begin
  and reconnect, including when a session has been copied. The
  [abstract opening rule](../../proofs/AttestedCustodyBridge.v#concrete_session_open)
  initializes its session history from the vault. Native checks cover
  the bounded cases and leave the representation correspondence open.
- **Authenticated session flow (`vos_sc_session_open`, `vos_sc_session_begin`,
  `vos_sc_session_decide`, `vos_sc_session_fetch_one`, `vos_sc_session_close`)**:
  Binds the relying-party session to the expected configuration digest, active
  vault epoch, and protected `attested-tls` state machine with no unauthenticated
  object-fetch fallback.
- **Local delivery (`vos_sc_stage_delivery`, `vos_sc_deliver`)** consumes the
  same vault-held fetch permission as the direct reply API. Appraisal,
  fetch and reconnect require a mutable vault so copying the session cannot
  duplicate that permission. Staging keeps the reply private. Delivery
  rechecks the channel, exact request, recipient, live grant, deadlines and
  decoded object before writing once. Terminal attempts wipe the pending
  reply. Keep the protected destination at a stable address until completion
  or cancellation. The [delivery contract](../../docs/implementation/attested-tls-protocol.md#local-delivery-checkpoint)
  assumes serialized calls, fresh traffic keys, a trusted grant owner,
  monotonic time and no vault rollback.

## Validation

Use `python tools/run.py test --only test_attested_custody_bridge` on Windows
and `python3 tools/run.py test --only test_attested_custody_bridge` on Linux.
Both run the Python oracle and proof-surface checks. Linux also runs strict
Clang C17, GCC ASan/UBSan and compiled mutation controls.
[Test driver](../../tools/tests/test_attested_custody_bridge.py)

On Linux, `python3 tools/run.py test --only test_attested_delivery`
compares the native harness with the
[delivery model](../../proofs/AttestedDelivery.v#step) on four-command
histories after appraisal. Each row records which steps published the
expected object. An early delivery on that connection spends the approval,
and retrying issue from a cloned session preserves a pending reply.
