# Bounded C17 attested TLS session-custody vault

The [vault](src/session_custody.c) tests how the crypto core registers a
session, protects its keys and retires its [handles](include/vos_session_custody.h).
The fixture takes traffic-key bytes and handshake status as inputs. It
derives a 32-byte HMAC-SHA-256 value to stand in for the channel binding.
Production needs the [exporter from a completed TLS handshake](../../docs/implementation/attested-tls-protocol.md#implementation-entry-condition).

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
- **Credential binding.** `vos_sc_quote_session` authenticates the context
  and credential handles, checks unit ownership and the account limits,
  then calls `vos_atls_issue_local`. The caller cannot supply the exporter.
- **Teardown.** The vault wipes traffic keys and derived exporters, retires
  active handles on generation or lifecycle changes and rejects cross-unit
  alias collisions. Reconnecting with a fresh nonce cannot revive a spent
  context.
  Each native session uses the context history of its embedded connection.
  It starts empty and checks the vault's separate spent set on open, begin
  and reconnect, including when a session has been copied. The
  [abstract opening rule](../../proofs/AttestedCustodyBridge.v#concrete_session_open)
  initializes its session history from the vault. Native checks cover
  the bounded cases and leave the representation correspondence open.
- **Session flow.** A fetch requires successful appraisal under the expected
  configuration digest, active vault epoch and [attested TLS protocol](../attested-tls/README.md).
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

Use the [component test commands](../README.md#running-component-tests) with
[`test_attested_custody_bridge`](../../tools/tests/test_attested_custody_bridge.py).

On Linux, `python3 tools/run.py test --only test_attested_delivery`
compares the native harness with the
[delivery model](../../proofs/AttestedDelivery.v#step) on four-command
histories after appraisal. Each row records which steps published the
expected object. An early delivery on that connection spends the approval,
and retrying issue from a cloned session preserves a pending reply.
