# Same-session Wasm application host

The C17 host models lifecycle decisions over fixed storage (Q34f-i).
Integration with the live interpreter and producer, native yields,
adapter refinement and target measurements remains open under Q34f-ii.
[Source](src/wasm_host.c) · [API and bounds](include/vos_wasm_host.h) ·
[Reference transitions](../../proofs/WasmAppHost.v) ·
[Application-host contract](../../docs/implementation/contracts/application-host.md)

## Lifecycle operations

- **Prepare (`vos_whost_prepare`, R-14-013e, R-14-013g, R-14-013h).**
  Rehashes the closure and bundle, checks the supplied Core 3.0 and descriptor
  validation flags, and checks ABI, path authority and memory, table and stack
  limits before writing a free or reusable slot.
- **Launch (`vos_whost_launch`, R-14-013e, R-14-013f, R-08-047b).**
  Binds consent to the bundle digest and checks initial grants. Records a new
  activation ID and group, then advances the slot epoch. Exhaustion retires
  the handle namespace. `start_executed` records whether the bundle declares a
  start function.
- **Check import (`vos_whost_invoke_import`, R-14-013f, R-08-047c).**
  Requires an active slot, scoped handle, live grant, matching activation,
  group and request/reply epoch, tag-free transport and bounded-yield flag.
  Refuses pool-capability export. Success returns the current epoch.
- **Replace (`vos_whost_replace`, R-14-013f).** Checks the candidate, consent,
  grants, reservations and commit authorization before switching bindings.
  The post-commit failure control sanitizes the slot and retains the
  candidate's acknowledged durable-state digest.
- **Cancel and reuse (R-08-046, R-08-047b).** Stops modeled execution and
  ingress, clears pending imports and wipes local bundle storage and the
  arena canary. Reuse requires recorded sweep and zeroization and zero
  pending imports. The path is `Active → Cancelling → Sweeping → Sanitized →
  Reusable`.
- **Restore (`vos_whost_restore`, R-14-013f).** Authenticates the checkpoint
  and checks bundle digest, ABI, profile, schema and generation. The caller
  supplies the new activation's current grants and session key. The durable
  record retains the authenticated state digest.

The [close request](../../docs/implementation/contracts/application-host.md#closing-a-particular-activation)
carries the slot, activation ID and epoch captured when issued. The host
rechecks them for replacement, cancellation, draining, sweeping, sanitizing
and reuse. The same bundle in the same slot receives a fresh identity.
The [controls](test/test_wasm_host.c) replay a close at each retirement
stage after restore, swap slots at equal epochs and repeat replacement.
A refused close preserves pending imports and the live guest's next call.
The harness supplies the authorization verdict. The installed adapter must
authenticate the issuer, isolate each pool lifetime and serialize the checks
with the transitions.

The harness saves a valid reply epoch before cancellation and restores the same
bundle, slot, group and grant. It checks the old reply, activation and handle
epoch independently against the new binding, then accepts a fresh reply. This
exercises the receiving check. The live asynchronous transport and guest object
proof remain open.

The [edit preview control](test/test_wasm_host.c) runs a second activation
with zero grants beside a live app. It checks both page reservations, denies
imports under the original and preview handles and keeps the original usable
through cancellation. Changing one asset and recomputing both digests must
invalidate consent. Ordinary replacement with the reviewed bundle accepts a
fresh import and rejects the preview handle and an injected preview epoch.
The harness supplies validation flags and separate consent records. The
[full workflow](../../docs/implementation/contracts/application-host.md#try-this-edit)
still needs guest execution, real adapters, trusted review, single-use approval
and the link between preview retirement and replacement commit.

The model uses SHA-256 for closure and bundle digests and HMAC-SHA-256 for
checkpoint authentication. [Shared primitives](../storage/src/crypto_core.c)

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_wasm_host`](../../tools/tests/test_wasm_host.py).
