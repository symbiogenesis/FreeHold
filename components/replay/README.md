# Recording inputs for deterministic replay <a id="deterministic-replay-nondeterminism-record-componentsreplay"></a>

[replay_record.c](src/replay_record.c) records inputs missing from the ordinary
trace. It checks binary `VOSRR01` and JSON `replay-record-v1` records and
matches events to requests during replay. S6's [record contract](../../docs/implementation/contracts/replay-record.md)
defines the scope of these checks and the remaining production work.
[Public API](include/vos_replay_record.h) · [Model](../../proofs/ReplayRecord.v) ·
[Host fixtures](../../tools/vos/replay_record.py)

## Enforced invariants

- **Source.** The recorder looks up the endpoint in its saved allowlist.
  It records link addresses, time reads and physical events verbatim.
  For entropy it stores only a commitment and wipes temporary buffers.
  [Source classification](../../docs/implementation/contracts/replay-record.md#sources-and-existing-interfaces)
- **Commitment.** `vos_rr_seal_entropy_draw` uses [HMAC-SHA256](../storage/src/crypto_core.c)
  with domain tag `VOSRRCM1` over the composition, input trace, event point,
  interface ID and raw draw.
- **Order.** Event coordinates increase lexicographically. Each core's
  retirement counter cannot go backwards. Sequence numbers start at zero
  and have no gaps. [Record layout](../../docs/implementation/contracts/replay-record.md#logical-body-and-bindings)
- **Capacity.** The recorder reserves `84 + max_payload_bytes` before calling
  the producer and releases unused space only after acceptance or a declined
  draw. It rejects reentry. A latched failure prevents finalization.
- **Replay.** Both decoders and the finalizer check the expected event count,
  base image root, composition and input trace against independent inputs.
  The cursor checks the point, source and interface ID on every request and
  rejects missing or trailing events.

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_replay_record_c`](../../tools/tests/test_replay_record_c.py).
