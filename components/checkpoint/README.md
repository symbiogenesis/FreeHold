# Semantic checkpoint and slate-slot reuse pilot (Q32b-i)

The pilot switches between an editor document and an image workspace.
It authenticates each checkpoint, commits it to an A/B store and restores
it after unlock. The `Roots` barrier controls when a slate slot can be reused.

## Specifications and formal companion

- [Workflow profiles and hibernation design](../../docs/implementation/workflow-profiles.md)
- [Finite workflow lifecycle and admission contract](../../docs/implementation/contracts/workflow-formal.md)
- [Authored C language profile](../../docs/implementation/c-language-profile.md)
- [Abstract lifecycle model](../../proofs/WorkflowProfiles.v)
- [Concrete semantic-checkpoint and lock/unlock proofs](../../proofs/SemanticCheckpoint.v)

## Module layout

| Artifact | Purpose |
| --- | --- |
| [vos_checkpoint.h](include/vos_checkpoint.h) | Bounded editor/painter models, canonical `"VOSSEM01"` wire bounds, A/B store, `Roots`, and `vos_cp_*` API |
| [checkpoint.c](src/checkpoint.c) | Canonical serializer/decoder with HMAC-SHA256 authentication, A/B commit, crash-cut injection, barrier checks, and lock/unlock recovery |
| [test_checkpoint.c](test/test_checkpoint.c) | Standalone host test driver exercising editor <-> painter swaps, all crash cuts, lock/unlock recovery, and refusal cases |
| [vos_crypto_core.h](../storage/include/vos_crypto_core.h) | Shared SHA-256, HMAC-SHA256, and RoT `Fresh` epoch sealing interface |
| [crypto_core.c](../storage/src/crypto_core.c) | Self-contained C17 cryptographic primitives linked by `checkpoint.c` |

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_semantic_checkpoint`](../../tools/tests/test_semantic_checkpoint.py).
