# Object-store reader and A/B update transactor

The bounded C17 implementation uses fixed capacities and SHA-256 and
HMAC-SHA-256 from the storage crypto core.
[Source](src/transactor.c) · [API and bounds](include/vos_transactor.h) ·
[Crypto primitives](../storage/src/crypto_core.c) ·
[Reference model](../../proofs/ObjectTransactor.v) ·
[Transactor contract](../../docs/implementation/contracts/object-transactor.md)

## Components and invariants

- **`vos_tx_path_read` (R-10-001, R-06-005).** Verifies each visited node
  against its `VOSTXOB1` SHA-256 hash over `payload_len`, `kid_count`,
  `payload` and ordered `kids` before reading child links. Refuses missing
  nodes, hash mismatches, unlinked children, wrong targets, cycles and
  `walk_depth` exhaustion. Reads only the supplied witness path.
- **`vos_tx_select_root` (R-10-001a, R-09-036a).** Selects the highest-version
  valid root from `VOS_TX_COPIES_PER_SLOT` through `VOS_TX_MAX_COPIES`
  fixed-location copies. Checks `VOSTXRT1` SHA-256 checksum, enrolled key ID
  and HMAC-SHA-256 tag. Ignores untrusted slot pointers.
- **`vos_tx_stage` (R-11-001).** Writes `SignedRoot` to the inactive slot,
  clears stale admission and invalidates the retained predecessor.
- **`vos_tx_verify_and_flip` (R-09-030, R-09-036a, R-11-005, R-13-023b,
  R-10-032).** Checks the enrolled root, version against the RoT, stored
  and declared floors, proof admission bound to the root, witness
  checkpoint acceptance, consistency and inclusion, and bounded DAG
  authentication. Records the retained predecessor, pins the checkpoint
  and flips the live slot. Leaves the RoT floor untouched.
- **`vos_tx_health_check` (R-11-002, R-09-030).** Clears staged and admitted
  flags on success. On failure, re-verifies the retained predecessor's bytes,
  identity, floor compliance, proof admission and DAG integrity. A restage
  invalidates the predecessor. Refused rollback preserves the live slot.

## Generation and checked packages

The [protected commit entry](src/transactor.c) checks a staged signed
object against independent checker outputs for the version, image,
generation input, package set and base DAG. It verifies the complete
snapshot, including the order of adjacent artifact and context pairs,
before calling `vos_tx_verify_and_flip`. The caller must hold the store,
snapshot and verdict inputs stable throughout the call.

After boot or fallback, `vos_tx_restore_checked` requires the exact live
signed root observed at boot. It checks the signature, floors, snapshot
and full DAG before returning the checked-set digest. The lower-level
slot primitives remain available to the reference harness. The
[bounded handoff](../../docs/implementation/contracts/object-transactor.md#checked-package-handoff)
does not establish installed entry isolation, proof checking or durable
device publication.

## Validation

Run `python tools/run.py test --only test_transactor` on Windows or
`python3 tools/run.py test --only test_transactor` on Linux. Both run the
Python oracle and model checks. Linux adds C17 execution, ASan/UBSan and
compiled behavioral controls, preferring Clang.
[Test driver](../../tools/tests/test_transactor.py)
