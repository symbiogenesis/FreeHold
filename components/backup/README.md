# Backup object and streaming export/restore service

[backup.c](src/backup.c) streams encrypted backups and restores them into a
separate namespace. The active namespace changes only at atomic commit.
[Public API](include/vos_backup.h) · [Model](../../proofs/BackupObject.v) ·
[Shared cryptographic primitives](../storage/src/crypto_core.c)

## Components and invariants

- **Recovery key.** `RecoverySecret-v1` encodes 32 bytes as exactly 64
  uppercase hexadecimal digits, including leading zeros. The decoder rejects
  lowercase letters, invalid digits and any other length.
- **Export.** The service accepts only rollbackable, data-only regions in
  ascending `region_id` order. It derives separate keys for manifest and
  chunk encryption, assigns a distinct nonce per chunk and commits to the
  ordered chunks with a Merkle root. [Export boundary](../../docs/implementation/contracts/backup-migration.md#1-export-boundary-and-fixed-tier-placement)
- **Restore.** The receiver authenticates the manifest and validates the
  profile, schema plan and fresh initializers before writing any region.
  Each chunk must pass its Merkle proof and tag check before staging.
  [Restore sequence](../../docs/implementation/contracts/backup-migration.md#4-authenticate-plan-then-write-beside-existing-state)
- **Fresh state.** Restored `Fresh` scopes start unenrolled. Old tokens and
  guess counters confer no authority. [Initialization after restore](../../docs/implementation/contracts/backup-migration.md#5-fresh-initialization-and-authority-after-restore)

## Replacement after device loss

The [native recovery drill](test/disaster_restore.c) exercises the
[disaster save contract](../../docs/implementation/contracts/backup-migration.md#disaster-survivable-saves).
It exports a draft and its approved revision through the encrypted service,
wipes the source store and generator, and removes one external replica per
trial. The receiver has only the surviving ciphertext, holder keys and trusted
current witnesses. It checks the object digest and authenticated generation,
then restores through the streaming API. Each trial interrupts staging after
every chunk and immediately before publication, retries on the same clean
receiver and checks the exact latest bytes. An authentic draft remains usable
for historical import but fails the current witness check.

The active namespace index also selects the drill's receiving checkpoint.
Its first commit uses the replacement's own lineage. The export generation
remains origin metadata. The receiver keeps its platform counter and rollback
floor, adopts no consent grants or key handles, and starts every fresh scope
unenrolled. This in-memory test assumes trusted current witnesses and models
loss on disjoint domains. Durable storage, real custody, witness authentication
and recovery deadlines require separate evidence.

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_backup_service`](../../tools/tests/test_backup_service.py).

On Linux, `python3 tools/run.py test --only test_disaster_restore` runs the
[replacement drill](../../tools/tests/test_disaster_restore.py) under strict
Clang C17 and GCC ASan/UBSan, checks compiled negative controls and compares
the observed missing domains to the [independent policy's expected losses](../../tools/tests/test_disaster_save.py).
