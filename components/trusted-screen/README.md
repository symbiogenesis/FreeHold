# Trusted screens

## Consent request queue

The [queue](src/consent_queue.c) stages consent requests before holder review
under [R-12-081b](../../docs/spec.md#r-12-081b). The
[interface](include/vos_consent_queue.h) fixes storage ceilings for one
device. Composition binds principals to trust domains and supplies the
pending capacity and per-interval work limit at each level.
Every valid submission that reaches the scan spends one attempt at all three
levels, including coalescing and refusals for lack of pending capacity.
Duplicates match the same principal and immutable request ID. Both return the
same success value as initial queueing. The ingress adapter authenticates the
principal and binds the ID to the complete immutable request.

Only the trusted holder service can inspect, select and dismiss requests.
Selection spends a fresh holder action even if its request disappeared. A
matching request is removed from the queue and handed to review. The current
trusted path remains responsible for opening a prompt and any later authorization.
Dismiss-all clears the pending requests used by the holder's retract-all
action. Standing-grant revocation is handled by the trusted path. Neither
operation uses submission credits. The service serializes queue access and
reserves holder work independently of requester load. A trusted scheduler
starts each public interval. A restart clears pending work and changes the
generation while preserving the current interval's spent credits. A trusted
adapter must reject old principal bindings and give a new generation to any
reused principal slot. Across cold reset it must retain the credits or wait
for a new admitted interval before accepting submissions. Queue and holder
action serials cannot wrap within a generation.

Run `python3 tools/run.py test --only consent_queue` in Linux or WSL for the
strict Clang C17 and GCC ASan/UBSan controls. They cover principal, domain and
device pressure, coalescing, holder operations under saturation, churn and
stale selection. Installed scheduling, authenticated input, prompt and
protected export qualification remain Q50g integration work.

## Backup and migration trusted screens

[trusted_screen.c](src/trusted_screen.c) implements the bounded, GC-free C17
trusted-path backup export, user-data restore, and device-migration screen
controllers specified in [BackupTrustedScreen.v](../../proofs/BackupTrustedScreen.v)
and [the backup and migration contract](../../docs/implementation/contracts/backup-migration.md).
[The public header](include/vos_trusted_screen.h) defines the distinct flows,
caveat acknowledgments, one-use consent witnesses, and screen state machines,
linking against [backup.c](../backup/src/backup.c) for canonical `RecoverySecret-v1`
coding and [crypto_core.c](../storage/src/crypto_core.c) for SHA-256 and
HMAC-SHA256.

## Components and invariants

- **Distinct trusted flows and gate** (`vos_ts_trusted_path_set_gate`,
  `vos_ts_issue_witness`, `vos_ts_verify_and_consume_witness`): Requires an
  unlocked device, active trusted-path hardware latch, live primary credential
  (plus receiver credential for migration), and non-app origination, refusing
  `VOS_TS_FLOW_SYSTEM_ROLLBACK` (`R-10-038`, `R-10-040`).
- **One-time `RecoverySecret-v1` display and canonical entry**
  (`vos_ts_format_recovery_display`, `vos_ts_export_show_secret_once`,
  `vos_ts_restore_enter_recovery_secret`, `vos_ts_wipe`): Renders 16 uppercase
  4-digit hex groups (79 chars + NUL) once per export, rejects redisplay,
  decodes strictly canonical 64-char uppercase hex via
  `vos_bk_decode_recovery_secret` without an app parser, and clears display
  and secret buffers via volatile writes on completion, cancel, lock, or fault
  (`BM-KEY`, `BA-DISPLAY`).
- **Mandatory caveats and non-truncated root confirmation**
  (`vos_ts_export_authorize`, `vos_ts_restore_authorize`,
  `vos_ts_migration_present_roots`, `vos_ts_migration_confirm`): Enforces the
  `R-17-054a` off-device trade warning on export (`BA-RESIDUAL`), surrendered
  freshness and explicit discard-loss warnings on restore (`BA-SCHEMA`), and
  complete non-truncated quoted receiver-root rendering and confirmation after
  mutual appraisal (`BA-MIGRATE`).
- **One-use bound HMAC consent witnesses** (`vos_ts_trusted_path_lock`,
  `vos_ts_trusted_path_restart`, `vos_ts_witness_to_bk_consent`): Binds each
  witness to flow, unlocked profile, device generation, object/snapshot,
  destination, plan, discard flag, and receiver-root digest under HMAC-SHA256,
  expiring on lock, restart, binding change, or consumption (`BA-CONSENT`).

## Validation

Run `python tools/run.py test --only test_backup_trusted_screen` on Windows
(pure-Python reference oracle and proof-surface checks) and
`python3 tools/run.py test --only test_backup_trusted_screen` in WSL Linux
(additionally compiling [src/trusted_screen.c](src/trusted_screen.c),
[backup.c](../backup/src/backup.c), [crypto_core.c](../storage/src/crypto_core.c),
and [test/test_trusted_screen.c](test/test_trusted_screen.c) under GCC C17
ASan/UBSan and Clang strict C17, and executing 12 compiled behavioral mutants).
