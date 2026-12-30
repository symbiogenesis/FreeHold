# On-device generation coordinator

M6.10-i models generation decisions in bounded C17 over fixed-size records.
M6.10-ii joins the live toolchain, trusted consent and key custody, checkers,
authenticated installation and boot.
[Source](src/device_gen.c) · [API and bounds](include/vos_device_gen.h) ·
[Reference model](../../proofs/DeviceGeneration.v) ·
[Fixed packages](../../docs/implementation/contracts/fixed-packages.md) ·
[Production admission](../../docs/implementation/contracts/production-admission.md)

## Coordinator decisions

- **Generation authorization (R-13-027b).** `vos_dgen_core_export_key` refuses
  export. `vos_dgen_trusted_path_mint` checks enrollment, modeled privileges,
  supplied consent and credential flags, and the prompt's roster hash and
  generation root. It consumes the nonce and returns an HMAC over the bound
  values.
- **Composition mode (R-11-018).** `vos_dgen_mode_enter` requires normal mode
  and supplied certificate, guard, dwell and recovery verdicts.
  `vos_dgen_mode_exit` clears the composition privilege and restores normal
  mode.
- **Offline provenance (R-13-023b, R-13-027).**
  `vos_dgen_audit_offline_package` checks local metadata. Local items omit
  publisher identity. Fetched members need checkpoint, consistency and
  inclusion verdicts even inside a locally composed package.
- **Composition and reuse (R-13-028, R-13-026, R-06-015a).**
  `vos_dgen_compose_and_admit` verifies the checked-set HMAC, rehashes supplied
  code and checks artifact and base-image digests. A package and checking
  context that match a recorded verdict can reuse it. Otherwise the request
  needs proof-success metadata and reported steps and workset within budget.
  Every request needs fresh concrete-layout TAL, wiring and global-resource
  verdicts. Success stages the modeled successor in the inactive slot, makes
  it live and replaces the checked set.
  The bounded call requires stable request and context records with request,
  consent and device storage disjoint. It builds the ordered roster from
  this call's privately staged identifiers and freshly checked artifact digests.
  The live [checker boundaries](../../docs/implementation/contracts/production-admission.md#fixed-artifacts-and-authenticated-checking-reuse)
  still require rechecking bindings across calls to external consumers.
- **Health and rollback.** `vos_dgen_health_check` accepts a supplied health
  verdict or reverts to a retained slot whose version meets the floor.

[Shared SHA-256 and HMAC-SHA-256 primitives](../storage/src/crypto_core.c)

## Validation

Run `python tools/run.py test --only test_device_generation` on Windows or
`python3 tools/run.py test --only test_device_generation` on Linux. Both run
the independent Python oracle and source checks. Linux adds strict C17
execution, ASan/UBSan and compiled behavioral controls.
[Test driver](../../tools/tests/test_device_generation.py)
