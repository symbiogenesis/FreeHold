# Resident toolchain admissibility and bootstrap coordinator

The [coordinator](src/resident_tc.c) decides which toolchain components can
run on the device, budgets each activation and compares self-build results
with the host build. [Public API](include/vos_resident_tc.h) ·
[Model](../../proofs/ResidentToolchain.v) · [Shared SHA-256](../storage/src/crypto_core.c)

## Components and invariants

- **Licensing.** `vos_rtc_screen_license` requires review of the selected
  revision's terms. Shipping a pass restricted to noncommercial use requires
  an explicit commercial redistribution grant, restriction to the enumerated
  dual-licensed subset or an independent implementation.
- **Dependencies.** `vos_rtc_audit_closure` checks `unsafe` sites and
  ambient authority. Unresolved filesystem, subprocess and host allocator
  assumptions require separately estimated [porting work](../../docs/implementation/userspace-porting.md).
- **Activation.** The type checker runs on an admitted artifact before the
  compilers. Passes cannot execute, seal or wire their output. The coordinator
  limits steps, tracks peak memory and preserves the running generation on
  exhaustion.
- **Memory.** The [residency assessment](../../docs/performance/toolchain-residency.md)
  distinguishes per-mode sizing (`ReadingA`) from one fixed layout
  (`ReadingB`). Compiler and prover pools may share space only with proof
  that their live ranges never overlap.
- **Bootstrap.** `vos_rtc_compare_bootstrap_receipts` compares the device's
  artifact and admission receipt with the locked host build. It reports
  `Reproduced` or the cause of divergence. The De Bruijn bootstrap root
  must remain `Relocated` (R-06-014).

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_resident_toolchain`](../../tools/tests/test_resident_toolchain.py).
