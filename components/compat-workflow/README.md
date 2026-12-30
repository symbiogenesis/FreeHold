# Compatibility workflow job service

An editor can stage changes and submit a build. Native tests run only after
the successor generation passes admission, receives consent and boots.
The [job service](src/compat_workflow.c) models this workflow in C17.
The live two-generation run and turnaround measurements remain Q9-ii work.
[Public API](include/vos_compat_workflow.h) · [Model](../../proofs/CompatibilityWorkflow.v)

## Components and invariants

- The [editor interface](../../docs/implementation/contracts/compatibility.md#smallest-interface)
  separates source access, build control, admission, consent and test results.
  Neither the editor nor the builder can execute its output, sign a generation,
  mint, seal or wire capabilities, or select a boot image. The refusal controls
  cover native plugins, helper paths, Wasm escapes and attempts to skip checks.
- The service validates the [pool limits and release sequence](../../docs/implementation/contracts/compatibility.md#bounded-data-contract).
  Interruption cannot make a slot reusable early. Exhausted epochs retire.
  Diagnostics overflow emits `VOS_COMPAT_DIAG_TRUNCATED_MARKER`.
- The [proof cache](../../docs/implementation/contracts/compatibility.md#capability-and-trust-contracts)
  uses [SHA-256](../storage/src/crypto_core.c) over the source, dependencies,
  imported lemmas, semantics, configuration, assumptions and profile ID.
  Cache hits still require admission.
- The service declines [external roaming authenticators](../../docs/implementation/contracts/compatibility.md#external-authenticator-decision).

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_compat_workflow`](../../tools/tests/test_compat_workflow.py).
