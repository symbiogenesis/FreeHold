# Inference admission C core

This GC-free C17 core validates inference descriptors, checks declared
capacity and expert residency, and computes the token rate allowed by a
symbolic bank grant. [Gallina reference](../../proofs/InferenceAdmission.v),
[service-authoring contract](../../docs/implementation/contracts/service-authoring.md#3-inference-descriptor-and-admission).

## Scope

- **M6.6-i covers descriptor encoding and admission.** The codecs use
  fixed-width little-endian fields of `0..8` bytes and require the exact
  schema length. Truncation or trailing bytes cause
  `VOS_INF_DESCRIPTOR_NOT_CANONICAL`. `vos_inf_opening` and
  `vos_inf_composition_opening` enforce the seven-term ceiling, symbolic
  bank grant and session capacity. A refusal preserves server and session
  resources. [Public API](include/vos_inference_admission.h),
  [implementation](src/inference_admission.c).
- **M6.7-i covers expert residency, routing and the storage boundary.**
  `vos_inf_all_experts_resident` checks the complete prefix
  `0..expert_count-1`. `vos_inf_routing_ok` requires exactly `top_k` valid
  indices. With uniform expert costs, `vos_inf_checked_routed_work` computes
  the same per-token work for any admitted route. `vos_inf_serve` refuses
  nonresident expert fetches, and `vos_inf_dispatch` refuses unqualified
  routes without fallback.
- **M6.8-i covers token rates.** `vos_inf_per_token_bytes` counts weights
  alone or weights plus KV cache traffic according to the declared placement.
  It refuses overflow. `vos_inf_admitted_rate` divides the grant by the
  nonzero byte demand per token. `vos_inf_grant_refusal` refuses requests
  above that quotient. `vos_inf_ensemble_rate` takes the minimum member rate.

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_inference_admission_c`](../../tools/tests/test_inference_admission_c.py).
The [native harness](test/test_inference_admission.c) runs on Linux.

Target purecap compilation, physical KV placement, kernel execution-time
bounds and hardware bank grants still require qualification.
