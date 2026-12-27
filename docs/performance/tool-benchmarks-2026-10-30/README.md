# Guardrail comparison evidence

The [comparison workflow](../../../.github/workflows/guardrail-performance.yml)
ran baseline and candidate tools in fresh processes in alternating order.
The records identify the measured revisions, environment, repetitions and
resources. Each comparison applies only to its own inputs and supplies no
Host or Guest CI verdict.

The [first-character filter run](https://github.com/symbiogenesis/FreeHold/actions/runs/41156550085)
recorded faster [checker](41156550085-checker.json) samples with lower peak
worker memory and identical ordered reports. The
[runner](41156550085-runner.json) preserved reports and byte checks, and both
proof-header repair samples took less time than either baseline sample.
[Installed proof-context identities](41156550085-proof-identity.json) matched
and native controls passed. The context timings were inconclusive.

The [follow-through run](https://github.com/symbiogenesis/FreeHold/actions/runs/41160809136)
recorded faster [checker](41160809136-checker.json) samples with similar
peak worker memory after specializing ASCII windows. The
[runner](41160809136-runner.json) recorded faster complete Markdown commands
with identical reports and no serial fallback. The bounded workers used more
aggregate memory and slightly more CPU. Sampled process-tree RSS can count
shared pages repeatedly and miss spikes between readings. The proof-header
checks and [proof-context comparison](41160809136-proof-identity.json)
preserved outputs without establishing an additional speedup.

[Q35q](../../../PLAN.md#native-sail-census-validation) still requires the
missing [control inputs](../../../tools/ci/census-benchmark-inputs.json)
for native census replay.
