# Documentation

Start with the [project overview](../README.md) and [current progress](../PLAN.md#current-summary).
The specification explains the design. The requirements register defines what
the project must deliver and how reviewers decide whether it meets each requirement.

## Specification and companions

| Start here | Purpose |
| --- | --- |
| [Specification](spec.md) | Design and rationale |
| [Requirements register](requirements-register.md) | Obligations, acceptance criteria and extraction defects |
| [Review guide](assurance/reviewer-onramp.md) | Audit requirements and evidence |
| [Project plan](../PLAN.md) | Backlog, build order, acceptance and estimates |
| [Completion log](implementation/completion-log.md) | What passed, on which revision and with what limits |
| [Bug-class inventory](../README.md#bug-classes-removed-by-construction) | Intended safeguards and residual risks by bug class |

For the first release, see the [laptop workload](spec.md#r-18-004a) and
[production release criteria](../PLAN.md#production-security-qualification).
The [desktop scheduling](spec.md#r-07-037e) and [memory pool](spec.md#r-08-047a)
sections explain how apps share the machine. The [independent review](spec.md#r-05-150)
and [release milestones](spec.md#18-realization) describe the path to release.

## Languages and compilation

| Topic | Documents |
| --- | --- |
| HoldFast | [Standalone HoldFast repository](https://github.com/symbiogenesis/HoldFast) |
| Interfaces | [IDL profile](languages/idl-profile.md) |
| Typed assembly | [Language specification and FreeHold's CHERI-TAL instantiation](languages/typed-assembly-language.md) |
| Authored C | [Language profile and modernization](implementation/c-language-profile.md) |

## Architecture views and measurement contracts

| Document | Topic |
| --- | --- |
| [ISA profile](hardware/isa-profile.md) | Instructions, extensions and timing contracts |
| [Absence contract](hardware/absence-contract.md) | Absent hardware structures and audit evidence |
| [Crown-jewel inventory](assurance/crown-jewels.md) | Specifications, theorem targets and review status |
| [Coverage matrix](assurance/coverage-matrix.md) | Which protections apply at each boundary |
| [Mathematical research evidence](background/math-evidence.md) | Versioned research dispositions and finite reference-composer dictionary shapes |
| [Profile-freeze measurements](implementation/contracts/freeze-measurement.md) | Measurement recipe and acceptance thresholds |
| [Block geometry](hardware/block-geometry-constraint.md) | Shared block-size constraints |
| [Bank-count exploration](hardware/bank-count-dse-contract.md) | Candidate banks, constraints and objectives |
| [Second-class macro architecture](hardware/second-class-macro-architecture.md) | Dense-memory design and quantities to measure |
| [TRNG source model](hardware/trng-source-model-contract.md) | Source submission and qualification inputs |

## Hardware and ISA

| Topic | Documents |
| --- | --- |
| CHERI lineage | [Foundation map](hardware/cheri-foundation-map.md), [version matrix](hardware/cheri-version-matrix.md) |
| Scalar RTL | [Re-parameterization delta](hardware/rtl-reparameterization-delta.md), [width staging](hardware/scalar-width-transform-contract.md), [core port](hardware/core-port-contract.md), [platform devices](hardware/platform-device-contracts.md) |
| Scalar FPGA | [Board rehearsal, timing and replay](hardware/fpga-bring-up.md), [ZINC case study](background/inspirations.md#zinc-fpga) |
| Memory qualification | [Topology comparison](hardware/memory-topology-comparison.md), [public supply screen](hardware/memory-supply-screen.md), [remanence decision](hardware/remanence-threat-decision.md), [macro protocol](hardware/macro-qualification-protocol.md), [sensitive-state lifetime protocol](hardware/sensitive-state-lifetime-protocol.md) |
| External devices and links | [Immutable module contract](hardware/immutable-module-contract.md), [module admission](hardware/immutable-module-admission.md), [ensemble link](hardware/ensemble-link-contract.md) |
| Faults and calibration | [Environmental fault sensors](hardware/environmental-fault-sensors.md), [Protected-sequence fault model](hardware/protected-sequence-fault-model.md), [calibration field classes](hardware/calibration-manifest.md) |

## Assurance and review

| Topic | Documents |
| --- | --- |
| Proof coverage and findings | [Machine-logic breakdown](assurance/machine-logic-breakdown.md), [Field bindings](assurance/field-bindings.md), [findings register](assurance/findings-register.md), [unassigned proof map](assurance/unassigned-proof-map.md) |
| Proof sources | [Reuse inventory](assurance/proof-reuse.md), [subject records](assurance/proof-reuse/), [source bindings](implementation/reuse-source-bindings.md), [where each proof applies](assurance/proof-reuse-bearing.md) |
| Model and RTL correspondence | [Canonical machine term](assurance/canonical-machine-term.md), [differential corpus](assurance/differential-corpus.md), [vector bit-count qualification](assurance/vector-bitcount.md), [RTL co-simulation harness](assurance/rtl-cosimulation-harness.md), [RTL correspondence boundary](assurance/rtl-correspondence-boundary.md) |
| Sail/Rocq support qualification | [Emission compatibility](assurance/sail-rocq-emission.md), [memory and tag bindings](assurance/sail-memory-bindings.md), [native declaration inventory](assurance/sail-support-inventory.md) |
| Resident read qualification | [Bounded reservation reference and proof evidence](assurance/resident-read-qualification.md) |
| Security models and qualification | [Revocation](assurance/revocation-qualification.md), [witness policy](assurance/witness-policy-qualification.md), [session binding](assurance/session-binding-qualification.md), [security policy](assurance/security-policy-model.md), [hardening obligations](assurance/hardening-opening-obligations.md) |
| Cryptographic premises | [Post-quantum reference](assurance/pq-reference-contract.md), [probing model](assurance/probing-model-contract.md), [AES-GCM dossier](assurance/aes-gcm-premise-dossier.md) |
| Formats | [Wire-format inventory](assurance/wire-format-inventory.md) |
| Proof tools | [Qualification contract](assurance/proof-qualification-contract.md), [executed comparison](assurance/proof-tooling-qualification.md), [CIC checker qualification](assurance/cic-checker-qualification.md), [bounded foundation route](assurance/cic-checker-qualification.md#bounded-foundation-execution-route), [CIC literature starting points](assurance/proof-reuse/languages.md#bounded-cic-starting-points), [C-refinement foundation qualification](assurance/c-refinement-foundation-qualification.md), [C-semantics bridge statement](assurance/c-semantics-bridge.md), [machine-logic dependency trial](assurance/machine-logic-dependency-trial.md), [kernel checker's resolver-roots anomaly](assurance/checker-resolver-anomaly.md) |

## Implementation and qualification

| Topic | Documents |
| --- | --- |
| Scalar compiler | [Assembly comparison](implementation/comparisons/compiler-assembly.md), [Resident backend distribution screening](implementation/comparisons/resident-backend-distribution.md), [component comparison](implementation/contracts/compiler-component.md), [purecap ABI](implementation/contracts/purecap-abi.md), [prerequisite qualification](implementation/contracts/compiler-prerequisites.md), [kind handoff](implementation/contracts/compiler-kind-handoff.md), [source values](implementation/contracts/compiler-source-values.md), [preserved-kind interface](implementation/contracts/compiler-kind-interface.md), [constant floor-division reference](implementation/contracts/constant-floor-division.md) |
| Application execution | [Elastic domain](implementation/contracts/elastic-domain.md), [isolated desktop composition](implementation/isolated-desktop-composition.md), [pool and heap reference](implementation/elastic-pool-reference.md), [application host](implementation/contracts/application-host.md), [Wasm execution](implementation/contracts/wasm-execution.md), [web application pilot](implementation/contracts/web-application-profile.md), [userspace porting](implementation/userspace-porting.md), [library callbacks and runtime teardown](implementation/contracts/runtime-boundary-hardening.md) |
| Workflow and compatibility | [Workflow profiles and hibernation](implementation/workflow-profiles.md), [finite workflow model](implementation/contracts/workflow-formal.md), [editor-driven native test cycle](implementation/contracts/compatibility.md) |
| Upstream contributions and adoption | [PR status and candidates](implementation/upstream-prs.md), [review of merged upstream changes](implementation/upstream-merged-review.md), [selected adoptions and acceptance criteria](implementation/upstream-adoption.md) |
| Compute and graphics compatibility | [Compute contract](implementation/compute-compatibility.md), [graphics frontend assessment](implementation/compute-compatibility.md#graphics-api-surface), [feature map](implementation/compute-feature-map.md), [semantic contract](implementation/contracts/compute-semantic.md), [upstream review](implementation/compute-upstream-review.md), [matrix margin](implementation/contracts/matrix-margin.md) |
| Services, storage and packages | [Backup and migration](implementation/contracts/backup-migration.md), [Service authoring](implementation/contracts/service-authoring.md), [object transactor](implementation/contracts/object-transactor.md), [storage recovery](implementation/storage-recovery-policy.md), [resident object reads](implementation/contracts/resident-object-reads.md), [storage index comparison](implementation/comparisons/storage-index.md), [package-layer comparison](implementation/comparisons/package-layer.md), [attested TLS](implementation/attested-tls-protocol.md) |
| Boot and composition | [Roster and boot recipe](implementation/contracts/boot-roster.md), [fixed native packages and proof reuse](implementation/contracts/fixed-packages.md), [production admission prerequisites](implementation/contracts/production-admission.md), [boot handoff](implementation/contracts/boot-handoff.md), [supervisor context slots](implementation/contracts/supervisor-context.md), [generated supervisor manifest](../components/supervisor/README.md#generated-manifest-target), [kernel instance](../kernel/README.md), [roster measurements](implementation/contracts/roster-measurement.md), [schedule record](implementation/contracts/schedule-record.md), [device registers](implementation/contracts/device-registers.md) |
| Phase-service comparison | [Store-buffer comparison](implementation/comparisons/store-buffer.md), [executable prerequisites](implementation/phase-service/prerequisite-contract.md), [boundary admission](implementation/phase-service/boundary-contract.md), [stalled transitions](implementation/phase-service/stall-contract.md), [mode transitions](implementation/phase-service/mode-contract.md) |
| Replay and entropy | [Replay record](implementation/contracts/replay-record.md), [host replay envelope](implementation/contracts/host-replay-envelope.md), [entropy observer](implementation/contracts/entropy-observer.md), [development entropy replay](implementation/contracts/development-entropy-replay.md) |
| Qualification and generation | [Product gate](implementation/contracts/product-gate.md), [Fiat-Crypto emission](implementation/fiat-crypto-emission.md) |

### Static-memory research

| Topic | Documents |
| --- | --- |
| Research and artifacts | [Research agenda](background/static-memory-research.md), [artifact inventory](implementation/static-memory/artifact.md), [literature adoption](implementation/static-memory/literature.md) |
| Experiments | [Replay guide](implementation/static-memory/experiments.md), [baseline](implementation/static-memory/baseline.md), [capacity corpus](implementation/static-memory/corpus.md), [compiled census](implementation/static-memory/census.md) |
| Mechanized results | [Laminar placement](implementation/static-memory/baseline.md#mechanized-statement), [service equivalence](implementation/static-memory/transformations.md#mechanized-equivalence) |
| Planning interfaces | [Placement search](implementation/placement-search.md), [portable memory planner](implementation/portable-memory-planner.md) |

## Performance

| Topic | Documents |
| --- | --- |
| System estimates | [Performance estimates](performance/performance-estimates.md) |
| Data movement | [Intermediate placement and fusion in video and inference](performance/intermediate-placement.md) |
| Inference | [Demand record](performance/inference-demand.md) and [measurement artifacts](performance/inference-demand/), [ternary static demand](performance/ternary-static-demand.md), [prompt-processing term](performance/prompt-processing-term.md), [PQ2_0, PTQ1_0 and BITCOS assessment](performance/quantization-assessment.md), [Bonsai 2 and Swift assessment](performance/bonsai2-assessment.md), [Muse Spark Open assessment](performance/muse-spark-open-assessment.md) |
| Clustering and codebook training | [e-means and SuperEMeans research assessment and consumer selection](performance/e-means-assessment.md) |
| Ensemble traffic | [Sharding traffic](performance/ensemble-sharding-traffic.md) and [derived artifacts](performance/ensemble-sharding-traffic/) |
| Self-hosting | [Toolchain residency](performance/toolchain-residency.md) and [measurement artifacts](performance/toolchain-residency/) |

## Background and design assessment

- [Inspirations and prior art](background/inspirations.md)
- [Architectural alternatives](background/architectural-alternatives.md), including the [desktop elastic-domain decision](background/architectural-alternatives.md#a-general-purpose-desktop-on-a-static-machine-an-elastic-domain-inside-a-fixed-envelope-adopted-for-the-laptop)
- [Critique](background/critique.md)
- [Mathematical open problems and recent results](background/open-math-conjectures.md)

## Working on the repository

- [Working rules](../AGENTS.md)
- [Tool guide](../tools/README.md)
- [Portable proof assistance](assurance/proof-assistance.md)
- [Portable Sail assistance](assurance/sail-assistance.md)
