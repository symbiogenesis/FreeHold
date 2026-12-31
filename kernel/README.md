# Kernel instance

GC-free C implements one isolated kernel instance. Its interfaces follow the
[service-authoring contract](../docs/implementation/contracts/service-authoring.md#2-single-kernel-instance)
and [scalar ABI](../docs/implementation/contracts/purecap-abi.md). Gallina specifies
[context switching](../proofs/PartitionContext.v), the [cyclic executive](../proofs/CyclicExecutive.v)
and the [kernel instance](../proofs/KernelInstance.v). [Remaining work](../PLAN.md#m4--kernel)

The [two-partition campaign](#finite-compiled-target) runs the RoT release and SLH
verifier on the host and the firmware handoff and kernel on Sail. The
[corpus member](../corpus/kernel-instance.s) replays the released bytes and handoff
record. [Scalar restart evidence](../docs/implementation/completion-log.md#m44b-i-bind-scalar-restart-and-service-effects)

## Executive clock horizon

The [clock repair contract](../docs/implementation/contracts/executive-clock-repair.md)
defines checked release, advancement and target-deadline operations. Zero and
`UINT64_MAX` are valid instants. An unrepresentable phase, frame product or
deadline refuses without changing the output or cursor; the target assembly
checks success before programming the timer or dispatching a successor.

`python tools/run.py test --only test_kernel_clock` includes the native C
ASan/UBSan controls on the guest and the host assembly-adapter controls. Its
executable mutants distinguish compiled defects from compilation failures.
M4.4a's original target and corpus captures identify pre-repair source bytes.
The [Q46b clock replay](../docs/implementation/retained-evidence/q46b-qualified-target-20261204/manifest.json),
SHA256 `5cce11cddbe869b6b693d0e2b07115446e3b41917c26f7f7da7b0bafb41d3984`,
uses the sealed Q39 compiler and source-bound Sail simulator. The
[replay driver](../docs/implementation/retained-evidence/q46b-kernel-clock-target-20261126/driver.py.txt),
SHA256 `07fa75122827e14fede7043975009fcff6573e4d525412d6f8e1dee743f617ed`,
covers both standalone arithmetic and the signed two-slot kernel. The
epoch-overflow control returned HTIF 22 before any `mtimecmp` write or
partition entry. The unguarded mutant reached both. The report keeps
`qualified_producer` and `production_admission` false pending
[hosted acceptance](../PLAN.md#q-assessment-actions).

## What each file owns

| File | What it implements | What holds it on the host |
| --- | --- | --- |
| [include/vos_kernel.h](include/vos_kernel.h) | The records: slot, frame, executive cursor, CSR roster, machine, context, completion, extent, partition and initialization records, and their build-time capacities | The Gallina records `Slot`, `Frame`, `Machine`, `Context`, `Completion` and `Extent` it mirrors |
| [include/vos_platform.h](include/vos_platform.h) | Saved-register representation for both builds. Target builds use pointer-typed slots and the host model uses a value/tag pair | The [merged integer/capability register file](../proofs/PartitionContext.v) uses `Word * bool` |
| [src/executive.c](src/executive.c) | The table-driven cyclic executive for one table with one tenant per slot: the time-to-slot map, the consumer's structural table checks, and the cursor that releases each table entry at its table instant | Generated `kx` lines for `slot_index_at`, `disjoint`, `pairwise_disjoint`, `total_width` and the in-frame conjunct of `slot_fits`; the release instants are the harness's own expectation from R-11-014a and R-11-014d, since CyclicExecutive.v defines none |
| [src/elastic_table.c](src/elastic_table.c) | Validates discretionary tenant permutations and installs a staged table and rung together at the major-frame boundary | The elastic executive host cases and [three-slot purecap replay](test/elastic_table_target.c) |
| [src/context.c](src/context.c) | The image a switch installs and the image a same-label rotation installs; the pending arms; semantic completion; in the host model only, the revocation filter and the sanitized-image dispatch check | Generated `kc`, `kr` and `kq` lines for `canonical_post`, `Switch`, `Rotation`, `pending_written`, `SemanticCompletion`, `filtered` and `ImageIsSanitized` |
| [src/partition.c](src/partition.c) | Partition root handling over the consumer's initialization record: the refusals the ABI's section 7 names, extent containment, one partition per tenant, and the readability of the declared extents | Generated `ke` lines for `within`, `extent_eqb`, `separated`, `compatible` and `ExtentsAreReadable`; the section 7 refusals, containment and the one-partition-per-tenant refusal only by fixed controls |
| [include/vos_handoff.h](include/vos_handoff.h) and [src/handoff.c](src/handoff.c) | Bounded field-by-field readers for the `c11` record and `c12` initialization bytes, using [vos_boot.h](../firmware/include/vos_boot.h)'s layout constants; save-area declarations are retained beside the consumer record | [test/handoff.c](test/handoff.c)'s fixed controls, including the actual assembled firmware fixture's empty schedule refusal |
| [test/host_vectors.c](test/host_vectors.c) | The host-model differential over [KernelVectors.v](../tools/quickchick/KernelVectors.v)'s `kx`, `kc`, `kr`, `kq` and `ke` families, the release expectations, and the fixed consumer refusal controls, each counted apart | n/a |
| [test/target_selfcheck.c](test/target_selfcheck.c) | One translation unit for the contained compiler's program loop | n/a |
| [vos/kernel_restore.py](../tools/vos/kernel_restore.py) | Scalar final restore emission and generated target controls, with distinct setup, restore and dispatch extents | [test_kernel_restore.py](../tools/tests/test_kernel_restore.py) checks assembler acceptance, missing observations, exact write multiplicity and stale build refusal; `kernel restore` checks actual emulator traces and in-program HTIF controls |
| [include/vos_target.h](include/vos_target.h), [src/target.c](src/target.c), [test/target_unit.c](test/target_unit.c) and [vos/kernel_target.py](../tools/vos/kernel_target.py) | The exact scalar composition, actual byte readers and C switch/executive joined to assembly entry and final restore | `kernel target` runs the signed composition and executable defects on Sail |

`kernel check` runs host-model and trace-reader differentials. `kernel mutants`
classifies detections by the failed Gallina vector, consumer control or release
expectation. [Tool guide](../tools/README.md)

On Linux, `python3 tools/run.py test --only kernelhandoff` compiles the separate
handoff controls with warnings as errors, AddressSanitizer and UndefinedBehaviorSanitizer.
Ubuntu Host CI runs that test; its Windows counterpart skips the native C case.
It covers valid minimal and full-capacity descriptors, every truncated prefix,
overlong spans, malformed headers, oversized counts and narrowed integers,
non-Boolean flags, invalid extents, missing save areas and unknown tenants.
Every refusal leaves the destination unchanged. The boot reader preserves all
measurement fields and refuses nonzero reserved bytes; reading a record supplies
no authentication or fresh entropy verdict. Both readers require a stable readable
span whose actual bounds the caller has established. The target entry adapter
supplies these spans after checking the read-only handoff capabilities.

## Choices this code takes that the statements do not

- **CSR roster.** Composition supplies each partition-nameable CSR and its restore disposition. The complete bank required by R-07-015 remains open (`KernelInstance.v`, gap b).
- **Static pending bits.** The host model applies the composition mask to the successor's bits. `PartitionContext.v` leaves `pending_partition` unconstrained.
- **Table checks.** The consumer refuses zero-width slots and entries out of time order. `SwitchesInTableOrder` reads list order, which must match the executive's time order.
- **Tenant layout.** Each tenant has one partition and one text extent. The instance rejects same-label groups (R-07-037b) and elastic domains (R-07-037e).
- **The capacities are build constants.** `VOS_MAX_SLOTS`, `VOS_MAX_PARTITIONS`, `VOS_MAX_CSRS` and `VOS_MAX_WINDOWS` size the records, and a build supplies each for its composition; a record needing more is refused. No register entry bounds any of them. The header's defaults serve the host model and the smoke: 64 slots cover R-11-021's reference top rung of 32 tenants with R-11-022a's second focus slot and a reserved band of up to 31 slots, whose size R-11-020 does not state; the roster and window defaults answer to no entry at all (KernelInstance.v gaps b and f).
- **Stale images.** The host model checks the barrier-sanitizes condition (`KernelInstance.v`, gap a). The target publishes the bit, clears the resident source and observes the filtered load before checking semantic completion. Failed completion terminates through HTIF. General recovery remains open.

## What is not here, and who supplies it

- **The general restore and dispatch sequence.** The scalar emitter below owns register placement, MEPCC installation, `fence.t` and `mret` for the C-class subset with no nameable CSR. General CSR writes, V/M `vmclear` and pending-state installation remain owed. The target adapter checks the compiled C layout before using its merged-register prefix and writes the separate MEPCC transfer slot explicitly.
- **General trap entry and restart.** The two-partition campaign observes timer boundaries and dispatches each initial context once. The scalar effects and lifecycle campaigns below cover crash-only teardown and fresh entry for their declared holders. Saving and resuming arbitrary outgoing state and integrating the protected switcher frames into the full roster remain open. [Purecap call and return contract](../docs/implementation/contracts/purecap-abi.md#4-calls-and-returns)
- **Group and elastic execution.** The scalar target composes single-partition tenants. [The host executive](src/elastic_exec.c) implements group rotation and elastic dispatch and models the cross-application `vmclear` and CSR restore effects. M4.4b-ii-b owns the installed dispatch, purecap lowering and target restore controls. [Kernel milestones](../PLAN.md#m4--kernel)
- **Authenticated boot of the full roster.** The two-partition runner validates the firmware handoff's tags, sealing, bounds, cursor and permissions before C access. Its release runs on the host. M3.5b separately executes the finite measured boot chain on Sail and ends at a kernel-entry fixture. M7.1 joins the measured boot chain with the real roster. [Target boot chain](../docs/implementation/contracts/boot-handoff.md#9-the-target-chain) · [Full emulated-system milestone](../PLAN.md#m7--full-emulated-system)

## Closing an elastic member

The [host executive](src/elastic_exec.c) assigns a fresh domain-local
activation number on initial placement of a live member and each dormant
launch. A scheduling leave and rejoin keep the number. A close in the
[session request cell](include/vos_elastic_exec.h) must carry the original
number and member. The kernel consumes a stale request without changing
the current dispatch or accounting. Exhaustion prevents another launch.

The [host controls](test/test_elastic_exec.c) model the session manager's
authorized cell and the kernel acting at a serialized boundary. The
[installed path](../docs/implementation/contracts/application-host.md#closing-a-particular-activation)
still needs authenticated delivery of the issued identity, session isolation
across resets, and retirement of actual memory and grants.

## Bounded scalar effects and fault restart

[include/vos_effects.h](include/vos_effects.h) and
[src/effects.c](src/effects.c) bind serialized grant snapshots, acknowledged
runnable-state installation, sticky notification hints, one synchronous copy
invocation, bounded private-frame storage and ownership-closed retirement.
`poll_hint` records the notification protocol only; it never blocks a partition,
changes its runnable status or creates a blocked queue. The caller returns a quiet
poll to its admitted synchronous yield site.

The authenticated composition supplies disjoint private spans, capability slots,
root capabilities and exact revocation masks. `vos_kernel_own` binds the actual
external service storage, including up to the copy service's 524288-byte composed
region, and retirement clears every declared byte and capability slot. These
bounds and ownership declarations require actual target producer validation;
passing a C pointer is not that evidence. Manifest authority edges close the
victim set even when the current grant table happens to be empty. Active copy
work, loans, devices, epoch exhaustion and an open holder set refuse teardown.

Old allocation masks remain set. Completed teardown marks the victim as needing
replacement, and every start refuses until `vos_kernel_replenish` installs a
composition-supplied fresh allocation at the current epoch. Replacement masks
must be disjoint from all retired bits and every still-current allocation. Only
then does the snapshot make those unit IDs grantable again, so a restarted storage
service receives the new crypto authority instead of silently losing its manifest
edge or receiving the retired root. Pool exhaustion refuses. The target producer
must validate actual replacement roots against those fresh masks; this C API does
not mint authority, clear the bitmap or establish an unobserved sweep.

The direct typed C path uses one-use hardware observation tickets. Assembly
preflights retirement, publishes the actual bitmap, reads it back and acknowledges
the same mask and epoch; C consumes the ticket. A missing publication or resident
scrub leaves retirement pending and prevents a new start. Hardware clock samples
carry the current epoch and delay, reject backwards or replayed time, and are
consumed once. The host callback table implements the same boundaries using
volatile accesses; `VOS_EFFECTS_TYPED` omits that host-only table because the
contained scalar backend rejects volatile operations and a global function table.
The direct C functions remain identical in both builds. Every loop has a fixed
composition bound. A successful start means the exact current grant slots and
runnable state are installed; observing the service's actual first entry remains
the composition runner's duty.

[vos/kernel_effects.py](../tools/vos/kernel_effects.py) owns reusable trusted
assembly adapters for actual bitmap publication and bounded clock polling. Its
trap saver exchanges the outgoing `c31` through MTDC, saves all 32 merged values
and tags, recovers that original `c31`, reinstalls MTDC and saves the interrupted
MEPCC. The architectural trap-live guard owns the temporary exchange's nested
fault exclusion. The following scrub retains only the new private trap root.
This is crash-only handling: it destroys the abandoned image and never resumes
an outgoing PCC or partially completed store.

`python tools/run.py kernel effects --simulator PATH --build-receipt FILE`
runs a reset-root C-class experiment with actual capability faults, two dirty
256-byte private frames, actual bitmap publication, complete data/tag cleanup,
and fresh-entry restart. Trace observations decide exact save multiplicity,
values and tags, saved MEPCC, restored MTDC, all-register scrub and the fresh
image. Missing, tagless and corrupted bootstrap saves and a missing scrub retain
HTIF success but fail their trace obligations; stale saved/frame slots fail the
in-program zeroization check. Every campaign binds its sources, model build,
simulator and traces, and begins with an incomplete receipt.

The native [effect controls](test/effects.c) exercise real host storage and the
host callback adapter, including the whole external copy-size span, with the
hardware observations declared as mocked. The contained compiler builds and runs
[test/effects_target_unit.c](test/effects_target_unit.c)'s actual C transition
controls on Sail, with three declared units and local bitmap/clock objects. This
component does not supply authenticated hardware roots. The assembly experiment
does not execute an exported sentry switcher or a full supervisor/copy boot.
`python tools/run.py kernel protected` takes the accepted contained compiler,
its configuration, its `run_timer.py` runner, the simulator and current model-build
receipt. It runs the actual unmodified depth-two compiler producer, its selected
timer cuts and executable refusal/retention controls in native lane directories.
No contained implementation source or generated compiler output is incorporated
into this tree. The public observer independently requires both real private
frames to be running at the innermost cut, observes three tagged return holders,
and checks the old full words disappear from registers, specials and memory when
the actual activation stacks/private storage are cleared before fresh entry.

That campaign uses the producer's fixed `main`/`service`/`leaf` fixture, two
256-byte protected frames and three 128-byte stacks. It checks real comparator
cuts through each selected phase, clear and cleanup population and old/pop-phase
refusals. It is not an arbitrary-roster producer, a proof of all authority ancestry
or physical WCET: the declared release delay uses an explicit one-instruction
clock profile. The [scalar integration checkpoint](../docs/implementation/contracts/boot-roster.md#2a-scalar-integration-and-producer-joins)
joins the supervisor, lifecycle consumer and copy service with zero protected-call
depth and no external loans. It does not join this depth-two fixture to storage or
establish the full protected-call ABI. The finite C frame reserve/pop helpers
retain the same limit.

## Finite compiled target

`python tools/run.py kernel target --ccomp PATH --ccomp-arg=ARG --simulator PATH
--build-receipt FILE --out DIR` compiles [test/target_unit.c](test/target_unit.c),
signs its exact composed payload, consumes the actual RoT release bytes and runs
the firmware handoff and kernel on Sail. Compiler configuration and runtime inputs,
source closures, simulator/build receipt, host release compiler/binary, released
payload, record, measurement registers and traces are bound before and after the
campaign. An output lock and incomplete/failed status prevent stale success reuse.

`kernel_target.py` composes two partitions, two slots and three shared windows,
with no reachable partition CSR or pending state. Entry checks the firmware's
kernel-data, timer, partition-execute and bitmap-word roots, stack, PCC, MTCC and
MTDC. It requires the exact generated descriptor before invoking the C reader.
Each successor PCC lacks access-system-registers. Its image contains a tagged,
partition-bounded `c3` and a nonzero untagged `c7`, and excludes timer and kernel roots.

The campaign retires a saved `c4` and its sole temporary source, `c20`. They name
one eight-byte capability granule at a 64-byte aligned address. Publication ORs
the object's bit into the existing eight-byte bitmap word. The campaign clears
the source, loads the saved copy through the filter and checks its memory tag.
`vos_semantic_completion` uses those observations in addition to the epoch.

The witness covers these saved and resident copies on one hart. It assumes the
fixed trusted kernel uses its broader data root without recreating or regranting
retired authority. The trace checks one mint before publication and the absence
of any later tagged copy of the original representation or access to the object.
Arbitrary kernel code, TAL admission, general sweeps, loans, device proxies and
asynchronous invocations lie outside this campaign.

The reader captures the selected image before `vos_target_switch`, checks the C
output and validates each MEPCC/restore/fence/dispatch sequence. Two timer
interrupts drive the C cursor through one frame for the table-order check.
Fourteen executable controls cover missing/swapped/overbroad/wrong-permission roots,
a sealed execute root, stack/MTDC substitutions, changed descriptors, resident or
saved stale copies, epoch-only completion, a missing fence and a separately compiled
wrong C register copy. The last two retain HTIF success and must fail their specific
trace obligations; compilation failures receive no kill credit.

`--export corpus/kernel-instance.s` requires a passing campaign.
`--check corpus/kernel-instance.s` reruns it and requires byte-identical source.
The snapshot assembler reproduces every released byte and symbol, including
padding and the boot record. The snapshot contains compiled project C and authored
adapters. Compiler and runtime code and private keys stay outside it.
`model corpus` checks terminal HTIF. `kernel target` adds typed traces and
signed-release provenance.

## Scalar final restore

[vos/kernel_restore.py](../tools/vos/kernel_restore.py) emits final restore for a
C-class partition with an empty CSR roster. Sail denies scalar CSR access when
the successor PCC lacks access-system-registers. General CSR restoration, implicit
vector CSR writes, out-of-file capabilities and pending state remain open.
[CSR access check](../model/model/core/ext_regs.sail)

On entry, `c31` points to a stable, readable, kernel-owned 264-byte transfer
image. The first 256 bytes contain 32 capability slots, with slot zero null.
The last slot holds the successor MEPCC. The caller establishes successor
confinement, removes access-system-registers from PCC and meets the revocation,
timer and trap-state prerequisites. The standalone harness builds the image
directly with capability stores.

Setup reads the saved MEPCC through `c30` and installs it. The declared restore
extent then loads `c1` through `c31` once each, in order, keeping `c31` as the image
base until its own final load, and executes `fence.t`. The separate dispatch
extent contains `mret`; its `mstatus` write is observed there, outside the register
restore extent. The primitive preserves tags through capability loads, has no
ordinary call continuation, and never uses a restored register as scratch.
Architectural `x0` remains the null zero register and supplies no trace write.

`python tools/run.py kernel restore --simulator PATH --build-receipt FILE`
assembles and executes generated controls on the golden emulator. The required
successful model-build receipt binds the simulator's bytes and all current model
source bytes. The report retains that receipt's identity, source and profile
snapshots, each source/ELF/trace identity, declared extents, process return codes,
HTIF results and individual observations. A changed input during the campaign
refuses the aggregate result. The command compares the exported model-source and
simulator join; it does not revalidate the original build tree's other artifacts
or installed build tools.

Each positive control stores a different mixed tagged/untagged image, captures all
restored registers before using scratch, and compares the captured words and tags
with the saved image in-program. The trace reader independently compares the
actual input stores with the actual ordered restore writes, including the final
`c31`, and checks MEPCC installation and `mret`'s effects. Omitted `x17`, lost `c3`
tag, early image-base restoration and omitted `mret` controls must produce their
specific HTIF refusals. A duplicate register load and an omitted fence retain HTIF
success and must fail their trace obligations, so equal final values cannot
conceal those defects. These controls exercise the emitted primitive on the
target; they do not establish a kernel boot, schedule, static duration or semantic
revocation completion. The report covers the scalar restore primitive. The two-partition
campaign above supplies M4.4a's boot and dispatch evidence.

## Under the contained compiler

[test/target_selfcheck.c](test/target_selfcheck.c) and [test/target_handoff_selfcheck.c](test/target_handoff_selfcheck.c) compile through M1.2f's existing `run.py compiler-diff program` driver with the accepted contained compiler in its typed scalar mode. They run under that driver's harness and supply component feedback. The finite target command above compiles the full [test/target_unit.c](test/target_unit.c) and supplies the real handoff, timer and dispatch join. Two earlier typed scalar refusals shape the source and remain compiler-owner issues:

- **A pointer result that is null on one path and an address on another is refused.** A static function with an `if (...) { return 0; } return p;` shape fails at LTL with *use of undefined, overlapping or inconsistent location*, and comparing such a result with a live address fails at Clight with *comparison requires one retained source allocation or null*. `partition.c` therefore returns a partition index rather than an optional extent pointer.
- **A `void *` slot holding a stack object's capability is refused** with *missing or incompatible retained object origin*, although the source-value contract admits an object pointer through `void *` and back. `void *` is the one C type that can hold any saved capability, so the smoke names a typed slot through `VOS_TARGET_SLOT` and the kernel's own slot type stays `void *`.

The [elastic image verifier](src/elastic_exec.c#vos_elastic_verify_restore)
compares each saved register's exact value and validity tag on the host. Its
target branch requires `cseqx`, the model's full-capability equality operation,
not ordinary source pointer equality or cursor equality. The host controls
change each value and each tag separately with the complete receipt unchanged.
Neither the comparison nor the receipt observes an executed hardware restore.

The Q39 `qual-v2-1` compiler (SHA256
`72f7895dafb721732fbc31c8cd48fd0ac9d900dadc4f704405a5bd5d133cce7a`)
with `compcert.ini` SHA256
`e0efcb8f02d749b406ed243e21408307f2189af136ae562a48b0d2044581550f`,
[the profile](../model/config/verifiedos.json) SHA256
`7ff6f9dec6fbe0c164d52eea4862cc2cd29fd5d73fe59f498ca6011a1b6f88c2`
and the `{"target_hart":0}` composition rejected an isolated call with
`typed scalar refusal [Clight]: external call has no admitted implementation`.
The probe used `-fverifiedos-typed`, `-fverifiedos-profile`,
`-fverifiedos-composition` and `-S`:

```c
extern unsigned long cseqx(const void *, const void *);
int main(void) {
  long a = 1;
  long b = 2;
  if (cseqx(&a, &a) != 1) return 1;
  if (cseqx(&a, &b) != 0) return 2;
  return 0;
}
```

The full source, with `-fstruct-passing`, now reaches
`typed scalar refusal [Clight]: variadic/unprototyped/aggregate convention`
instead of accessing host-only capability fields. These are compilation
refusals, not target execution or qualified lowering. The typed compiler still
needs an admitted exact comparison and supported calling convention; the
hardware restore path must also observe the actual merged-register and CSR
state, including any non-null untagged values not expressible as scalar source
pointers. M4.4b-ii-b remains open.

## Private bounded copy loans

[copy_loan.c](src/copy_loan.c) and [the target helpers](../tools/vos/copy_loan.py)
guard one synchronous activation over a continuously live ring allocation. The
redeem helper checks an actual sealed eight-byte grant slot, derives its bit from
the real base and reads the current bitmap even for a resident handle. Only a
live slot may yield a local byte-only ring capability. Revoking that small slot
does not revoke the large ring's physical extent.

The cleanup helper validates the composition's complete stack, saved-image and
protected-frame capabilities, clears and reads back every granule, scrubs
registers and cancels obsolete MEPCC before closing the loan. Missing any holder
class leaves the C loan outstanding. These are private kernel helpers: the
existing grant-redeem boundary still owns the protected transfer, and each
borrower binary needs its complete no-capture and ownership argument.

`python tools/run.py kernel loan --ccomp PATH --compiler-config FILE --simulator
PATH --build-receipt FILE` compiles the guard and executes a fixed borrower.
The positive control includes a real interior-base spill; resident-revoked and
wrong-bounds slots refuse, and omitted stack/save/frame cleanup is detected.
The component does not create a public service entry or establish an arbitrary
borrower theorem. Output stays in the native lane and includes source, tool,
model, image and trace identities.

## Supervisor lifecycle boundary

[lifecycle.c](src/lifecycle.c) consumes the supervisor's generated scalar request
layout under the [context-slot contract](../docs/implementation/contracts/supervisor-context.md).
It decodes bytes without C struct overlays, validates the entire ordered start
batch before effects, consumes definitive malformed requests and preserves the
last watermark for zero, replay, gaps and sequence exhaustion. Initial bring-up
is one-use; later starts require completed retirement and fresh roots.

The entry points are kernel-private. Trusted assembly owns actual bitmap
publication/readback, architectural holder teardown, authentic fresh-root checks
and clock samples. A completion deadline is anchored after clearing and
replenishment. The consumer never spins during backoff. Start serialization stays
held until assembly publishes the acknowledgment fields and sequence, then calls
`published` before dispatch. Empty boundaries refresh the clock and snapshot
without claiming a new effect.

Dispatch must refuse a victim while retirement is pending or fresh roots are
still needed. An incomplete retirement can preserve the old runnable flags;
clearing a pending request or publishing a refusal does not authorize resumption.

`python tools/run.py test --only test_kernel_lifecycle` exercises the finite
native decision/refusal controls. [The typed unit](test/lifecycle_target_unit.c)
also lowers and runs on the accepted scalar target. Its local hardware
observations are component inputs, not evidence of a composed timer boundary or
ownership closure. M4.4b-i's [landed scalar join](../docs/implementation/completion-log.md#m44b-i-bind-scalar-restart-and-service-effects)
executes the non-ASR supervisor, lifecycle consumer and copy service together,
with normal restart, stale-grant refusal and incomplete-completion refusal.
Its declared holder set has no external loans and zero protected-call depth.
Authenticated boot, storage and the complete roster remain M7.1 obligations.

## Licensing

The C sources are original files under `Apache-2.0` and this document is under `CC-BY-4.0`, by the path map in [COPYRIGHT.md](../COPYRIGHT.md).
