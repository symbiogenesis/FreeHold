# Production admission prerequisite handoff

This is the prerequisite contract for M7.1c. The
[production admission foundations](../../../PLAN.md#production-admission-foundations)
assign the open work and entry evidence. M7.1c remains open until its executable
checker and real-roster joins pass.

## Existing boundary and missing decisions

[The boot contract](boot-roster.md#production-composition-input-and-projections)
owns the composition, projections and produced-image binding.
[The admission reference](../../../tools/admission/README.md) already joins those
identities and records an honest production refusal.
[AdmissionPath.v](../../../proofs/AdmissionPath.v) decides discharge metadata;
its carrier contains no instruction typing or proof term. Neither a supplied
derivation digest nor a successful reference comparison supplies that evidence.
The [language status](../../languages/typed-assembly-language.md#15-status)
records the missing type system, checker and soundness proof.

Before implementation expands, the M7.1 integrator records these owner decisions:

| Owner | Decision and handoff needed by M7.1c |
| --- | --- |
| M7.1a with M7.1d | Select a real post-bootstrap member eligible for checker admission and export its final installed objects, concrete layout, entry points, initializer, immutable tables and wiring from the same composition/build revision. Identify how that export corresponds to the harness image. Pre-admission firmware remains a boot/release-proof input under R-05-091, not the first admitted member. |
| M7.1c, with the R-18-018(b) TAL workstream | Identify the pinned executable `cheri-rv64` profile, its machine-term/decoder identities, complete rule table and checked metatheory; assign and price absent construction before opening it. The language prose and the demo metadata are insufficient inputs. |
| Each eligible admitted member's executable owner, joined by M7.1a | Assign its actual tier, emit the canonical typing derivation for those installed objects, and provide its fixed-artifact source-correspondence theorem, placement contract and required tier evidence. The member's producer owns missing derivation generation; M7.1c owns concrete-layout and package-local checking. Bootstrap/TCB members retain their release-proof route. |
| Q2c's `artifact-admission` foundation owner | [U-26](../../../PLAN.md#u-26) delivers the instrument decision, record type and one checked instance. The separately scoped producer and per-artifact correspondence records consume that decision and the installed artifact mapping. |
| M7.1c integrator | Bind the [offline CIC consumer](#offline-cic-consumer) to the correspondence, tier and linkage terms. Supply the trusted current-state adapter for authenticated verdict reuse. An unrelated successful proof-gate receipt cannot stand for that check or supply a prior-state root. |

The [unassigned proof map](../../assurance/unassigned-proof-map.md#8-mandatory-work-outside-the-priced-total)
keeps CHERI-TAL soundness and the correspondence producer outside the priced
total. This contract supplies neither an estimate nor authority to absorb them in
M7.1c's existing cell. M6.2b retains the deferred on-device CIC foundation and native
implementation; its qualification is not evidence that an offline consumer or a
TAL evaluator exists.

## Concrete producer and consumer handoff

The producer hands over the installed artifact and certificate described by
[the TAL certificate](../../languages/typed-assembly-language.md#81-the-certificate)
and [installed-artifact binding](../../languages/typed-assembly-language.md#9-binding-the-certificate-to-the-installed-artifact).
R-13-003's content-addressed capability image is the admission object. The current
boot/build join consumes a final ELF image. Its exact runtime bytes remain an
input; that join alone does not establish R-13-003's installed-object representation
or the export mapping. M7.1a/d identify that representation and byte-for-byte mapping
before M7.1c claims an image-bound production result.

The handoff identifies exact installed-object, source-closure, certificate,
profile and decoder bytes, together with the producing revisions and configuration.
Producer identities establish provenance only: the checker decides the artifact,
certificate and profile, as R-06-015b and TAL-071 require. A producer's success flag,
source theorem or instruction listing cannot replace the checker decoding the
installed executable extents and validating the transported local premises.

For CIC evidence the handoff also identifies the actual entry theorem, its
proposition, proof term and transitive environment. The consuming check establishes
that the proposition names this exact source closure and final installed artifact,
including the assembly, linking and image-construction connection R-05-023a and
R-05-026 require. Record the checked entry's native transitive assumptions, its
inhabited hypotheses and the applicable generation-declared resource limits.
An entry name, object hash or closed theorem about a different artifact is no
substitute. The [CIC qualification contract](../../assurance/cic-checker-qualification.md)
continues to own the deferred checker route and its serialization/resource proofs.

## Fixed artifacts and authenticated checking reuse

[The fixed-package contract](fixed-packages.md) is R-13-028's default construction
boundary. Its artifact identity hashes a canonical manifest containing the actual
output-object digests, source and interface/resource contract, and versions.
An input/build key, transport path or successful producer invocation cannot
identify or admit the output on its own.

The package-local correspondence theorem is over those exact bytes and the
contract's typed premises. The fresh composition evidence must connect it to the
concrete installed objects, actual capability wiring and generation checks under
R-05-026. The first placement path translates every package region by one common
base, preserving relative geometry; its theorem must cover the emitted code and
initializer at that placement. Independently movable regions require the
separately proved capability-relative ABI. The producer must not replace this
connection with a claim that arbitrary code is position independent. TAL-067 and
TAL-068 still bind and check the derivation at every concrete layout.

Every generation checks fresh modular linkage or instantiation evidence that
discharges those premises for its exact installed layout and wired capabilities.
The selected consumer must connect the reused package theorem to the final
generation's source-correspondence claim, including assembly, linking and image
construction. A package-local cache hit does not waive this check. Hash agreement,
TAL acceptance or a theorem about another placement cannot replace it.

For package-local CIC reuse, the trusted adapter obtains the prior checked-set
root from the current admitted generation, then authenticates the complete saved
set against it. The candidate package, composer, fetched receipt and successor
signature cannot choose that trust anchor. The reuse key includes the exact
artifact/proof/source/contract identities and spec/model/profile/decoder,
checker, committed CIC environment, transitive assumptions, tier, policy and
resource context. Equality is exact. A missing entry or changed member requires
the actual package checker; an unavailable checker refuses rather than inventing
a successful entry. Rehashing the objects remains mandatory even on a match.

The trusted checker/policy adapter supplies the current expected context for each
artifact. An untrusted request cannot select an older context to reuse a stale
verdict. The coordinator checks context agreement before and after invoking the
proof consumers. It rechecks the exact request bindings after the initial context
reads and again after the final context and prior-root reads. It checks each
member's binding before package reuse or checking and after any package checker
runs, before invoking the concrete TAL checker. It checks the complete request
again before fresh source-correspondence linkage and before the global generation
check. Focused host controls change a bound input at each of these checker
boundaries and verify that the next affected checker receives no call.

New successful package verdicts remain private candidates until fresh TAL,
wiring, handler-graph, placement/initialization, scheduling and global resource
checks all pass. Failure or interruption publishes no successor checked state.
The authenticated generation transaction commits its root with the other
generation roots; rollback and recovery apply to that root as well. A returned
candidate set is not independently admitted state. This state interface and its
native refinement are M7.1c/M6.10 joins. The
[slot adapter](../../../tools/vos/checked_state_tx.py#CheckedSlots) reopens
the selected host record and checks the saved set against it. The
[native handoff](object-transactor.md#checked-package-handoff) binds that
set to the signed object and base DAG. The checker, protected selection,
boot binding and durable device transaction still need installed producers.

M7.1c consumes these inputs through the language's existing
[profile admission](../../languages/typed-assembly-language.md#58-profiles-are-frozen-and-versioned-like-the-theory),
[checker algorithm](../../languages/typed-assembly-language.md#102-the-algorithm)
and [verdict contract](../../languages/typed-assembly-language.md#104-acceptance-and-rejection).
Its implementation proof is R-06-015d's equivalence to the actual pinned judgment;
the profile's safety theorem is separately TAL-082 through TAL-085. Compilation
and GC-free C refinement retain the checklist's admission-checker route and
[C-refinement foundation qualification](../../assurance/c-refinement-foundation-qualification.md).
Finite comparisons are useful implementation evidence and discharge neither proof.

## Complete retained M-mode export checkpoint

The retained firmware byte-export candidate is the complete normal `mmode-firmware` stage
from [the retained chain](../../../firmware/chain/target/manifest.json), owned by
M3.5 and selected through M7.1d's
[retained-product adapter](../../../tools/composer/README.md#retained-boot-producer-adapter).
This selection makes no smallest-member claim. The signed `kernel` population is
[the kernel-entry fixture](../../../firmware/chain/kernel_stage.s), so it cannot
replace a real member. The supervisor/copy component reports likewise do not
establish standalone installed objects for those members.

M7.1a/d's bounded export uses the existing historical staged-input validator and
[complete M-mode construction](../../../tools/vos/chain_mmode.py#mmode_image).
It includes the hand-lowered entry, the entire compiled stream and embedded
kernel-verification root, with no reachable-function pruning. The exporter
records the exact text and data extents, entry, zero-filled inter-extent gap,
slot-A tag and the stack span outside the signed payload. Reconstructing those
extents, gap and tag must equal the retained normal `mmode-a` signed payload
byte for byte, using its declared header boundary. The signed envelope remains
transport/authentication data rather than executable code. All emitted text,
including alignment bytes, remains in the executable population for the future
installed-artifact decoder; assembler sites are producer observations only.

This is an offline byte export, not R-13-003's admitted capability image.
[The existing main-die composer](../../../tools/vos/chain_mmode.py#compose_main)
loads the entire M-mode window as writable and executable. The export preserves
that actual harness permission observation and reports the installed-object
mapping as unresolved; it must not silently claim the split text/data permissions
are those of the loaded window. M7.1a/d must supply a real immutable-image and
initializer mapping, entry/wiring distribution and final-image connection for
the firmware boot/release-proof handoff. R-05-091 places M-mode firmware outside
the admitted set: completing that mapping cannot make it the first checker-admitted
member. M3.5 retains actual firmware integration and its Tier-0 proof; Q39 retains
compiler qualification. The [installed-authority disposition](fixed-packages.md#retained-boot-firmware-and-installed-authority)
separates loaded permissions from the actual reset and handoff authority.

`composer export-staged-mmode SOURCE --products CATALOG --output REPORT` replays
the existing historical candidate and product catalog, selecting only the
`mmode-firmware-artifact` slot's normal `mmode` unit. It publishes one canonical
JSON byte-bearing report under `out/` and changes no retained input. Its closed
root has `schema_version: 1`, `kind: historical-mmode-byte-export`, `member`,
`source`, `catalog`, `bindings`, `compiler_provenance_status`, `entry`, `regions`,
`payload`, `stack`, `harness_window`, `installed_mapping`,
`production_admission: false` and `final_target_acceptance: false`. References
use the existing `path`/`sha256` shape; bindings include construction helpers'
local Python import closure and their non-Python inputs. Region records carry
`kind`, `address`, `length`, `sha256` and `hex`, in text, zero-gap, initializer,
slot-tag order. Payload records its address, length and digest. Stack records
its address, length and external zeroing owner; harness window records actual
address, length and writable/executable booleans. The installed mapping is
`unresolved-rwx-window`. Addresses and lengths are nonnegative JSON integers;
hex strings encode exactly the recorded bytes, including the zero gap.
The exporter binds inputs before and after reconstruction and rechecks all
bindings and output containment/aliases at atomic publication.
It supplies no assigned tier, typing certificate, correspondence theorem,
checked-state root or successful admission flag. Missing profile/rules and
metatheory return to R-18-018(b); the concrete certificate returns to the member
producer. Q2c's `artifact-admission` workstream owns artifact-local
correspondence. M7.1c owns the CIC consumer and authenticated current-state
adapter decisions.
No one of those absences becomes an empty accepted object.

Acceptance for this export is the unchanged complete normal stage and exact
payload equality. Refusal controls cover a missing or substituted staged unit,
source or helper drift during reconstruction/publication, altered root, text,
initializer, zero gap or slot tag, a truncated or mismatched payload, a wrong
entry or extent, substituted loaded-window permissions, and an output aliasing
any consumed input, including a hardlink.
Every refusal preserves the previous output and historical bytes. A repeat export
of unchanged inputs is byte-identical. These finite host checks establish the
export only; decoded instruction coverage, concrete TAL/CIC checking, production
mapping and qualified target acceptance retain the preceding owners.

## First-case eligibility and consumer disposition

The first checker-admitted case must come from the post-bootstrap admitted set.
[R-05-091](../../requirements-register.md#512-no-ambient-state) explicitly puts the
pre-admission boot substrate and M-mode firmware outside that set, carrying the
no-ambient-state obligation as ordinary Tier-0 proof over statically planned
state. [The TCB boundary](../../spec.md#6-trusted-computing-base-exhaustive)
likewise excludes a checker-admitted TCB category (R-06-004, R-06-015c). This does
not remove firmware's binary-level release proofs, source correspondence or
universal capability restrictions. The complete retained export remains useful
for its boot and image-construction obligations; its byte availability does not
supply eligibility for install-path admission.

The [production input join](../../../tools/admission/README.md#production-input-join)
currently projects every runtime roster member, including boot/TCB members, into
its metadata request. [Its record constructor](../../../tools/vos/admission_production.py#make_record)
always emits a refused generation, and even a supplied derivation never becomes
a checked proof. That refusal is valid input-binding evidence; the projected
runtime census is not a definition of the checker-admitted set. The
[proof-route contract](#production-proof-route-record) separates these obligations
without changing the existing fixture/reference decisions or request schema.

The first runtime export request is `copy-service`. M7.1a/d own the standalone
installed-object and image join. The accepted M7.1e implementation supplies the
bounded [scalar comparison](../completion-log.md#m71e-realize-the-copy-based-service).
The [source inventory](../../../tools/composer/packages/copy-service.json) identifies
the existing core and target adapters, and its
[executable boundary](../../../components/copy-service/README.md#executable-boundary)
retains the caller-owned ring and authority obligations. The
[retained development exporter](../../../tools/composer/README.md#retained-copy-service-development-bytes)
reassembles the complete standalone compiler stream and both runtime adapters
without the caller or comparison harness. The
[qualified exporter](../../../tools/composer/README.md#qualified-copy-service-bytes)
supplies the complete code object and two placement replays. The
[signed development export](../../../tools/composer/README.md#exporting-the-installed-copy-service)
identifies its installed text, entry prefix, initializer, caller, switcher
and grants. It binds the captured calls and the current projected graph
and policy to the same payload. Production activation, root distribution
and target authority wiring remain prerequisites for selecting the first
accepted case. The
[scalar join](../../../tools/vos/scalar_join.py#source) embeds the compiled copy
stream, atomic/notification adapters and partition entry in a shared kernel and
supervisor image. The
[compiled unit](../../../components/copy-service/test/target_unit.c) also includes the target
comparison implementation. A symbol-delimited slice of that harness, the source
inventory alone or a successful component replay does not establish a standalone
member's complete installed executable population.

The qualified standalone recipe must cover its entire emitted population, with
an explicit disposition of comparison-only code and all required runtime
adapters. The fixed-package construction contract permits justified
producer-side dead elimination.
M7.1a/d connect that product's entire code/rodata and initializer extents, entry
set, immutable tables and initial capability wiring to the final installed image,
with its source closure and actual producer identity. The same artifact must
have a supported placement contract before a translated-layout claim is made.
The composition owner assigns the real assurance tier; the fixture tiers in
`AdmissionPath.v` supply no assignment. Missing output returns to these owners
before certificate generation or a production verdict is attempted.

The available consumers have the following concrete boundaries:

| Required input | Source reading and disposition | Next owner |
| --- | --- | --- |
| Executable TAL profile, decoder, rule table and metatheory | [The language status](../../languages/typed-assembly-language.md#15-status) leaves the type system, checker and soundness proof unbuilt. [The certificate carrier](../../../proofs/AdmissionPath.v#Cert) contains versions, an artifact binding and judgment/move/facet/site metadata; [the host decision](../../../tools/vos/admission.py#decide) checks that metadata. [The assembler](../../../tools/vos/dialect.py#encode) encodes selected mnemonic rows; [the excluded-mnemonic matcher](../../../tools/vos/decode.py#encoder_rows) does not decode installed bytes. None supplies TAL-045's independent decoder or the rule-table judgment. | R-18-018(b) owns construction and its estimate before M7.1c consumes it. |
| Concrete member certificate and source correspondence | The qualified standalone product supplies the copy-service code object and placement evidence. Its canonical TAL derivation and theorem connecting the installed member to its exact source closure remain open. | The copy-service executable owner supplies the derivation. [Q2c's artifact-admission workstream](../../../PLAN.md#production-admission-foundations) supplies the correspondence instrument and record. M7.1a/d supply the actual installed mapping. |
| Actual CIC consumer for package and fresh linkage terms | [The reuse coordinator](../../../tools/vos/package_admission.py#Checkers) receives package, layout, linkage, generation and current-context checks as caller callbacks. [The CIC corpus reader](../../../tools/vos/cic_corpus.py#Constant) records queried declaration metadata and is no proof-term consumer. | M7.1c owns the [offline execution and missing connections](#offline-cic-consumer). M6.2b retains full corpus qualification and native refinement. |
| Authenticated current-state reuse | [CurrentGeneration](../../../tools/vos/package_admission.py#CurrentGeneration) is a protocol for an externally supplied protected root. [Restoration](../../../tools/vos/package_admission.py#restore) verifies saved bytes against that supplied root; it does not obtain the root from an admitted generation or commit a successor transaction. The callbacks and root exercised in the host tests are fixtures. | M7.1c/M6.10 supply the trusted current-generation and authenticated transaction adapters. |

These readings return specific missing inputs. They do not commission the TAL
foundation, a new proof consumer or a permissive production checker under M7.1c's
existing integration estimate. The first-case selection stays open until an
eligible complete member and those consumers are available.

### Return rights in the copy export

The [context trial](../../../PLAN.md#production-admission-foundations) uses
the [qualified copy handoff](../../../tools/composer/README.md#current-copy-handoff)
and the two normal executions of its private caller. The offline admission
tools own the finite register and spill-slot interpretation and the focused
controls. Use the same object at both bases. Recover instructions from the
complete executable extent, check the producer's opcode sequence, account for
the guard separately and start at every exported entry. Determine the direct
edges and call targets from the bytes. Require the same relative control flow
and stack use at both placements.

For each invocation, track a single right to use its return link. A spill
moves the right from the link register to an aligned slot in the current
frame. A reload reverses the transfer. The source bits can survive either
move without conferring a second right. Require a saved link across nested
calls, an intact saved stack pointer, exact pointwise agreement on incoming
rights at each join and a restored frame and live register right on return.
Bound the direct call chain by the exported stack grant. Check the observed
tag, link bits, stack address and continuation at executed transfers against
the recovered instructions. Keep an unobserved route distinct from an
executed one.

Exercise a duplicate live right, unequal predecessors, an overwritten or
substituted slot, a changed direct edge, a lost tag and a wrong continuation.
Test coherent changes beneath the artifact identity check. Refuse missing
coverage and unsupported forms. This trial checks the return-link convention
under the direct stack addressing of this producer.
The [stack argument analysis](../../../tools/admission/README.md#copy-stack-arguments)
also follows frame-derived pointers through the actual direct calls,
assuming disjoint external authority. General pointer aliases,
all-path tag and memory semantics, erasure, the rest of the
[state judgment](../../languages/typed-assembly-language.md#85-attributes-transfer-and-joins)
and the slot-indexed decoder and soundness proofs remain with the executable
profile. The [independent decoder](../../../tools/admission/README.md#copy-block-certificates)
covers the canonical development words. No result of this trial admits a package.

### Payload flow through installed copy calls

Use the [signed development copy](../../../tools/composer/README.md#exporting-the-installed-copy-service)
and both translated bodies in the [return trial](#return-rights-in-the-copy-export).
The offline admission tools own this finite check of the
[state attributes](../../languages/typed-assembly-language.md#85-attributes-transfer-and-joins).
Decode the actual words. Start with the checked initializer, ABI and grants.
Run initialization, submission and take in order with the installed public
arguments. Treat the source byte as an arbitrary symbol. Track its identity
through staging and delivery. Check each effective address, width, alignment,
direction, initialization and capability spill against the live argument or
private stack. Check the return chain and the certificate's instruction and
stack limits. No symbol may select a branch, address, transfer, metadata
value or variable-latency operand. Refuse unsupported operations.

Match the public effects at the captured input and the standalone lower
placement's retained Sail instruction path. Require identical relative paths
at both standalone placements. Check the signed entry prefix and the three
captured outcomes during detached replay. Under coherent substitutions reject
an unauthorized access, an invalid reload, payload-dependent control or
addressing, lost or misdirected delivery and an exhausted budget. Exercise
the last slot, cursor wrap, a full ring and a duplicate live request on the
compiled body with separate generated inputs. Check the decoded ordering
fences around the header, publication and signal exchange against the
[atomic adapter](../../../components/copy-service/src/atomic_target.s).
Use the remaining public entries at both placements with synthetic grants.
Check partial through full batches, mixed refusal and success, the next
oversize count, arming with and without pending work, and the exact
ordered device accesses of the
[notification adapter](../../../components/copy-service/src/notification_target.s).
Refuse a weakened fence, a misdirected request load or result and a
wrong notification word. Keep these additional cases distinct from
the installed client. Other argument histories, interrupts,
concurrency, full architectural correspondence and production admission
retain their existing owners.

### Private loop counters

For the [copy cost trial](../../../tools/admission/README.md#copy-loop-and-frame-costs),
derive header visits from the compiled activation and both batch loops.
Check the private stack counter, its zero initialization, every incoming
edge, the unsigned test, the latch increment and the stable bound. Check
the batch argument guard before giving the saved count a numeric bound.
For the live request scan accept a conservative bound from the occupancy
helper's decoded result mask. Keep the staging length as an explicit
source obligation. The [stack analysis](../../../tools/admission/README.md#copy-stack-arguments)
supplies the disjoint external argument convention. Reject an overlapping
write through any frame alias, including during a call.

Require agreement at both translated placements and during detached
signed replay with the assembler disabled. Refuse a substituted trip
premise, guard bypass, altered comparison, clobber of a live counter
or bound and a missing or changed increment. The result bounds visits
under this private stack convention. It supplies no WCET, concurrency
or full-profile verdict.

### Copy arguments across branches

Extend the [payload trial](#payload-flow-through-installed-copy-calls) with
an offline analysis of every public entry. Follow direct calls, returns,
both outcomes of public tests and loops in the decoded words. Check the
argument type and direction of each external access. Distinguish the ring
header, metadata, payload, request array, result cells and device words.
Preserve each capability's origin across moves and private spills. Reject
scalar use of authority, forged or damaged reloads, external capability
stores and a live frame pointer escaping its activation. Retain only facts
justified on every incoming path before use.

Treat bytes loaded from payloads as secret throughout the analysis. Permit
their byte mask and staging and delivery stores. Refuse a secret branch,
address, public result or metadata write, including on paths absent from
the captured execution. Require the same relative coverage on both compiled
placements and check the signed prefix in detached replay without the
assembler. Exercise changed words under refreshed identities.

Assume the reviewed argument layouts, disjoint grants, initialized external
inputs, valid slot lengths and bounded staging from the
[cost check](#private-loop-counters). The caller supplies live extents
and tagged payload pointers in the request array. This trial covers uses
of authority on normal instruction edges. It leaves faults, concurrent
changes, exact object lifetimes, caller compliance and the full judgment
and soundness proof to the executable profile.

### Detached copy argument states

Carry [argument facts](#copy-arguments-across-branches) in the bounded
signed-installation certificate. The producer may iterate. The detached
argument reader must visit each reachable block once per export and direct
call context and check every edge, including back edges, against the supplied
target facts. Report the offending edge for an unsupported claim. Preserve
the register, stack, cost and payload checks and their separate assumptions.

Require exact agreement with producer replay while disabling argument joins,
assembly and certificate search. Refuse a missing, malformed or extra state,
a changed binding and a target retaining a fact lost on another incoming
path. Keep the complete certificate within the existing byte limit. This
trial concerns the argument component of
[TAL-051](../../languages/typed-assembly-language.md#85-attributes-transfer-and-joins).
The independent stack alias analysis and the full judgment remain separate.

### Detached stack argument states

M7.1p extends the offline [copy certificate](../../../tools/admission/README.md#signed-copy-certificate-replay)
with the independent [stack argument analysis](../../../tools/admission/README.md#copy-stack-arguments).
The producer may search for initialized bytes, known integers and frame aliases.
The detached reader must check each reachable block once per direct call
context, including private routines, and check every incoming edge against
the claimed entry state. Preserve the checked entry jump, direct return
rights, protected loop counters, frame lifetime and disjoint external grant
assumption. Keep argument origins separate.

Require the same relative records and coverage on both translated bodies.
Replay the signed installation within the existing certificate size limit
with assembly and both fixed-point searches disabled. Refuse a lost possible
stack alias, a fabricated initialized byte, a pointer into a released frame,
a write to a live parent counter, an unsupported back edge, stale bindings
and malformed or incomplete records. Keep production admission closed.

### Length bounds in the installed copy service

M7.1q checks the [staging premise](#private-loop-counters) on public paths
in the offline [argument analysis](#copy-arguments-across-branches).
Start with valid slot lengths, disjoint external objects and exclusive
access to the relevant slot while handling it. Require each store to a
slot length to preserve the ring's maximum. Check the unsigned submit
guard against all returns of the compiled limit helper. Follow its saved
length across calls and branches. At every reachable staging loop header
require the length register to be bounded, including on the back edge.

Check the helper itself against the [generated selector](../../../tools/vos/copy_service.py#configuration_header).
Require the declared limit for every operation number and zero for all other
inputs. Refuse an incorrect result even within the common bound, a changed
selector comparison, a wrong default and substitution of the caller's
saved operation slot. Keep the identity of that slot's original request
and complete submission semantics separate.

Run both translated bodies and the signed detached replay. Require the
same relative coverage and reject a larger helper result, a bypassed
comparison, a substituted or clobbered length and a write that breaks the
slot invariant. Keep arbitrary private entries, external grant compliance,
concurrent mutation and R-05-107 proof evidence outside this check.

### Request identity through the copy guards

M7.1r extends the [length check](#length-bounds-in-the-installed-copy-service)
to the arguments of each submission. Follow the request number, operation,
source, extent and length from the public registers or the current batch
element through the compiled spills, calls and control-flow joins. Check
the operation range, the unsigned extent comparison and the selector on
the original inputs. Require the checked length at staging and at the slot
length store, the original extent and source at staging and the original
request number at the slot write. Discard these identities when the batch
advances. Assume stable caller inputs and the existing disjointness contract.

Check both placements and the signed detached certificate. Change individual
fields to other initialized fields of the same width, bypass or reverse a
guard and change the stored request or length. Require refusal even where
the substituted value is public and in range. These checks concern the
arguments at the observed instruction sites on all normal control paths.
Slot selection, generation agreement and publication order need separate
evidence.

### Staging and delivery in the compiled copy loop

M7.1s checks the shared staging routine reached by submission, batch and
take. Use the [private counter checks](#private-loop-counters) and the
decoded direct calls. Require the unsigned source and destination checks
before the loop, a unit step, one byte load and one matching store at the
same index per iteration, and the correct success and refusal results.
For take, check the caller's destination and capacity at the call and
the slot length and request origins at the output stores.

Use both placements and signed detached replay. Refuse reversed tests,
changed results, a shifted index, a skipped or redirected byte transfer,
substituted capacity and public metadata from the wrong field. Keep the
assumptions about slot validity, stability and live external extents.
This check does not prove the caller selected the right slot or acted on
the routine's result. Production admission still needs the full judgment.

### Affine loop certificates at installation

Use one induction argument for the accessed bytes and the instruction
charge in [staging and delivery](#staging-and-delivery-in-the-compiled-copy-loop).
The untrusted producer supplies the existing block, loop and argument
records. The detached reader reconstructs the induction from the installed
words under the [concrete binding](#concrete-producer-and-consumer-handoff).
Apply the [TAL resource limits](../../languages/typed-assembly-language.md#103-the-complexity-contract)
independently of the trip count. No unrolling, search or new premise class
is needed.

* Check every entry, guard edge, exit and return to the header. Recover
  the public start `s`, positive step `d`, counter width and unsigned test
  `i < n`. Establish the same seed on every initial edge, one update on
  every back edge and a stable limit on each invocation. Account for
  truncation, extension, spills, aliases and call effects. A path that can
  bypass the guard or change the recurrence invalidates the inference.
* For a checked public limit `0 <= n <= N`, bound body executions by
  `B = ceil(max(0, N - s) / d)` and header visits by `B + 1`. Check that
  each operand fits its decoded width. Use checked arithmetic. Require
  `s + B*d` to fit the counter even at the last update. Check the visit
  count, address arithmetic, whole access widths and composed cost for
  overflow separately. Zero trips still charge one test and touch no bytes.
* For the [copy length check](#length-bounds-in-the-installed-copy-service),
  require the actual unit step from zero and the same index at both byte
  accesses. Each successful call touches exactly offsets `[0, n)` in both
  live extents. A refused call touches neither payload. Use the bound from
  all public call contexts to check the cost record and the index range.
  The [cost reader](../../../tools/admission/README.md#copy-loop-and-frame-costs)
  alone gives a conditional bound. Report the joined result only after
  checking the incoming length invariant and every transfer.

Compare the arithmetic with exhaustive small-width executions, including
zero trips, a step that crosses the limit, a wrapping last step and an
unrepresentable visit count. Check both placements and detached signed
replay with producer search disabled. Rebind test copies with a changed
comparison, increment, offset or visit count. Each must fail even when the
other consumer's bound still holds.

The production profile must infer every recognized structural form and
refuse a supplied premise for it under [TAL-062](../../languages/typed-assembly-language.md#87-declared-premises).
For a non-structural bound retain the [source Coq obligation](../../spec.md#r-05-107)
and its installed correspondence. The profile owner and U-28 must connect
the same loop rule to the typed max-path sum with qualified Sail costs
and timing isolation. The copy trial supplies no cycle bound, authority
proof or production admission verdict.

### The acquired take slot and its capacity guard

M7.1t connects the [delivery operands](#staging-and-delivery-in-the-compiled-copy-loop)
to the consumed cursor. Follow the single tail sample in the take adapter,
its spill, the capacity mask and slot stride. Require every slot address
on that path to use the same index. At the caller's admission branch
require an unsigned comparison of the selected slot length with the
original destination capacity. Only the successful edge may authorize
that capacity at the staging call. Keep the valid ring, stable slot and
disjoint grant premises. The producer and the concurrency proof own
membership and availability of that slot.

Require both compiled placements and signed detached replay. Refuse
substitution of the head for the tail, a smaller in-range mask, an
altered stride, a reversed comparison, a bypassed branch, a substituted
capacity and a changed short-circuit refusal. This check does not
establish the other lifecycle guards or the timing of publication.

### The live request window at submission

M7.1u extends the [submission checks](#request-identity-through-the-copy-guards)
in the offline copy checker. Start with a stable, well-formed ring and
the existing disjoint argument and frame assumptions. Use the acquired
producer and consumer cursors from each direct or batch submission.
Require the declared modular occupancy, the original generation check
and refusal of a full ring before the duplicate scan. Starting at the
consumer cursor, compare the original request number with just the live
request fields in order, wrapping at the declared capacity. The first
match must return failure without publication or a signal. Only exhaustion
may reach the producer slot, indexed by the original producer cursor.

Check both translated bodies and replay the signed certificate without
the assembler. Reject coherent changes to cursor selection, generation,
occupancy, scan order, request identity, refusal and the producer index.
Exercise the compiled calls across both slot and cursor wrap, including
reuse of a consumed request number. This check covers the selected
lowering under serialized access. Concurrency, ownership of the snapshot
and the complete lifecycle proof remain open.

### Publication and consumption at wrap

M7.1v checks the [fenced adapters](../../../components/copy-service/src/atomic_target.s)
and cursor helpers in the offline reader. Require the same view validation
and modular occupancy as the [live request window](#the-live-request-window-at-submission).
The private helpers may advance only the producer on a non-full view and
only the consumer on a nonempty view, by one modulo the declared span.
Require a successful snapshot result before the corresponding fenced
cursor publication. Refuse a changed guard, field, increment, wrap mask
or ordering boundary.

On both translated bodies and signed detached replay, exercise the public
entries with synthetic ring states at slot and cursor wrap. Vary every
declared lifecycle state, validation, reader presence and notification
arming. Compare the ordered effects with the
[service transitions](../../../components/copy-service/src/copy_service.c).
Check the original payload, request and length, exact cursor and signal
effects, and refusal without writes or payload access. Reject changed
state transitions and wrong outputs. Report these generated cases
separately from the signed execution. Keep the serialized access and
external grant assumptions. These cases leave arbitrary histories,
multicore ordering and full source correspondence open.

### Overlapping publication, consumption and sleep

M7.1w uses the [decoded copy instructions](#publication-and-consumption-at-wrap)
with separate private call frames and a shared ring. Exercise one producer
submission against one consumer take followed by arming and rechecking.
Start empty and full at slot and cursor wrap. In the full case reuse the
oldest request number with a different symbolic byte. Enumerate every
sequentially consistent order of the two cursor snapshots, conditional
cursor stores, armed-word exchange, arm and recheck accesses. Keep the
exchange indivisible. Only the two endpoints can change the shared state.
Replay one representative for orders with identical sequences on each
shared word. Check that each instruction accesses the expected word
and keep ordinary slot traffic within the acquired window. Count orders
and representatives separately.

Compare the actual shared operations and fences, slot ownership, results,
delivery and signal with an independent queue model. A producer seeing
the old full window must refuse. A consumer seeing an empty queue must
leave outputs untouched. A successful publication that remains queued
must prompt another visit through the recheck or a signal request.
Compare both initial armed values and check that a later drain returns
the original staged bytes in order, including after caller mutation.

Apply the comparison to both placements and the signed detached replay.
Refuse changes to ordering, wake decisions, publication and delivery.
Keep simulated schedules separate from the captured calls. Assume disjoint
frames, stable arguments during staging and the
[atomic interface](../../../components/copy-service/README.md#executable-boundary).
These bounded orders leave weak-memory correspondence, actual device
notification, installed scheduling and general progress open.

The [schedule comparison](../../../tools/vos/tal_copy_schedule.py#schedules)
reports `synthetic_sc_schedules` in the
[signed replay](../../../tools/admission/README.md#signed-copy-certificate-replay).
The `pending_at_sleep` count covers orders in which a producer signal
must carry the wake request past the consumer's empty recheck.

### Duplicate checks during delivery

M7.1y extends the [overlap comparison](#overlapping-publication-consumption-and-sleep)
to every partially occupied window starting at the last wire index.
Use a fresh identifier and the first and last queued identifiers at
each occupancy. Exercise every possible match in the largest non-full
window. Vary the initial armed bit. Enumerate all sequentially consistent
orders of the two cursor snapshots, conditional publication and exchange,
consumption, arm and recheck. Share replay only across orders preserving
the reads from each write and the order of conflicting operations.

Compare the compiled producer's actual scan with the window it acquired.
It may read the consumer's request field while delivery changes other
fields. Require that field to stay unchanged. A snapshot before release
must refuse reuse of the oldest identifier even when the scan finishes
after release. A snapshot after release must allow reuse. Refuse every
other live match at the first occurrence without reading the source or
writing outputs. Check delivery, the remaining ordered queue, signal and
sleep decision against the independent queue model.

Use both placements and the signed detached replay. Reject changed
instruction copies that read a lifecycle field during the scan, miss a
duplicate, change the consumed identifier or publish a wrong request.
Keep this finite check separate from the installed workload, general
progress and the multicore memory model.

The [overlap replay](../../../tools/vos/tal_copy_schedule.py#partial_windows)
reports `synthetic_partial_windows` alongside the
[signed copy certificate](../../../tools/admission/README.md#signed-copy-certificate-replay).
It counts all feasible orders and the representatives run on the
interpreter separately. For two live requests the
[reduction control](../../../tools/tests/test_tal_copy_schedule.py#_reduction)
also runs every ungrouped order with the arm initially clear and
compares the complete shared memory, queue, wake decisions and
multiplicities.

### Restart after partial publication

M7.1x uses the same instruction reader on the
[interrupted producer](../../../components/copy-service/README.md#interrupted-publication).
Cut after each externally visible producer memory instruction including
the atomic exchange, and before the first one. At slot and cursor wrap
check visibility on each side of the producer cursor store. When visible,
test both draining once and leaving the request outstanding.

After quiescence, refuse a zero generation without changes. Install a
new generation, refuse the stale one before payload access and reuse
the identifier with a shorter fresh payload. Require a single delivery,
the untouched destination suffix, correct arming and signal effects and
no old delivery. Check both placements and the signed detached replay.
Use changed instruction copies to test the reader. This trial supplies
the cut, quiescence and new generation. Its synthetic grants extend
the source to two bytes and the destination to three within the
existing spacing. Actual fault handling, physical
erasure and holder retirement remain with the installed lifecycle.

The [restart comparison](../../../tools/vos/tal_copy_schedule.py#restarts)
reports `synthetic_restart_cuts` separately. The
[focused controls](../../../tools/tests/test_tal_copy_schedule.py)
cover cursor zero and both wrap boundaries.

### Restart during a copy take

M7.1z follows [the interrupted submission](#restart-after-partial-publication)
through the consumer. Start with its complete published two-byte request.
Fork before the first external access and after each external memory
instruction of the decoded take. Use cursor zero and both wrap boundaries.
Check the ordered prefix of slot reads, acceptance, reader acquisition,
output bytes, length and request, reader release, terminal state,
reclamation and tail publication. A partial output can survive a cut.
Distinguish that prefix from a completed take. While the tail still
includes the request, a producer must refuse the same identifier without
touching its source or publishing. After release the queue must be empty.

At each cut supply quiescence and segregate the old consumer outputs.
Require separate new grants for the destination and both metadata
fields. After resetting the ring, refuse the stale generation, reuse the
identifier with a shorter payload and deliver only that new byte once.
Check the untouched suffix, the old output prefix and both metadata
values through recovery. Reject an overlap with any retired output,
including an overlap confined to a guard byte.

Run both translated bodies and the signed detached replay. Change the
consumer's reader stores, byte transfer, metadata, terminal transition
and release in separate test copies. Require each change to stop the
check. This trial supplies separate output storage and stops the old
thread. It checks the service's private reply buffer. The
[client outcome](supervisor-context.md#copy-service-recovery-across-publication),
fault delivery, revocation, erasure and release times still require the
installed system.

The [replay](../../../tools/vos/tal_copy_schedule.py#restarts) shares one
complete submission between the producer and consumer checks. Inspect
`synthetic_take_cuts` for the distribution from the queued request to
release. A partial reply starts with the first destination store. It
becomes complete when both the length and request number have also
arrived. The [controls](../../../tools/tests/test_tal_copy_schedule.py#_reply_grants)
check all pairings of fresh and retired output grants.

### Batches and interrupt requests in the installed copy service

M7.1aa extends the [live window check](#the-live-request-window-at-submission)
to the other public adapters of the same decoded body. Check the declared
batch limit before any access, the arguments and signal scratch for each
call, the result and signal written to the matching elements on every
iteration, cursor steps and both exits. Check the default generation and
the arm, fence and recheck sequence. Compare the notification and poll
guards, word accesses, barriers, bit selection and return values with the
[interrupt file](../../../components/copy-service/README.md#notification-device-adapter).
Bind the device inputs in detached replay. Refuse changes to those
decisions even with new block and cost certificates.

M7.1ab compares a two-item batch against a take and rearm at cursor wrap.
Use the [overlap assumptions](#overlapping-publication-consumption-and-sleep).
Start empty, partially occupied and full. Include stale generation, duplicate
and released identifiers, a refusal followed by a success and the reverse.
Enumerate every feasible sequentially consistent order of the shared header
operations. Keep the order of conflicting accesses when sharing a replay.
Compare the grouped result with direct enumeration on a small case.

Check each result, signal, delivered byte and remaining request against
an independent queue. A pending request after an empty recheck requires
a signal. Run both results through the decoded notification adapter and
poll the corresponding modeled pending bit. Require ordered device accesses
and preservation of unrelated pending bits. Test changes to the second
result, wake request, recheck and notification instructions. Run both
placements and the signed detached replay. The fixture supplies disjoint
arrays, tagged source pointers, a serialized interrupt file and delivery
of every returned signal. It supplies no device execution, scheduling
guarantee, weak-memory refinement or production admission.

## Offline CIC consumer

Select **the bounded Gallina PCUIC checker evaluated at composition time**
for M7.1c. Use M6.2b-0a's [reference interface](../../assurance/cic-checker-qualification.md#guard-scope-and-the-first-checked-example)
on the actual proof population of the first eligible member and its
generation. The offline runner uses the locked Rocq kernel to check the
closed application of that checker to the bound inputs. This selects the
execution path. **No qualifying implementation is available.** The
[inspected MetaRocq entry points](../../assurance/cic-checker-qualification.md#actual-source-interfaces-and-every-explicit-premise)
still require guard and normalization evidence. Inferring a type with
`typecheck_program` would also leave the expected proposition unchecked.

This path serves the [offline roster](boot-roster.md#2-the-roster) before
M8a. Keep its scope independent of M6.2b-0b's later full corpus and
M6.2b-ii's resident C implementation. Device installation still requires
R-05-027 and the [shipped checkers](../../requirements-register.md#62-the-two-admission-checkers),
including R-06-012 compilation, R-06-014 bootstrap and R-06-015d equivalence.
Boot verification of the signed image adds no proof-term execution.

### Judgment and inputs

1. The current policy and tier select fixed statement templates. Check
   their instantiation on the actual inputs in Gallina to obtain each
   closed proposition `P`. Neither the composer nor a verification-condition
   generator can choose that statement. For `Checkers.package`, use
   the [fixed artifact](fixed-packages.md#artifact-identity-and-construction)
   to bind the code, initializer, exports, exact source closure, contract
   and applicable tier obligations. Bind the resulting proof objects to
   their outer manifest without making a proof contain its own digest.
   For `Checkers.linkage`, require a fresh theorem instantiating those
   package claims at the submitted image, placements, entries, initial
   authority and cross-package wiring. A proof of a different layout,
   or of a weaker statement over the right bytes, refuses.
2. For each proof use the [bounded envelope](../../assurance/cic-checker-qualification.md#bounded-wire-and-arena-contract).
   Check correspondence from the actual exported proof `t`, proposition
   and ordered environment `Σ` through the serializer and canonical decoder.
   Commit declaration names, types, bodies including opaque proofs, opacity,
   universe data and constraints, and check each environment extension in
   order. Compare the decoded proposition and environment with the required
   ones before checking the term. Pass candidate bytes as data only. Never
   load a candidate plugin, execute candidate vernacular or trust a supplied
   compiled library.
3. At the [frozen PCUIC profile](../../assurance/cic-checker-qualification.md#the-published-profile-and-metatheory-decision),
   require the [bounded decision](../../assurance/cic-checker-qualification.md#partial-checker-proof-obligations)
   `B_check(limits, profile, Σ, t, P) = Accept` and its instantiated
   soundness theorem yielding a valid environment and `Σ ;;; [] |- t : P`.
   These are schematic. Prove soundness on **every** accepted input to the
   offline subset. Refuse unsupported features before checking. Recheck
   the closed result and its dependencies with `rocqchk`. The checked
   conclusion must include the successful decode of the exact envelope
   and its binding to this application. A successful compilation or a
   Boolean callback alone supplies no verdict.
4. Apply [proof-artifact hygiene](../../requirements-register.md#523-proof-artifact-hygiene)
   to the actual entries and instantiated checker theorem. Audit each
   transitive dependency set including opaque bodies against the exact
   register declaration, with native `Print Assumptions` and the recursive
   kernel context. Check hypothesis witnesses and the required distinguishing
   refusals. Audit decoded object dependencies too. Representing a parameter
   as data can hide it from the outer kernel's assumption report.

### Execution and evidence before construction

Charge each proof against the generation's step and working-set numerals.
Accumulate decoding, environment validation, guard, substitution, comparison
and conversion work across branches. Bound intermediate growth, live storage,
arena and work stack. Include the offline evaluator's overhead in the resource
argument. Check lengths and arithmetic before allocation. Prove that
lowering either bound cannot enlarge acceptance. Neither recursion depth
nor a host timeout measures total work.
Malformed inputs, invalid premises, incomplete replay and either exhausted
limit all refuse. Report exhaustion separately from type failure. Exercise
each limit below, at and above the required amount with the other sufficient.

Bind the PCUIC profile, serializer, encoding, proof decoder and evaluator
to the checker identity and the cost model and limits to the resource
identity in the [proof context](../../../tools/vos/package_admission.py#ProofContext).
Keep the instruction decoder distinct. Bind the ordered environment,
assumptions, tier and policy from the trusted current context.
Only an [exact package hit](#fixed-artifacts-and-authenticated-checking-reuse)
skips local checking. Fresh TAL, linkage and generation checks remain mandatory.
Expose only the bound verdict to the coordinator. No failed or interrupted
check publishes successor state.

Price the missing work under the [production foundations](../../../PLAN.md#production-admission-foundations)
once the following evidence is available.

- **Member owner and Q2c.** Supply the actual correspondence, tier and
  linkage propositions, proof exports and dependency closures for the
  installed copy service at both placements. Include substitutions of
  source, proof, environment and wiring with coherent new digests.
- **M7.1c with the foundation owner.** Compare those exports with the
  checkpoint's supported features and audited premises. Its corpus profile
  has no axiom mechanism. R-06-011's narrowly scoped
  [canonical Sail assumptions](../../assurance/canonical-machine-term.md#the-31-the-emission-declares)
  cannot silently enter it. If the closure needs them, refuse pending a
  scoped profile and environment proof for those exact declarations.
- **M7.1c.** Identify reusable checked code and theorems by exact version,
  judgment, serialized representation and cost model. Quantify remaining
  decoder, environment, guard, conversion, execution and resource gaps using
  the actual exports and positive and refusing fixtures. Price each missing
  connection before implementation. An absent checkpoint or incompatible
  proof requires separate offline scope, without waiting for the resident
  checker or charging construction to integration.

## Production proof-route record

M7.1c's bounded schema connection is a version-2 refusal record over the complete
runtime request. A fixed authored
[JSON policy](../../../tools/admission/production-population.json) owns the reviewed route declaration
for each member; callers cannot select a different policy. Each declaration names
the member, one route and the requirements supporting that judgment. The record
binds the exact policy and [requirements register](../../requirements-register.md)
bytes alongside the already checked roster, products and request. A citation
must resolve to an active entry in those exact register bytes. Review decides TCB
membership, whether the requirements support each route, and assurance tier.

The closed routes are `bootstrap-release`, `tcb-release`, `checker-admitted` and
`unresolved`. Bootstrap and TCB members retain their missing release-time
source/binary correspondence, functional-refinement and measured-boot evidence;
they do not acquire install-path certificate or admission-tier obligations.
Checker-admitted members retain the tier, derivation and actual TAL/CIC consumer
obligations. Their refusal names the missing TAL checker, source-correspondence
theorem and CIC consumer separately, with the owners from the
[prerequisite handoff](#first-case-eligibility-and-consumer-disposition) and
citations in the bound register. Authenticated current-generation state and
successor publication remain open at the generation boundary.
An unresolved member carries an explicit missing-route blocker and
cannot disappear from the generation's obligations. Existing request tier and
derivation fields remain bound declarations in the record, including when they
do not apply to the selected route; their presence changes no route or verdict.

The initial policy follows R-05-091 and R-06-007 for the two firmware members and
R-06-001/R-06-004 for the kernel and crypto core. The first-case request above and
R-06-023 support the copy service's contained route. The supervisor's contained
route follows the concrete role decision below. The storage slot remains
unresolved until its installed integrity-reader and filesystem boundaries are
identified; the names of its two volume instances do not decide that split.
No declaration grants an exemption, accepted executable status or completion credit.

Before implementing this connection, land this predicate: the fixed policy has a
closed versioned shape, unique declarations and exact runtime-request membership;
missing, extra, duplicate or unknown-route declarations refuse before publication.
Every runtime artifact remains in the record, with route-specific missing-evidence
blockers and its executable owner. Every route still refuses, and the generation
always has `production_admission: false`, `generation_accepted: false` and
`decision: refused`. No policy entry, complete fixture metadata, executable status
or supplied success flag creates a passing release or admission check. Replaying
an older schema requires regeneration rather than interpreting it as admission.

Focused acceptance uses the existing synthetic complete product/build fixture.
It checks all four routes, inapplicable certificate/tier declarations on release
members, explicit unresolved members, full census preservation and deterministic
replay. Independent missing/extra/duplicate/unknown-role controls must preserve a
prior output. Policy/register substitutions and drift after the build join or
before publication must invalidate the record; policy/register output aliases,
including hardlinks, must preserve consumed bytes. A forged route, blocker or
success flag in a saved record must fail exact recomputation. These controls
qualify input binding and obligation routing only. Actual release proofs, complete
standalone products, the role split, TAL/CIC checking, source correspondence,
authenticated current state and final target/image acceptance remain open.

### Contained supervisor and trusted lifecycle split

The `supervisor` declaration uses `checker-admitted` for the non-ASR request
publisher specified by [R-12-073 and R-12-074](../../requirements-register.md#1213-service-manager),
with R-06-001/R-06-023 closing TCB membership. Its trusted lifecycle effects remain
part of the `kernel` declaration's `tcb-release` route. The
[context-slot contract](supervisor-context.md#placement-and-publication) fixes
the authority boundary: the publisher can write its scalar request slots and
read the separate acknowledgment, snapshot and immutable manifest, without
holding saved contexts, roots or kernel-private lifecycle state.

The [declared supervisor source inventory](../../../tools/composer/packages/supervisor.json)
contains the planning core and
[nonblocking publisher](../../../components/supervisor/src/context.c#vos_supervisor_context_step)
with their headers. The publisher writes scalar start/retire requests; it does
not call trusted effect callbacks. The
[kernel decoder](../../../kernel/src/lifecycle.c#vos_kernel_lifecycle_prepare)
validates those requests before
[kernel-owned retirement](../../../kernel/src/effects.c#vos_kernel_retire) and
root installation. The existing
[component image constructor](../../../tools/vos/lifecycle_target.py#source)
places kernel and supervisor streams in separate bounded text regions, gives
only the kernel system-register authority, and supplies the publisher with
read-only manifest/acknowledgment capabilities and a writable request capability.
These source and component boundaries support the route decision; they are not
a proof of the final installed package's contents or authority.

Before production admission, M7.1a/b/d must export the complete contained
supervisor population and its actual installed authority with that same split.
The privileged boundary consumer and the synchronous effects comparison seam
cannot be relabeled as contained supervisor code. A shared component image is
not a standalone supervisor artifact. M7.1c still requires its assigned tier,
actual derivation and TAL/CIC consumers, source correspondence and final-image
binding. A missing or violated boundary withholds acceptance; it cannot move
the supervisor into the exhaustive TCB or extend the kernel's release verdict.

For this bounded policy change, acceptance requires the reviewed policy to route
the supervisor to `checker-admitted` and the kernel to `tcb-release`, retain
every runtime member, and preserve the existing whole-generation refusal.
The existing complete-metadata and missing-evidence controls must now exercise
the supervisor's admission blockers as well as the copy service's, while saved
records with the old policy or forged release routes fail exact replay.
This completes the route decision only; installed-boundary evidence remains a
producer join rather than a new policy success flag.

### Storage role decision still owed

R-06-005 assigns the small system-integrity reader and A/B transactor to the TCB;
R-06-006 leaves the entire four-layer filesystem outside it for both system and
user data. Consequently `system-integrity` versus `user-data` is not the
trusted/untrusted boundary. Both volumes' filesystem implementations remain
contained, and a volume label alone cannot exempt either implementation from
admission.

The [current combined source inventory](../../../tools/composer/packages/storage.json)
and [publication checkpoint](../storage-recovery-policy.md#early-executable-publication-checkpoint)
join node/tree codecs, updates, recovery and resident verification. The
[resident verifier](../../../components/storage/src/storage_publish.c#vos_storage_verify_resident)
checks a digest and membership through its store and crypto context; that
context does not establish an independently protected signed boot-root reader.
The inventory's transactor statement likewise supplies no separate installed
transactor. M5.3d/M5.4 and M7.1a/d must identify complete installed populations,
entries, roots and call/wiring boundaries for the contained filesystem and
trusted integrity-reader/transactor, with the latter's independent signed-root
and anti-rollback enforcement. M7.1c then reviews their individual proof routes
and evidence obligations. Missing implementation or separation returns to those
owners for scope and pricing before construction. Until that handoff exists,
the combined `storage` slot retains `unresolved` and its explicit blocker.

The [independent reader and extent adapter](../../../components/storage/README.md#independent-base-image-reads)
and [protected commit entry](../../../components/transactor/README.md#generation-and-checked-packages)
exercise the three declared roles as native C functions. The harness
retains direct access to the signed roots, slot state and underlying
primitives. Qualification needs separate installed entry paths and
authority that prevents bypassing the reader or transactor.

The bound refusal keeps that unresolved slot and separately names the missing
installed filesystem boundary (M5.3d/M7.1a/d, R-06-006), protected integrity-reader
boundary (M5.3d/M7.1a/d, R-06-005), and A/B-transactor boundary
(M5.4/M7.1a/d, R-06-005). Each blocker retains its requirement basis from the
bound register. Both volume labels must retain the same unresolved classification;
a volume label, combined artifact or derivation metadata cannot discharge any
of these populations, entries, roots or authority/wiring obligations. These
blockers record missing producer inputs and do not construct a subsystem.

Construction and publication re-resolve each bound checkout path and recheck
its digest. A changed target that serves different bytes under a declared path
invalidates the refusal. Publication writes a distinct sibling temporary,
replays the bound refusal and checks the output against the re-resolved inputs.
It compares the pending bytes with the canonical refusal immediately before
replacing the destination.
Short writes, same-length substitutions, failed replacement and detected input
drift preserve the prior record and clean the pending file. Focused controls
inject each failure, retain deterministic publication, and reject replay of
forged routes or records with removed role blockers. Concurrent filesystem
mutations can occur between the checks and replacement.

## First executable case and acceptance

1. Freeze one eligible post-bootstrap roster member's complete emitted instruction
   population, installed-object export, assigned tier and certificate inputs. Select the
   smallest available member whose whole population can be covered; a handwritten
   fixture or selected instructions from a larger member cannot be that case.
2. Review the profile/decoder/rule and proof-consumer handoff above. If a required
   rule, theorem, serializer connection or correspondence producer is absent,
   return that specific dependency to its named owner for a scoped implementation
   contract and estimate. Do not implement a permissive partial production checker.
3. On available foundations, run the real artifact through both admission consumers.
   Require the TAL verdict to agree with the pinned judgment, and require actual
   CIC checking of its artifact-local correspondence and applicable tier terms.
   Retain exact input, checker/toolchain and proof-environment identities.
   Exhibit the same fixed package at two permitted translated layouts with fresh
   concrete TAL bindings. Commit and restore authenticated checked state across
   a boot, then show unchanged package-local verdicts reused while the fresh
   layout and generation checks still execute. Changing one package or any reuse
   context member invokes actual package checking again; a forged prior set,
   wrong root or interrupted generation cannot publish a reusable verdict.
4. Pair acceptance with semantic refusals: a changed installed object with the old
   certificate; a coherently rebound artifact whose invalid local transfer, edge
   refinement or citation the relevant rule rejects; and a correspondence term
   proving a different artifact or source closure. The coherent control distinguishes
   typing from hash matching. Use the language's requirement-indexed
   [conformance suite](../../languages/typed-assembly-language.md#13-conformance-and-adversarial-suites)
   for complete checker qualification, including malformed and over-limit inputs.
5. Expand only after that complete case. Join every real runtime member through
   the same composition, final installed image and graph; replay the record and
   refuse the generation when any member or required proof refuses. The boot
   consumer rejects a different final image. No fixture scope or saved refusal
   record is promoted to production acceptance.

The first case is a prerequisite checkpoint. M7.1c's complete acceptance still
requires the actual implementation/refinement, qualified profile and all-member
derivations, correspondence and tier evidence. Proof acceptance follows the
[portable proof workflow](../../assurance/proof-assistance.md#acceptance-boundary)
and the repository's hosted validation handoff; a pending hosted verdict is
recorded as pending.
