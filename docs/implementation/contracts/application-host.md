# Same-session application host

Q34f-i supplies the [bounded C host](../../../components/wasm-host/README.md) and its
[lifecycle model](../../../proofs/WasmAppHost.v). Q34f-ii retains live interpreter
and producer integration, native yields, adapter refinement and target measurements.
Q34g owns interpreter refinement, and Q34h owns the resident guest compiler and
bundle producer. R-14-013e through R-14-013j govern the host in the
[requirements register](../../requirements-register.md). Native builds follow
the [editor compatibility contract](compatibility.md) and use successor generations.

## Execution and guarantee boundary

An elastic pool supplies resident data backing. It does not supply permission
to turn newly written bytes into machine instructions. The measured-boot loader
remains the only writer of executable memory. A precomposed native interpreter
therefore runs a newly built Wasm bundle during the current session, and an
already admitted native service can perform work for it through a bounded import.
Changing that interpreter, service or native interface requires a successor boot.

The native host retains CHERI-TAL, W^X, authority, initialization and scheduling
obligations. The guest inherits the interpreter's pinned-semantics refinement
and confinement to its private arena and explicitly granted imports. Core Wasm
does not identify the source program's allocation boundaries or lifetimes:
arena confinement alone permits an overflow between guest objects and reuse of
a guest pointer after its source-level free. A safe source language, successful
compilation, bundle digest or publisher signature is not a proof that those
properties survived compilation. Every production execution requires an [object-safety judgment](../../spec.md#r-14-013i)
for the exact bundle, configuration, import adapters and object contract before
any guest instruction, including start, Build-time preinitialization and restore.
The same rule covers public inputs. Platform secrets stay in the fixed tier.
The bounded host and its lifecycle model have yet to establish this judgment.

The interpreter's implementation must also distinguish a language failure from
a host failure. The complete [Wasm 3.0 memory instruction semantics](https://webassembly.github.io/spec/core/exec/instructions.html#memory-instructions)
govern guest growth failure and trapping accesses. R-14-013b pins its exact
revision, full Core language and numeric choices. Host resource limits do not
license a different successful language result. The implementation can suspend
a long internal operation between bounded native steps only when its refinement
preserves the guest-visible semantics and no import observes partial state.

The compatibility gate requires the full Core 3.0 binary language under
R-14-013b. The host can construct a descriptor around an unchanged downloaded
`.wasm`, using validated declarations, quantitative resource policy and explicit
import grants. A detached or locally reconstructed object proof can accompany
unchanged standard bytes. A Core-valid guest without such evidence receives a
distinct activation refusal. Absent WASI/DOM or
other embedding APIs are import failures, not missing core features. Qualification
includes independent unmodified modules exercising every core feature and
cross-feature interactions; a partially implemented engine cannot close the gate.

### Detached object evidence

Q34h supplies standard bytes and may propose an access witness. Q50c takes
the expected module closure, semantics, profile, limits, import adapter,
allocation contract and live binding from the host independently. Use
[Almide's instruction checks and RichWasm's layout judgments](../../assurance/proof-reuse/parsers.md#guest-object-evidence)
to separate two questions.

1. Does the witness describe the operation in those bytes? Identify its
   memory, operands and access width from the instruction. Derive the
   source and destination objects from the interface and allocation history.
   Account for all reachable accesses, aliases and outstanding imports.
2. Does each operation preserve the contract? Check both extents of a bulk
   copy against their designated fields, read initialization and write
   permission. Retiring a binding invalidates its outstanding references.
   Re-establish ownership and initialization from the authenticated state
   on restore. A matching address in the new activation supplies no such evidence.

The [host control](../../../components/wasm-host/test/object_access.mjs)
exercises one fixed `memory.copy` in a standard module's start function.
It reconstructs the whole module from the proposed operands and checks
the host's independent layout before instantiation. Moving the destination
by one byte changes the next field. Moving it by five changes the adjacent
object. Both variants validate and perform the write in disposable Core
instances. The control refuses both even with updated digests and operands.
It also refuses a missing witness, an uninitialized source, a read-only
destination, a substituted memory and an old activation. Run from the
repository root with the [pinned Node runner](../../../tools/wasm-oracle/README.md#pinned-environment).

```sh
sh tools/wasm-oracle/node.sh components/wasm-host/test/object_access.mjs
```

The [host lifecycle controls](../../../components/wasm-host/README.md#lifecycle-operations)
exercise the receiving side of slot reuse. These are independent development
fixtures. The single instruction shape gives no general validator, authenticated
proof or production verdict. Q50c still needs the real producer and adapter,
external module, private workflow, live delayed completion and checked evidence
for every [required route](../../spec.md#r-14-013i).

## Operations

### Resident producer starting point

Q34h qualifies the native C implementation of
[xcc's `wcc`](https://github.com/tyfkda/xcc/tree/df499b0cb850ff0cbc790ae26e4f87b5ef08a30b)
before authoring a frontend, preprocessor, Wasm emitter or linker. At this
2026-09-24 source reading, its [MIT licence](https://github.com/tyfkda/xcc/blob/df499b0cb850ff0cbc790ae26e4f87b5ef08a30b/LICENSE)
names tyfkda. The [build](https://github.com/tyfkda/xcc/blob/df499b0cb850ff0cbc790ae26e4f87b5ef08a30b/Makefile)
has a native `wcc` target and separate Wasm self-hosting and browser packaging
targets. Select only the native compiler and the required guest library closure;
the browser UI and its Node tooling are not resident prerequisites. Its library
build uses `llvm-ar`; qualify that producer step or emit the selected library
objects directly rather than assume the native target removes every dependency.

Publish a supported C source profile, including the upstream's restricted
`goto`, and reject unsupported source with bounded diagnostics. Native CHERI-C
compatibility, pointer/host-ABI adaptation, recursion and allocation bounds,
poll insertion, TAL admission, library notices and output conformance remain
unproved local work. The first qualification slice builds one changed-source
app through the native compiler and accounts for its imports, working set and
resource refusals. Failure returns a priced porting gap before broad integration.
A compiler that can run as a Wasm guest alone does not meet the native-producer
contract. No source-correspondence theorem is inherited from this implementation.

**Future review checkpoint.** At Q34h's first native qualification slice,
record whether CHERI-C/ABI adaptation or TAL/poll qualification is the binding
porting cost. The alternative to review is the same donor's `wcc-self-hosting`
target running inside Q34g's proved interpreter. Q34h owns the comparison;
Q34f owns its source/output imports and lifecycle, and Q34g owns the engine
and confinement. [The architectural review](../../background/architectural-alternatives.md#resident-guest-compiler-as-wasm-future-review)
states the decision predicate and the guarantee boundary. The current native
producer remains required until that review changes the owning requirements
and this contract. No Wasm compiler port or extra runtime is commissioned by
recording the option.

[WCPL](https://github.com/false-schemers/wcpl/tree/458a542ca81fa7a8fd8c8eed38a32dce8ed45135)
is a fallback, not a parallel port: its
[MIT licence](https://github.com/false-schemers/wcpl/blob/458a542ca81fa7a8fd8c8eed38a32dce8ed45135/LICENSE)
names false-schemers, and its documented C subset and preprocessor restrictions
require a different published source profile. Neither source is incorporated
by this selection. Read the selected file/dependency closure and record its
distribution in [THIRD-PARTY.md](../../../THIRD-PARTY.md) at incorporation.

### Host operation interface

All operations use existing composed roles, bounded request/result storage and
activation-scoped handles. No operation accepts a filesystem path as authority.

| Operation | Authority and checked input | Result and failure boundary |
| --- | --- | --- |
| Build guest | Granted immutable source closure, chosen resident compiler and supported guest profile, bounded output reservation | Immutable bundle closure or bounded diagnostics; output has no native execute authority and must pass host validation |
| Prepare | Exact closure and descriptor, compatible host/import ABI, candidate resource reservations | Host-owned validation result; malformed, incomplete, unsupported or oversized inputs release partial preparation and leave the current app running |
| Launch | Prepared closure, free composed host instance, current profile and explicit initial/import grants | Fresh activation binding and first useful response; no host or capacity gives a typed refusal |
| Invoke import | Binding-scoped handle, operation and bounded arguments | Checked typed result or refusal; the native service checks scope independently and a reply names the requesting epoch |
| Replace | Exact prepared replacement and authorized commit, required consent, transition reservations and declared durable-state policy | Retire the old binding before activating the new one; failure before commit leaves the old app usable, failure after commit leaves it closed with acknowledged durable work |
| Cancel or close | Current activation and authorized lifecycle request | Stop guest execution and ingress, complete or cancel outstanding work, contain, sweep and sanitize before reuse |
| Restore | Authenticated semantic checkpoint, exact compatible bundle/profile/ABI/schema and current grants | Revalidated fresh activation; no old grant, tagged memory, register image or session key is restored |

Preparation runs without executing guest start functions or spending newly
requested grants. A candidate's start function runs only after activation and
is subject to cancellation like every other guest instruction. Any failure
after activation follows the same retirement protocol. A declared bundle
digest and a UI label are distinct: trusted consent identifies the exact
binding; a guest-controlled name cannot authenticate its caller or publisher.

A launch record is private profile data used by the shell to open a bundle.
It does not register a format handler or rewrite the signed routing graph.
The separate packaged-web profile remains R-14-008h's contract; the same-session
host does not silently inherit a browser, DOM, WASI namespace or native bridge.

### Closing a particular activation

Bind the authorized request to the live activation when issued. Compare that
identity again at the serialized point that stops ingress or changes dispatch.
A slot, member, focus change or bundle hash alone cannot identify a lifetime.
No caller gains inspection or memory rights through this operation. Retire the
old identity before reuse and refuse exhaustion without wrapping. Exercise
both the host and the elastic executive with a delayed request after reuse
by the same program, a duplicate, a wrong identity and an exact current close.
Refusal must preserve the replacement's execution and outstanding work.
The installed join must authenticate the issuer and carry the original
identity all the way through the request cell to dispatch.

The [host executive](../../../kernel/src/elastic_exec.c) assigns a fresh domain-local
activation number on initial placement of a live member and each dormant
launch. A scheduling leave and rejoin keep the number. A close in the
[session request cell](../../../kernel/include/vos_elastic_exec.h) must carry the original
number and member. The kernel consumes a stale request without changing
the current dispatch or accounting. Exhaustion prevents another launch.

The [host controls](../../../kernel/test/test_elastic_exec.c) model the session manager's
authorized cell and the kernel acting at a serialized boundary. The
installed path still needs authenticated delivery of the issued identity,
session isolation across resets, and retirement of actual memory and grants.

### Try this edit

[Violet Agent](https://github.com/Immortal-Protocols/VioletOS/blob/9dd12980b26fe04e2988a78fe897cfa14e92ebfc/companion/mac/README.md#L26-L31)
lets the user inspect a proposed app and follow its build on an emulator.
For [FreeHold's preview](../../spec.md#r-14-013j), the holder can try a local
edit while the original app continues working. An
[agent](../../spec.md#r-12-085e) can submit source through its authorized
build interface. Its description and the candidate's pixels cannot approve an edit.

1. **Try.** Bind a fresh, expiring proposal to the current profile and app
   activation, exact checked bundle including assets, preview and intended
   replacement adapters, sample fixture and reserved preview binding. Prepare
   executes no guest code. Launch the candidate in a different composed host,
   domain and application group after checking the actual preview adapters,
   object proof and resource bounds. Admit only bounded sample input, private
   scratch and output to a dedicated preview surface. Deny other effects
   locally, including requests for prompts. Refuse a required import that
   cannot run under these limits. Never fall back to the live app's resources.
2. **Review.** Only the [holder](../../spec.md#r-12-081b) opens the trusted
   review. Compare the checked descriptors for added, removed and changed
   interfaces. Separately show the old binding's live grants and the candidate's
   proposed initial access, including the object or destination, operation,
   rights and expiry. Highlight widening even on an unchanged interface.
   Bind both comparisons to the proposal outside guest memory. No truncated
   display or guest-supplied summary can authorize Keep.
3. **Discard or Keep.** Stop preview ingress and execution, cancel or finish
   pending work, revoke, sweep and sanitize. Discard, expiry, cancellation,
   crash or fault invalidates the proposal. Keep needs a fresh holder action.
   After preview retirement, run ordinary Prepare and Replace on the reviewed
   closure with the live adapters and their own evidence, current consent,
   reservations and durable-state policy. At commit, check the proposal,
   retirement receipt and all reviewed identities and access scopes together
   and consume the decision once. Start fresh with no preview mutations,
   pending replies, handles, approvals or checkpoints. A changed proposal
   requires new review. Preserve the ordinary failure boundary on each side
   of commit.

Exercise a local edit that changes the result on sample input and can handle
denial of a network request at start. Check that review shows the new request
even if the agent omits it. Observe zero network dispatches, writes to live
data and consent requests from preview. Discard and check the original
document and binding. Repeat with Keep and check the exact bundle and fresh
binding against the first live effect. Independently change one asset, one
grant scope and the original activation after review. Reject each stale
decision and its replay. Delay a preview reply across host reuse and reject it
even for identical bytes. Exhaust the preview reservation, interrupt cleanup
and cut power before and after replacement commit. Verify the recovered
bundle and acknowledged work. Measure the original app's response and all
overlapping reservations, including quarantine, under the desktop workload.

## Capacity, scheduling and reuse

Composition declares host count and supported profiles, initial floors and
maxima, and all R-14-013g structures under R-08-046. Each concurrent production activation has a [separate principal's envelope](../../spec.md#r-14-011d)
with its own queues, service slots and transition reservations, and a distinct
application group for inter-app clearing. Immutable engine code can be shared.
Capacity qualification includes simultaneous unrelated guests, two instances
of the same bundle, preparation beside a live app, and old quarantined memory
beside replacement reservations. Immutable code is counted once; mutable state
and transition peaks are counted for every live allocation.

The initial linear memory is backed at launch; its maximum limits later growth
without requiring the whole maximum to be reserved. Successful growth first
obtains resident, zeroed backing. Segmented backing can avoid requiring a single
maximum-sized physical extent, provided the verified accessor implements the
pinned flat guest memory and handles crossing a segment boundary. No page fault,
demand paging, overcommit or native capability relocation is introduced.

Every native host path satisfies the checked yield/call bound. This includes
hashing and validation, IR preparation, data initialization, start functions,
memory/table bulk operations, stack handling, imports, cancellation, checkpoint
and retirement. Guest instruction counts or cooperative guest calls cannot
replace that evidence. Imported operations either complete within their checked
bound or use the existing bounded asynchronous request/completion protocol.
No guest may extend its envelope or export an elastic-pool capability to a
fixed-tier service; copy or transfer uses its composed tag-free transport.

Epoch exhaustion retires the affected handle namespace without wrapping.
Closing a guest retires mutable caches and pending requests as well as memory.
Replacement and crash recovery must never combine one bundle's grants with
another bundle's execution or acknowledged state. A post-commit failure
does not promise automatic rollback: relaunching retained old bytes is a fresh
activation with current grants and compatible durable state.

Q34f uses the [concrete retirement adapter](workflow-formal.md#concrete-retirement-adapters-and-qualification-order)
from the bounded scalar kernel effects, extending it only for the admitted host
shape with M4.4b-ii and the existing M4.4/R2 machine owners. Elastic teardown
uses bounded stages; fixed-tier calls retain their synchronous path. The host
binds every stage and reply to the activation being retired, and its source
refinement still owns replacement commit, current grants and failure recovery.
Qualify one real replacement beside Q32b's hibernation correspondence before
extracting further shared receipt/stage code. Completed scalar retirement with
fresh replacement roots is not evidence of a sweep or reuse of retired backing.
The complete holder inventory and actual reuse gate remain required.

## Performance and evidence

Start with R-14-013h's complete bounded general interpreter, immutable indexed
dispatch and explicit bounded guest stacks. Full Core 3.0, exact SIMD through
the general scalar fallback, both engine theorems, host confinement and native
resource/yield evidence belong to the minimal workflow. Repeated launches may
reconstruct decoded records. The functional checkpoint records performance as
passed, failed or undecided; every final release target remains required.

Post-MVP native service batching can remove per-element interpreter and IPC work.
Qualification includes argument validation, batching delay, copy/transfer,
service execution and result delivery. It preserves the same operation scope,
results, confidentiality and service capacity as the comparison. Bulk guest
backing normally uses the second memory class; a bounded first-class working
set is allowed when its measured gain pays its explicitly charged capacity.
No claim depends on a JIT or a newly loaded native helper.

All optional representation/register-residence, fusion/propagation, caches/reuse,
vector acceleration, batching/locality, whole-loop and guest specialization enter only
through the [Wasm execution selection gate](wasm-execution.md#selection-gate-for-optional-acceleration):
a named workload and measured penalty or missed target, bounded investigation,
priced scope and owner, and declared qualification/proof acceptance precede
commissioning. Unselected options are `n/a` with reasons, without comparison
builds. Q34j opens after M8a and Q34f/g/h's accepted minimal workflow, with a
recorded performance miss available as a selection reason. Every shipped form
retains the complete language, both engine proofs and native resource/yield
bounds. Persisted cache bytes remain untrusted, and immutable in-session reuse
binds the complete artifact/profile identity and fresh authority checks.

Q34f fixes the workload before candidate measurements. It reports cold and
repeated preparation, launch to first useful response and edit through changed
response under the concurrent desktop workload, with build, validation,
preparation, retirement, grant wait, execution and bridge costs separate.
Report both user elapsed time and time excluding explicit consent wait.
The [product gate](product-gate.md) owns limits and evidence tiers; host seconds
cannot become a device latency claim. No timing result exists in this contract.

The [Wasm execution contract](wasm-execution.md) selects the compact indexed
representation and sets its aliasing, trap, cache invalidation, reclamation and
poll obligations. Q34g owns those within the single interpreter's existing
proofs; Q34f owns the ablation and end-to-end comparisons, including regressions.
Published interpreter speedups are research inputs, not target measurements.

Acceptance exercises malformed closure/descriptor/module, incompatible ABI,
cache tampering or stale identity, forged/cross-instance/old handles, pending
consent during replacement, late service replies, nonterminating start functions,
bulk-operation maxima, deep guest stacks, memory growth failure, full staging
and host pools, cancellation, and crashes on each side of replacement commit.
It must show the old app survives pre-commit refusal, post-commit recovery
selects one compatible durable state, reuse never outruns its complete gate,
and unaffected guests and fixed-tier deadlines continue. Successful examples
include offline local build/run/change, fetched bundles under identical checks,
concurrent guests and explicit use of an existing native service.
