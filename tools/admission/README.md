# Composition-time admission reference

`run.py admission record REQUEST --image IMAGE --graph GRAPH --out RECORD` executes
[AdmissionPath.v](../../proofs/AdmissionPath.v)'s metadata decision over the runtime
members of [the boot roster](../../docs/implementation/contracts/boot-roster.md).
The optional `--roster` selects the boot harness's fixture roster. Offline composer
and admission tools are bound through the roster identity, never certified by
their own output. One refused member refuses the whole generation.

The language is Python under the repository's host-tool policy. This is a
development reference port outside the target trusted computing base. Its
certificate carries recognized judgment, move and facet codes and the bound
artifact digest; those records are metadata, not checked proof terms. An accepted
record always says `scope: fixture-reference` and `production_admission: false`.
Real derivation validation, Tier-0/1 evidence beyond the reference's facet model,
and production refinement remain open. No supplied boolean can close these joins.
The on-device CIC checker remains outside this work.

Requests use this closed JSON shape:

```json
{
  "schema_version": 1,
  "scope": "fixture-reference",
  "profile": "AdmissionPath.demo",
  "members": [
    {
      "member": "rot-firmware",
      "artifact": "relative/path/to/member.bin",
      "tier": 0,
      "certificate": {
        "versions": [4, 2, 1, 3],
        "binds_sha256": "64 lowercase hexadecimal characters",
        "steps": [{"judgment": 2, "move": 0, "facet": 0, "site": 0}]
      }
    }
  ]
}
```

The example is schematic and incomplete: requests must name every runtime member,
in roster order, and cover the requested tier's facets. A missing certificate is
`null` and is refused. Tier assignments and version numbers are explicit fixture
values, not assignments to the real roster. The implementation reads the reference
enums, move routing, phase order and demo requirements from their owner. Requests
cannot override them. Artifact paths stay inside the checkout.

The record hashes exact image, graph, roster, request, artifact, checker and
reference bytes. `validate_record` re-runs the decision and compares the complete
record, refusing changed bytes, altered verdicts and attempts to promote fixture
evidence. Hash binding establishes identity only; it supplies no graph validity,
typing proof, signature or loader authority. The package composer owns graph
validation, and the boot harness owns attaching these records to its image.

`run.py admission emit-reference --out AdmissionComparison.v` generates accepted
and refused equations against the actual Gallina `spec_check`, using every tier,
version field, record deletion, corrupt code, move route, duplicate, reverse and
judgment retagging, plus competing-phase failures. `run.py admission compare`
compiles the reference and generated equations with the configured Rocq compiler
in the guest's native lane and records hashes and process results. This finite
comparison is separate from the proof gate and is not a refinement theorem.
`run.py test --only admission` checks the host behavior, whole-generation refusal,
input boundaries, and image/graph/artifact mismatch handling.

## Production input join

`run.py admission production-record COMPOSITION --projections DIRECTORY --build-record BUILD --image IMAGE --graph GRAPH --out RECORD`
consumes the composer's exact regenerated admission request skeleton and replays
its build record against the published projections, final image, canonical graph
and every runtime artifact. The build checker owns the graph's actual ELF binding.
The version-2 record preserves each runtime member, package identity, symbolic
artifact slot, declared tier and derivation source. Exact source, producer, projection,
build-record, checker, image, graph, artifact and derivation bytes are bound and
rechecked before returning or publishing the record. Publication cannot replace
any consumed input, including a hardlinked alias.

The fixed [reviewed population policy](production-population.json) gives each
runtime member a `proof_route` and requirement citations. The record binds the
exact policy and requirements-register bytes and refuses missing, extra, duplicate
or malformed policy declarations. Every route and blocker citation resolves to an
active entry in the bound register. `bootstrap-release` and `tcb-release` members
retain missing release-proof evidence. `checker-admitted` members report
unassigned tiers and missing derivations when applicable. Separate blockers name
the installed capability-image mapping, the TAL checker, the exact
source-correspondence theorem and the CIC consumer. `unresolved` members retain
an explicit proof-boundary blocker.
The refusal keeps all runtime members and binds every tier and derivation
declaration. Authenticated current-generation state and successor publication
remain open for the generation as a whole.

The combined storage slot separately reports the missing installed filesystem,
protected integrity reader and A/B transactor boundaries, with their producer
owners and register requirements. Both volume labels retain those obligations;
untrusted derivation metadata cannot classify the combined binary as trusted.
Publication writes a sibling temporary and replays the record and original input
bindings before comparing the pending bytes with the canonical refusal. Short
writes, substituted pending bytes, replacement failures and input drift preserve
the previous record and remove pending bytes.

This join always emits `scope: production-admission-refusal`, `decision: refused`,
`generation_accepted: false` and `production_admission: false`. Every route refuses,
and unaccepted executable status remains a blocker for every member. A supplied
derivation source binds its bytes only; a policy citation records review grounds
and is no checked proof of classification. Complete fixture metadata cannot supply
release evidence, proof checking, artifact-to-proof correspondence or Tier-0/1
evidence. The [proof-route predicate](../../docs/implementation/contracts/production-admission.md#production-proof-route-record)
owns this bounded connection; actual checking and real-member evidence remain open.

`run.py admission check-production-record RECORD` recomputes the complete refusal
against current inputs. A different image, graph, artifact, derivation, projection,
build record, checker, policy or authority invalidates the saved record. Duplicate
JSON fields, forged classifications, removed blockers and success flags refuse.
Version-1 refusal records require regeneration. Both commands exit `1` for a current, bound generation
refusal and `2` for malformed, stale or unreadable inputs. Validity of a saved
refusal is separate from generation acceptance.

The focused admission tests use synthetic products and derivation references in
real ELF containers. They check positive identity joins, every absent member's
blockers, all proof routes, exact policy membership, stale identities, drift after
build validation, protected publication and refusal replay; they establish no
production derivation verdict.

[The production prerequisite handoff](../../docs/implementation/contracts/production-admission.md)
assigns the installed-object, real-derivation and checker-foundation decisions
needed before this refusal join can become an independently checked admission.

## M7.1c prerequisite foundations (non-accepting)

The local prerequisite tools advance M7.1c while keeping
`production_admission: false` and `tal_metatheory_proved: false`:

- **Storage role split ([storage-role-split.json](storage-role-split.json),
  [storage_role_split.py](../vos/storage_role_split.py)).** Closed schema
  validated against the active requirements register that separates
  `contained-filesystem` (M5.3d `user-data`, `checker-admitted`, crypto slot 1),
  `protected-integrity-reader` (M5.3d `system-integrity`, `tcb-release`, crypto
  slot 0), and `protected-ab-transactor` (M5.4 `generation-ab`, `tcb-release`,
  no volume slot, generation-root and RoT counter publication). Run
  `python tools/run.py test --only test_storage_role_split`.
- **Authenticated checked-state transaction
  ([checked_state_tx.py](../vos/checked_state_tx.py)).** Binds
  [package_admission.py](../vos/package_admission.py) reuse keys to an
  HMAC-authenticated booted generation root, stages private successor verdicts
  while re-running fresh layout/TAL, linkage and generation checks, and discards
  staged state on interrupted commit or reboot.
  [CheckedSlots](../vos/checked_state_tx.py#CheckedSlots) stores the snapshot,
  generation identities, predecessor digest and authentication tag in alternating
  files. An independent protected selector commits the version and record digest
  together after readback. A new reader accepts only that selection. A later flip
  invalidates cached handles even when the same packages remain installed.
  The host assumes a serialized writer, a trusted directory and an atomic
  selector. File synchronization and replacement exercise process interruption.
  Device power-loss durability and the installed selector still need the
  [target campaign](../../docs/implementation/contracts/object-transactor.md#persistent-update-and-fallback-observations).
  Run
  `python tools/run.py test --only test_checked_state_tx`.
- **Structural CHERI-TAL preflight for `copy-service`
  ([tal_copy_checker.py](../vos/tal_copy_checker.py)).** Checks the
  [block certificate](#copy-block-certificates), emits the complete
  instruction-population census for `R-18-018(b)` and rejects
  privileged operations, out-of-bounds branches and fallthrough even in
  private routines. Only canonical returns may transfer indirectly. Calls
  require distinct target and continuation addresses. From each public entry
  it rejects reachable `ebreak` and checks register initialization across
  incoming paths, including loops back to the entry. Run
  `python tools/run.py test --only test_tal_copy`.

## Copy block certificates

The [producer](../vos/tal_copy_checker.py#produce) reads the complete physical
text through the [assembler table](../vos/encoding_sites.py#inspect_text).
It partitions that text and computes definite register initialization over
all entries together. The in-memory certificate binds the digest, base and
export map. Each block declares an extent, incoming and outgoing registers,
transfer kind and ordered targets. There are no instructions in the certificate.

The [reader](../vos/tal_copy_certificate.py#verify) takes the bytes, address
and exports separately. Its [canonical word decoder](../vos/tal_copy_decode.py#decode)
extracts operands and register roles without consulting the assembler.
The reader requires contiguous aligned blocks, roots at public entries and
private stack prologues, and isolated unreachable trap guards. It checks
each block once. Every incoming edge must justify its destination's claimed
registers, including back edges and edges into already checked blocks.
A call supplies its link to the callee. The continuation can retain only
the preflight ABI's preserved and result registers that were initialized.
An unrooted cycle cannot establish its own initial state.

Both [capture](../vos/roster_target.py) and [signed payload replay](../vos/roster_signature.py#_check_payload)
run the [preflight](../vos/tal_copy_checker.py#check_installed_bytes) and
require agreement on every decoded operation and operand. The retained
per-entry iteration counts describe the earlier dataflow analysis. The
certificate reader performs no fixed-point search.

The [controls](../tests/test_tal_copy_certificate.py) cover both placements,
operand limits and altered bindings, instructions, partitions and joins.
This checks the control-flow and register-initialization portion of the
[formal core](../../docs/languages/typed-assembly-language.md#83-the-decoded-image-and-the-control-flow-graph)
on fixed-width development words. Canonical return syntax still assumes a
valid link. The [return rights trial](../../docs/implementation/contracts/production-admission.md#return-rights-in-the-copy-export)
checks direct spills separately. Slot-indexed decoding, other state
attributes, call semantics, memory safety and checker soundness remain open.

## Copy stack arguments

For a [complete copy member](../vos/tal_copy_checker.py#check_member), the
[stack analysis](../vos/tal_copy_stack.py#check) follows the same decoded
words from the exported entries and private routines. The leading jump
must select an export. The [direct return analysis](../vos/copy_returns.py#_analyze)
supplies each frame size, its saved slots and a callee-first order.

The analyzer follows both outcomes of each branch and returns to the exact
call site. It intersects initialized bytes at joins within each call
context. A load needs every byte on every path. An argument derived from
the stack pointer can refer only to the local portion of its frame. The
analysis follows copies, known offsets, aligned capability spills and
reloads. Scalar writes clear the corresponding tag. An ambiguous or
expired stack pointer cannot supply an address. Only direct private
spills can store a stack capability. Restoring the parent drops the
released frame's bytes and invalidates outstanding pointers into it.

The [tests](../tests/test_tal_copy_stack.py) exercise both placements and
frame reuse. Run `python tools/run.py test --only test_tal_copy_stack`.
This offline analysis assumes disjoint external grants, including
capabilities loaded from external objects, and the protected caller's
stack allowance. It does not establish object boundaries within the
frame, external memory initialization, erasure, or a production judgment.

## Copy loop and frame costs

The [cost trial](../vos/tal_copy_cost.py#check) uses the [block certificate](#copy-block-certificates)
and [direct frame rules](../vos/copy_returns.py#_transfer) on both translated
service bodies. The reader decodes the words itself. Each loop occupies a
contiguous interval from its header through its sole backward branch or
jump. Intervals can nest up to eight deep. An entry may only enter a loop
at its header. An exit crosses one level. A call must enter a separate
routine outside every interval. Removing the declared latch edges must
leave successors and callees before their users in the supplied order.

Charge one instruction per word. Add a callee's total to its call site
and add its stack peak to the active frame. Keep both maxima separately
across branches. Charge the longest body for every header visit, including
the last test, then charge the longest exit continuation once. Iterations
reuse the same frame. Reject unsigned 64-bit overflow and a peak above
the stack grant. These are [conditional costs](../../docs/languages/typed-assembly-language.md#85-attributes-transfer-and-joins).
They supply neither a cycle bound nor a proof of termination.

The [trip obligations](../vos/tal_copy_cost.py#premises) follow the reviewed
loop order in this qualified product. The slot initializer has a direct
zero-based register count. The [frame counter reader](../vos/tal_copy_induction.py#infer)
checks the compiled zero store and unit increment, the activation's
inclusive limit, both batch guards and the result mask in the occupancy
helper. A supplied count is refused for each recognized form. The scan
uses the mask even if the live window is smaller. Its worst-case charge
can therefore exceed the charge under the former live-window premise.
The [alias pass](../vos/tal_copy_stack.py#check) rejects stores through
borrowed pointers that overlap a live counter or saved limit, including
from nested calls. The external arguments must exclude the stack.

The cost reader retains the staging length premise. In signed replay the
[argument reader](#argument-origins-across-branches) checks it on public
paths under the incoming slot invariant. The [affine calculation](../vos/tal_copy_induction.py#affine)
checks that the final increment fits and derives both the last byte index
and the visit count including the exit test. A zero length takes one test
without a byte access. The `staging_induction` report gives the bounds at
the maximum permitted length after both uses agree with the installed loop.
Arbitrary calls to the private routine and R-05-107 proof evidence remain
open. A new product needs a new loop review.

Run `python tools/run.py test --only test_tal_copy_cost` for the
[placement and refusal controls](../tests/test_tal_copy_cost.py).

## Signed copy certificate replay

Run `python tools/run.py boot export-roster-copy --certificate` for the
checked report and `certificate_hex`. Decode that field to a binary file
for `python tools/run.py boot export-roster-copy --check-certificate FILE`.
Both commands reconstruct the [signed installation](../composer/README.md#exporting-the-installed-copy-service).
The [reader](../vos/tal_copy_wire.py#replay) takes that local result and
the binary certificate separately. The reader needs neither a sender's
instruction stream nor a search for register states or a cost order.

The format starts with ASCII `FH-COPY`, byte 3 and the eight SHA-256
[commitments](../../docs/languages/typed-assembly-language.md#91-the-commitment)
in [binding order](../vos/tal_copy_wire.py#Installation.binding).
The installed text has no separate read-only data. The layout binds the
payload and wrapper identities and all four copy regions. The initializer
includes the actual writable data load. The table identity includes the
captured and current policy and graph projections and the ring declaration.
The wiring includes the service stack grant. Decoder and trial profile
versions bind the selected source bytes and loop policy.

The [codec](../vos/tal_copy_wire.py#decode) reads three counted structural sequences.
Blocks carry a word length, incoming and outgoing register masks, a transfer
tag and its ordered targets. The loop records give header, latch and visit
limit. Zero requests structural inference. The third sequence is the
dependency order. [Stack records](#detached-stack-records) and then
[argument records](#detached-argument-records) follow in signed replay.
Code positions are word indices from the bound base. Unsigned
integers use minimal base-128 encoding with the low group first. Masks
have 32 bits and other numerals at most 64. The reader limits input to
65,536 bytes, text to 16,384 bytes, blocks to 1,024, edges to two per
block and loops to 64. Unknown tags, overflowing or truncated records and
trailing bytes fail. [Replay controls](../tests/test_tal_copy_wire.py)
exercise each commitment and coherently changed code.

The report covers register initialization, control flow, direct frame
discipline and [conditional costs](#copy-loop-and-frame-costs) on the
canonical development words. The [stack argument analysis](#copy-stack-arguments)
also runs on the independent decode to protect private counters. Production admission still
needs the slot decoder, full profile, proof checking and metatheory.

## Payload flow on installed calls

Both certificate commands also run the [payload trial](../../docs/implementation/contracts/production-admission.md#payload-flow-through-installed-copy-calls).
The trial profile binds the interpreter, stack records and the
[argument analysis](#argument-origins-across-branches).
Regenerate earlier certificates for the new format.

The [interpreter](../vos/tal_copy_flow.py#Machine) starts from the
[checked client and switcher](../vos/roster_copy.py#inspect) arguments and
grants. It uses the certificate reader's independent decode, including
the entry jump. It evaluates public scalars at RV64 width and keeps each payload
byte symbolic. A byte can pass through a byte mask, staging store and
reload. Using it as an address, condition, arithmetic input or public
result fails. Each call has its own stack and return links. Reads require
an initialized cell of matching width and kind. Writes invalidate any
overlapping cell. The adapter checks the grant, alignment, access direction
and ring field on every external effect.

`payload_flow` gives the path digest, instruction count, stack peak,
capability traffic, ordering fences and external access counts for each call.
Each fence must order the expected groups of external effects with the
declared predecessor and successor masks. For the
recorded public arguments the delivered byte must be the original symbol.
The interpreter substitutes the recorded value only when comparing with
captured effects. The [standalone controls](../tests/test_tal_copy_flow.py)
compare both translated instruction paths and external traffic with Sail.
They also run separate generated inputs across wrap, full and duplicate
submissions and the declared payload limits. Larger payloads use synthetic
grants. The [adapter controls](../tests/test_tal_copy_adapters.py) supply
separate request arrays with tagged sources and distinct result and signal
cells. They check delivery after mixed refusals, arm and recheck on empty
and occupied rings, and ordered device accesses across the identity space.
Only the synthetic batch adapter permits tagged request loads outside the stack.
These synthetic cases have no target verdict. Neither this serial replay nor
the static cost bound establishes all-path safety or constant time.

## Argument origins across branches

Both [signed replay commands](#signed-copy-certificate-replay) report
`argument_origins` for every public export and the installed entry jump.
Each row counts distinct instructions, conditional branches, return sites
to the caller and instruction locations distinguished by their call stack.
It hashes the sorted instruction offsets as little-endian four-byte integers.
The site counts must match the reconstructed instruction inventory.

The [offline analysis](../vos/tal_copy_origins.py#check) follows both edges
of public tests. It tracks which argument supplied a pointer, follows
private spills through direct calls and drops incompatible facts at joins.
The initializer's unsigned guard and the masked cursor calculations bound
the slot index. Batch cursors must advance by one element before the next
iteration. A staging or delivery store needs a payload byte. A branch,
effective address, metadata field or public return cannot use one.
The [controls](../tests/test_tal_copy_origins.py) change decoded operations
and regenerate the structural certificate before testing these rules.

The producer computes a fixed point under the
[argument and length assumptions](../../docs/implementation/contracts/production-admission.md#copy-arguments-across-branches).
The first rejected path stops replay. The site count covers possible paths,
including unexecuted alternatives. Only the separate payload replay checks
the order and values of the observed effects.

The [length check](../../docs/implementation/contracts/production-admission.md#length-bounds-in-the-installed-copy-service)
uses the ring declaration's maximum payload. It checks that every return
of the compiled limit helper writes a literal within that bound. Only the
successful unsigned comparison can establish the bound on the saved
submission length. An overlapping write kills the fact. For an incoming
slot, the reader assumes a valid length and checks that every public
writer preserves that invariant. The initializer writes zero. Every
arrival at the staging loop header must justify the length register,
including after the latch. Each export reports its
`bounded_staging_contexts`. This check assumes disjoint argument objects
and no conflicting mutation.

The [selector check](../vos/tal_copy_origins.py#_selector) also compares
the exact return for each declared operation and a symbolic input for
all remaining values. It permits that symbol only in copies and equality
comparisons that cannot split the remaining class. The result for that
class must be zero.

The [submission check](../../docs/implementation/contracts/production-admission.md#request-identity-through-the-copy-guards)
follows the request number, operation, extent and length from the ABI or
current batch element. Only the matching operation and length may reach
the selector and comparison. The reader also checks the operation count
and source extent tests. The batch latch drops the previous request's
field identities and payload pointers. The slot stores must use the
request number and the length that passed both bounds.

The [staging reader](../vos/tal_copy_induction.py#check_staging) recognizes
the compiled source and destination checks and the transfer from source
byte `i` to destination byte `i`. It checks both return values. The take
path must supply the caller's capacity and destination and return length
and request fields from slot metadata. These checks assume valid live
extents and stable inputs.

For [take](../../docs/implementation/contracts/production-admission.md#the-acquired-take-slot-and-its-capacity-guard),
the single consumed cursor supplies every slot index. The mask and stride
must match the installed ring. The unsigned capacity test must compare the
length in that slot with the caller's capacity. Only the successful edge
can establish the capacity fact required at the staging call.

The [live request scan](../vos/tal_copy_window.py#check) follows the
adapter's fenced cursor snapshot through the validity, generation and
occupancy checks. It checks each comparison against the request number
of the slot at the consumer cursor plus the loop index, modulo capacity.
On a match, both caller and callee must return failure before publication
or notification. On exhaustion, the producer cursor selects the slot.
The [wrap controls](../tests/test_tal_copy_flow.py#_wrapped_window)
exercise every match position in a maximal non-full window at both
placements. The [scope](../../docs/implementation/contracts/production-admission.md#the-live-request-window-at-submission)
assumes serialized access. Concurrent ownership and lifecycle proofs remain open.

The [cursor reader](../vos/tal_copy_window.py#_cursor) checks the two
private updates against that same view and occupancy helper. Every
successful snapshot return follows the corresponding update call.
The adapters check the result before publishing the cursor. The
[slot cases](../vos/tal_copy_flow.py#lifecycle) use fresh synthetic
inputs under the original data grants at slot and cursor wrap. Each
case checks the ordered reads, writes, result and fences. The
`payload_flow.synthetic_slot_cases` counts cover both decisions for
each operation. Only `payload_flow.calls` compares the three recorded
calls with the signed installation.
[Scope and assumptions](../../docs/implementation/contracts/production-admission.md#publication-and-consumption-at-wrap)

## Public copy adapters

The [batch check](../vos/tal_copy_window.py#_batch) matches the unsigned
entry limit against the ring declaration and follows each result and
signal from the nested submit to its own output array. The private
signal word starts at zero on every iteration, including after a
successful request. A failed submission still advances all three array
cursors. The [activation check](../vos/tal_copy_window.py#_activation)
checks the default generation, refusal before reset, header writes,
slot initializer entry and the fenced arm and empty recheck.

Both [certificate commands](#signed-copy-certificate-replay) bind the
device declarations, model configuration and resolved interrupt words.
The [interrupt check](../vos/tal_copy_window.py#interrupts) requires a
nonzero identity below the device limit. It checks the signal guard,
both barriers, exact store operand, pending bit selection and refusal
values. The report gives the checked limits in `adapter_limits`.
The [altered instructions](../tests/test_tal_copy_origins.py#_decisions)
get fresh structural certificates. This check recognizes the reviewed
scalar lowering and assumes the caller supplies the declared grants.

The [batch comparison](../vos/tal_copy_batch.py#compare) reports
`synthetic_batch_schedules` for two submissions overlapping one take
and rearm. It counts each combination of successes and refusals, including
two signals when the consumer arms between exchanges. Each representative
executes both notifications and polls a modeled pending word. The
[reduction test](../tests/test_tal_copy_adapters.py#_reduction) compares
complete memory and outcome counts with direct enumeration for a live
duplicate followed by a fresh identifier. The [trial conditions](../../docs/implementation/contracts/production-admission.md#batches-and-interrupt-requests-in-the-installed-copy-service)
keep these effects separate from the signed target observations.

## Detached argument records

The [reader](../vos/tal_copy_origins.py#check) visits exports in name order
and blocks in breadth-first order, taking the branch target before fallthrough.
Calls push their instruction address and returns pop it. A block reached
with a different call stack gets a separate entry record. The report counts
these blocks and their outgoing edges. The outer return has no successor.

Each entry records differences from the first incoming state or the initial
ABI. A count precedes strictly increasing location indices, each shifted
left one bit. Registers use their number and stack byte offset `-n` uses
`31+n`. A clear low bit removes a fact. A set bit widens a constant,
bounded index, length or identified public field to a public scalar of
the same width. No change may invent
a pointer, forget a secret's classification while keeping its value, or
refer to a missing location.

The reader checks every incoming edge against the supplied entry, even
when it already visited the block. It runs the decoded transfers once per
context under the [argument replay contract](../../docs/implementation/contracts/production-admission.md#detached-copy-argument-states).

## Detached stack records

The [stack reader](../vos/tal_copy_stack.py#check) starts at the exported
routines and the remaining private prologues in increasing address order.
It checks the signed entry jump separately. It visits blocks in breadth-first
order, taking fallthrough before a branch target. A call pushes its address.
A return with a caller resumes at the next word of that caller. The producer
computes a fixed point. The reader checks each block once per call stack and
requires every incoming state to justify that block's claims, including
returns and loop back edges. The traversal allows up to 65,536 instruction
steps and 32 pending calls.

One record per visited block and call stack gives a count followed by
strictly increasing changes from the first incoming state. The location is
the same register or stack index used for [argument records](#detached-argument-records),
shifted left two bits. The low bits specify the change.

| Low bits | Effect |
| --- | --- |
| 0 | Forget initialization of one stack byte. |
| 1 | Drop a known integer. |
| 2 | Mark a register or aligned cell in an active frame as a possible stack pointer with unknown bounds. |

An unknown pointer cannot be used as an address or stored outside a private
spill. Even a predecessor carrying no stack pointer must allow this marker
when another path supplies one. No incoming pointer can be silently dropped
at a join. The [controls](../tests/test_tal_copy_stack.py) compare the reader
with the inference rule on small states and require identical records on both
compiled placements. The [signed replay](../tests/test_tal_copy_wire.py)
disables both searches. These checks retain the [stack trial's assumptions](../../docs/implementation/contracts/production-admission.md#detached-stack-argument-states).
