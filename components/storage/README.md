# Storage executable boundary

[node_image.c](src/node_image.c) supplies M5.3d's first concrete node-image codec.
It serializes a bounded unsigned-64-bit key/value instance of
[ExecutableIndex.v](../../proofs/ExecutableIndex.v)'s `ENode`: a leaf contains ordered
key/value entries, while a branch contains separators and child arena addresses.
The codec preserves entry order and validates local node shape. The
[tree-image reader](tree-image.md) checks key order, separator ranges, leaf
depth and whole-tree admission.

[The public header](include/vos_node_image.h) owns the bounds and API. Composition
supplies fanout, arena capacity and an exact block length large enough for a full
leaf. Empty leaves and single-child branches preserve the reference's local
shape, which has no minimum occupancy. Child addresses and node identity must fit
the declared arena. Encoding and decoding refuse before changing output. Callers
supply disjoint input and output objects.

The canonical format begins with `VOSNODE1`, followed by little-endian kind and
count (`uint32`), node identity and generation (`uint64`). A leaf stores each
key followed by its value; a branch stores its separators followed by its child
addresses. These payload words are little-endian `uint64`. Unused block bytes are
zero and a decoder refuses nonzero padding, an unknown format, wrong length,
wrong expected identity or generation, invalid shape or out-of-arena references.
Unused decoded array cells are zero. In-memory unused cells do not enter the
encoding. `vos_node_derive_nonce` and `vos_node_decode_nonce` provide the
canonical 96-bit (12-byte) coordinate-derived AES-GCM nonce bijection over
`(domain_epoch, kind, node_id, generation)` (R-10-022a), packing the 64-bit
generation, 24-bit arena node identity, 7-bit domain epoch and 1-bit node kind
so parent branch slots need not store a separate 12-byte nonce per child.

The identity checks in `node_image.c` alone provide no cryptographic
authentication: a storage caller must authenticate each block against its
independent parent/root evidence before using it, as implemented by
[crypto_core.c](src/crypto_core.c) and [storage_publish.c](src/storage_publish.c)
below. The numeric key/value instance remains bring-up source rather than the
final variable-width object-key representation, and purecap Sail target execution
and full Gallina index-refinement closure remain open under
[the recovery contract](../../docs/implementation/storage-recovery-policy.md).

[The typed-entry codec](typed-entry.md) separately encodes the complete six-word
L2 key in order-preserving bytes and an inline extent descriptor with full AEAD
tag, nonce coordinates and keyed digest. Its geometry calculation refuses the
numeric instance's undersized blocks. `python tools/run.py test --only
storage_typed_entry` compares generated full-width tuples and extents with an
independent byte oracle. [The bounded typed-node codec and readers](typed-entry.md#typed-node-and-routing-contract)
store these full entries inline, route all six key components and distinguish
full-tree admission from a root-to-leaf read. `python tools/run.py test --only
storage_typed_tree` checks independent canonical bytes, retained roots, complete
extent results, structural refusals and compiled defects. [The typed candidate updater](typed-entry.md#bounded-typed-candidate-insert-and-replace) and
[bounded typed lazy deletion](typed-entry.md#bounded-typed-candidate-delete) stage
single-key inserts, replacements and Rodeh-style lazy CoW deletions with
empty-subtree pruning and single-child root collapse, verifying the resulting tree
while preserving retained roots. Additive `vos_storage_typed_*` APIs in
[vos_storage_publish.h](include/vos_storage_publish.h) and
[storage_publish.c](src/storage_publish.c) join those `VOSTYP01` nodes and
`VOSEXT01` extents to authenticated AEAD/HMAC publication, crash cuts, reopen,
lookup, compaction and hash-checked extent reads across both domain instances;
the production variable-width format, C/Gallina refinement and target execution
remain M5.3d/M5.4 work.

`python tools/run.py test --only storage_node_image` discovers the focused
behavioral module. Its native C cases run on Linux, including Host CI's Ubuntu
runner; Windows still checks the pure byte oracle. The
[native seam](host/node_image.c) lets that module compare encoded bytes with an
independent Python byte oracle, decode independently generated blocks, and check
malformed inputs without changing caller outputs. Compiled behavioral mutations
must fail their specified controls; a compile failure supplies no mutation kill.

[The tree-image reader](src/tree_image.c) now joins those blocks to bounded
numeric lookup under [its read contract](tree-image.md). `vos_tree_lookup`
checks the entire reachable tree before returning a value or a true miss,
including key ordering, strict separators, child ranges, exact shared leaf depth
and finite work limits; `vos_tree_lookup_path` provides the $O(\log_B N)$
runtime query path (R-10-022a), validating only the root-to-leaf path (`height + 1`
node decodes) and its inherited `[lower, upper)` brackets without walking
off-route subtrees.
Retained roots can share nodes with different expected generations. Empty leaves
and single-child branches retain the reference's local shape; repeated empty
children remain admissible within the declared reference-visit budget. Structural
refusal and key absence have distinct results, and refusal preserves caller
output even when a valid query branch was already visited.

The caller still authenticates and freezes each reachable block and its expected
generation before use. This C seam supplies no authentication, update algorithm,
refinement theorem, publication/reopen or executable compartment product.
`python tools/run.py test --only storage_tree_image` runs its independent byte
and routing witness on both platforms; Linux also runs the compiled map,
retained-root and refusal campaign and executed behavioral controls. The native
campaigns run on Host CI's Ubuntu runner.

[The numeric copy-on-write updater](src/tree_update.c) adds insertion,
replacement, leaf/internal/root splits, single-pass sorted-batch CoW updates
(`vos_tree_insert_batch`, R-10-004), Rodeh-style lazy CoW deletion
(`vos_tree_delete`, R-10-010), path-local $O(\log_B N)$ CoW updates
(`vos_tree_insert_path`, `vos_tree_insert_batch_path`, `vos_tree_delete_path`,
R-10-022a), canonical history-independent bottom-up compaction
(`vos_tree_compact`, R-10-021), and $O(1)$ birth-generation snapshot-reclamation
checks and deadlist partitioning (`vos_tree_can_reclaim_node`,
`vos_tree_classify_reclaim`, R-10-010) under
[its candidate-update contract](tree-update.md), mirroring
[ExecutableIndex.v](../../proofs/ExecutableIndex.v)'s proved `insert_gate`,
`delete_gate`, `insert_batch_gate` and history-independent `compact_gate`. It
fully admits the retained tree in its strict append-only APIs and preserves the
prior allocated prefix. The authenticated storage owner uses path-local reuse
APIs and a separate source/destination `vos_tree_compact_into` for full-arena
compaction. Reusable nodes are reclaimed; snapshot-owned nodes remain pinned.
Arena exhaustion, depth or visit limits and invalid
input refuse without publishing a root. Failed appends may occupy the unused
suffix until its next attempt. The caller still owns authentication, stable
inputs and actual publication. Relational C-to-Gallina lowering, durable nonce
and checkpoint ordering on target, persistent target reopen and two-instance
target integration remain open.

`python tools/run.py test --only storage_tree_update` checks an independent
full-width byte boundary and C-to-Gallina `VOSNODE1` translation unit on both
platforms. Linux additionally compares generated insertions, replacements,
splits, lazy deletions, sorted-batch updates, retained snapshots and
history-independent compaction with independent maps, translates the compiled C
updater's `VOSNODE1` arena bytes directly into Gallina (`ExecutableIndexComparison.v`)
to verify exact structural and logical-map agreement (`eq_refl` and `rocqchk`)
with [ExecutableIndex.v](../../proofs/ExecutableIndex.v)'s `published`, `read_gate`,
`insert_gate`, `delete_gate`, `insert_batch_gate` and `compact_gate` (plus a
tampered-value negative control), exercises split/resource refusals and executes
compiled behavioral controls.

[The crypto-core compartment](src/crypto_core.c) and
[its public header](include/vos_crypto_core.h) implement the self-contained C11
cryptographic primitives required by M5.3d and Q44: FIPS 180-4 SHA-256,
FIPS 198-1 HMAC-SHA-256, FIPS 197 AES-128/192/256, NIST SP 800-38D AES-GCM
96-bit-nonce authenticated encryption and constant-time tag verification
(matching [Sha256.v](../../proofs/Sha256.v) and [AesGcm.v](../../proofs/AesGcm.v)),
domain-separated purpose-key derivation (`aead_key`, `dedup_key`, `commit_key`,
R-10-015, R-10-023), deterministic within-domain `vos_crypto_core_keyed_digest`
with cross-domain incomparability (R-10-016), RoT monotonic `Fresh` epoch
sealing and verification (`vos_crypto_core_seal_epoch`,
`vos_crypto_core_verify_epoch`, R-10-013c, R-10-013e), and BFU/lock/crypto-erase
key zeroization (`vos_crypto_core_lock_domain`, `vos_crypto_core_crypto_erase`,
R-10-014, R-10-032).

The bounded crypto core uses table-free AES substitution and caches expanded
round keys and the GHASH subkey in each unlocked slot. Lock and erase wipe that
material. Fresh seals bind the full state digest and key epoch, with per-slot
seal histories and a shared monotonic epoch allocator. Sealed identities survive
lock/erase; rebinding a sealed slot or aliasing its identity requires a separately
authorized retirement/rotation protocol and is refused by this bounded API.
`python tools/run.py test --only storage_crypto` checks independent generated
AES/GCM vectors, interleaved seals, digest substitutions and key/cache lifecycle
controls. Target constant-time and masking remain open.

The [scalar erase adapter](src/crypto_erase_target.s) requires a tagged,
unsealed store capability covering the complete C core object at its cursor.
It narrows that authority to the selected slot or slot array before the first
byte store. In ten focused Sail cases, one-slot and all-slot erasure issued
exactly 384 and 1,536 stores of a single zero byte and cleared the affected
tags. A rounded containing capability also passed. Invalid slots, null,
sealed and read-only capabilities, and grants missing part of the core returned
refusal without changing core bytes or tags. The Q39 compiler emits the layout
selector. Protected entry and installed slot authority remain open.
[Qualified core-bound erasure replay](../../docs/implementation/retained-evidence/m53d-crypto-core-authority-20261204/manifest.json), SHA256 `ef9ab894152179566bf5e28babf7482c757896a0e2882d0081e9015fa9e4405f`.

The [crypto C source](src/crypto_core.c) now lowers as a whole with
`VOS_STORAGE_TARGET`. Its scalar route clears the declared fields of the
schedule, slot, core and hash state. The [slot layout](include/vos_crypto_core.h)
names the last four bytes so the wipe covers the entire stride. The native
route keeps its volatile byte stores. Both routes pass the native epoch and
cache controls. A compiled omission of the typed round-key clear fails.

The [resident exchange](resident-reads.md#typed-receipt-replay-on-purecap)
supplies the emitted assembly for the C slot-clear check. A focused Sail
simulator with matching model inputs ran the same assembly with tagged
granules across the entire test object. Locking slot one cleared exactly
384 bytes and all 48 tags. Erasing the domain array cleared exactly 1,536
bytes and all 192 tags. Slot four refused without a write to the object.
These checks cover this assembly and the supplied live core. Ordinary
typed stores still require final-code checks after optimization. Temporary
buffers, registers, spills and caller frames retain their
[erasure obligations](../../docs/spec.md#r-05-126d).
[Typed crypto slot erasure on source-bound Sail](../../docs/implementation/retained-evidence/m53d-typed-crypto-erase-20261224/manifest.json), SHA256 `4eeef1bab4731dfadcfd7df015dc7599f9a6b0a9ccec872de3f2400f2a7e54ff`.

### Independent base-image reads

#### Purecap reader acceptance

For the first isolated reader in M5.3d, run `boot probe-integrity` with
the qualified compiler and a source-matched Sail build. Export exact
reopened replies from both instances of the [native exercise](host/storage_integrity.c)
and the independently selected root after commit and after failed health.
Use a bounded checked-set fixture and the native signed-root policy. Keep
the boot root and requested address in separate read-only grants from the
untrusted path and objects. Invoke the compiled [reader](src/storage_integrity.c)
without system authority. Call SHA-256 through a separate entry with a
private stack and narrowed input and digest grants.

For each volume require the exact descendant through both selected roots
and refuse a changed checked-set digest, changed parent, changed leaf,
substituted root or target, missing link, depth exhaustion and insufficient
capacity. Check executed words, call arguments, hash inputs and results,
reader status, every public output store and stack clearing. A refusal must
make no output or length store, including transient stores. Bind the
report to sources, native export, compiler, image, simulator and trace.
This experiment leaves the signing policy, typed publication, reopen,
health transition and selection on the host. Installed kernel transfers,
measured boot and proof correspondence retain their production owners.

Run this from the checkout root with a fresh output directory.

```console
python tools/run.py boot probe-integrity --build BUILD --ccomp CCOMP --out out/integrity
```

`CCOMP` is the [retained Q39 compiler](../../tools/vos/compiler_provenance.py#q39_lock).
For a shared focused simulator, add `--build-source CHECKOUT` identifying its
original checkout. The [case generator](../../tools/vos/storage_integrity_cases.py#publish)
uses the assembled reader and scalar profile identities in a synthetic checked
pair. It checks both native exports against independently encoded objects
and hashes. The native compiler controls also export the path from the
relocated package below.

The [PIO sender](../../tools/vos/storage_integrity_pio.py#build) reads the
untrusted witness and objects from the [modeled block device](../../interfaces/block-device-contract.md#bus-access-and-authority).
Each case occupies a single 320-byte sector containing a short witness
and up to three opened object prefixes. This is a transport fixture.
Typed ciphertext, checkpoint authentication and volume reopening stay
with the native publisher. The [resident read campaign](resident-reads.md#protected-reads-from-both-modeled-volumes)
exercises protected decryption separately.

The ELF starts with zero bytes in every staging window. A serialized
sender runs under a separate sentry without system-register access.
It receives a sector number, a capability for the device registers and
data window, and a writable capability for just the current staging
window. It checks the geometry, reads the sector, scatters the words to
the reader's in-memory layout, acknowledges the command and drops both
grants. The [transport observer](../../tools/vos/storage_integrity_pio.py#verify)
checks register order and every read and staging write against the
expanded native replies and refusal cases. The target observer also
checks fences around MMIO and register clearing before the switcher
passes read-only grants to the reader. Block numbers carry no authority
over the selected boot root or requested object.

The [bridge](test/integrity_target.c) lets the compiler pass the reader's
ninth argument on the bounded stack. The [linker](../../tools/vos/storage_integrity_target.py#_reader)
substitutes the [SHA-256 import](test/integrity_import.s) for a refusing C
definition. The [switcher](../../tools/vos/storage_integrity_target.py#_controller)
gives the reader and crypto code separate sentries and stacks. The crypto
entry receives only a read-only object copy, its length and a digest buffer.
The [observer](../../tools/vos/storage_integrity_target.py#_Observer) checks
the code bounds, return links and cleared registers at each call. It derives
each reader and crypto store from the retired instruction and live registers,
then checks its address, width, tag and value against the memory effect.
These checks cover the tested image with an assembly import adaptation.
They leave the C-to-machine correspondence obligation open.

The [isolation controls](../../tools/vos/storage_integrity_target.py#_controls)
replace the first instruction at one entry per image. A byte store to the
boot root, target, witness, objects or SHA input must raise a store permission
fault. A read of the switcher's private MTDC register by either service must
raise a system register access fault. The [terminal trace](../../tools/vos/storage_integrity_target.py#_terminal)
checks the saved PC, capability fault and register, clears the saved fault
capability and checks every subsequent effect. The sender controls try
to read MTDC and store to the independently supplied boot root through
the staging grant. Two device controls keep the ELF unchanged, remove the
last sector or delay completion beyond 64 polls and require refusal before
reader entry. The timeout leaves the pending device command to reset.
Normal and fault exits clear
both stacks, the switch frame and MTDC before reporting. A write to a special
register uses a general register holding zero because a `cnull` source
suppresses the write.

The initial Q39 and Sail run at `0f2b0d6d8` used preloaded replies.
Its [PIO successor](#pio-delivery-after-typed-deletion) checks the same
paths with a separate sender.

[Isolated integrity reads on both reopened stores](../../docs/implementation/retained-evidence/m53d-integrity-reader-20261229/manifest.json), SHA256 `38f7493ca95bf57779c5cac92b56d8a1c98bac8ae744df605457e552d3cccca2`.

#### PIO delivery after typed deletion

After the native health check selects fallback, the
[deletion campaign](host/storage_integrity.c) removes the successor object
on each volume. Each trial starts with the same acknowledged store.
The [rollbackable recovery policy](../../docs/implementation/storage-recovery-policy.md#selected-policy-and-implementation-criteria)
requires a complete transaction after a cut. The fixture keeps the extent
ciphertext separate and reopens a new store from the saved typed medium.

Cuts after reservation, during journal publication and immediately before
checkpoint publication retain the successor. After checkpoint publication,
both the cut before acknowledgment and the acknowledged delete recover a
missing successor. In all trials recovery preserves the generation
reservation. Looking up the deleted key must leave the filesystem reply
unchanged even with the earlier ciphertext still available.

The [export comparison](../../tools/vos/storage_integrity_cases.py#campaigns)
checks generation, acknowledgment, reservation and every recovered object
against the acknowledged path. The second Sail run uses these replies
with the same sender, reader and crypto code. It varies the trusted request
and the sector contents. A probe under the previous successor root must
refuse both a missing object and a complete shorter path rooted at its
parent. Only the independently supplied fallback root authorizes that
shorter path. These probes test the reader under both root inputs. The
target does not select a boot slot or publish the deletion.

At `ecd09b0a6`, the focused Q39 and Sail runs completed the original
24 cases in 2,838,954 retirements and the 24 recovery cases in 2,086,424.
Both ended at HTIF 0. The observer checked 84 protected SHA-256 calls.
All 26 refusals left the output and length untouched. The nine isolation
controls trapped with cause 28 and reached HTIF 111 after cleanup.
The geometry and timeout controls stopped before reader entry at HTIF 91.

[Integrity reads and deletion recovery on the modeled PIO device](../../docs/implementation/retained-evidence/m53d-integrity-pio-20261230/manifest.json), SHA256 `9ea001e0cfe6493f30aa7d6c726ac95f528793a69801eb40ae9d10a69a4ed197`.

#### Native reader and typed handoff

The [contained extent adapter](src/storage_base_extent.c) opens an
authenticated typed extent into a bounded, pointer-free reply. The
[integrity reader](src/storage_integrity.c) treats the reply as untrusted
when deciding whether to return a base object. Its [caller](include/vos_storage_integrity.h)
supplies the boot root, requested address and walk bound separately from
the replies and the untrusted path witness. The reader has no store,
transaction, key or counter argument.

For each object, the reader copies the declared span into a private buffer,
checks its SHA-256 address and decodes the exact `VOSTXOB1` record there.
It follows a witness step only when that hash occurs in the authenticated
parent's ordered child list. The final address must match the request.
Refusal leaves both the caller's length and the entire output unchanged.
This follows the [runtime path contract](../../docs/implementation/contracts/object-transactor.md#path-local-runtime-reader).
The reader cannot establish the availability of an unrelated subtree.

The [native exercise](host/storage_integrity.c) selects the higher of two
signed roots with the [bounded transactor](../transactor/README.md#components-and-invariants).
It publishes and reopens typed extents separately on the system and user
volumes. Each run checks slot and domain substitutions, reads the selected
descendant and refuses an authenticated object from the older image.
It also changes an authenticated parent after delivery to route to that
object. A relocated package supplies the [checked generation](../transactor/README.md#generation-and-checked-packages)
after host slot readback. Each volume carries the successor root object
in its own typed extent. The test reads through the signed root after
commit, changes the checked-set digest in the delivered root and requires
refusal, then fails health and checks the predecessor read. The separate
native DAG and trusted selector are fixtures. Generated paths vary depth
and sibling count independently and compare returned bytes with the
transactor's path reader.
Run `python3 tools/run.py test --only test_storage_integrity` in Linux or
WSL for the [compiler and mutation controls](../../tools/tests/test_storage_integrity.py).
Clang compiles the full native path at `-O2`. The GCC sanitizer build
keeps calls in the [publisher](src/storage_publish.c) with `-fno-inline`
because inlining the checked frame loop produces a zero-size destination
diagnostic. The reader and the other units keep the standard sanitizer flags.

The native calls assume stable, disjoint inputs for the duration of the
handoff. Both volumes exercise the same contained code with fixture keys
and a caller-held root. The runs grant no production slot authority. The
[installed role split](../../docs/implementation/contracts/production-admission.md#storage-role-decision-still-owed)
still needs an authenticated boot binding, isolated code and data grants,
protected crypto calls and checks that every runtime read passes through
the verifier. The existing development roster remains unchanged.

### Storage calls to the crypto core

[The storage-facing declarations](include/vos_crypto_client.h) make the
crypto core an opaque type. The storage publication and resident-read code
query active domain identity, key epoch and cache context through the core.
The query also reports whether that domain has a seal and whether the trusted
counter has capacity for another one. When reopening, storage obtains the
current epoch and root only after the core authenticates the exact proposed
region, version and state digest. The native controls cover slot isolation,
lock and unlock, counter exhaustion, and unchanged outputs on refused recovery.
The native harness passes a pointer to its local crypto core. The required
target sentry, capability wiring and separate installed crypto-core compartment
remain open under [the boot-roster contract](../../docs/implementation/contracts/boot-roster.md#2-the-roster).

#### Protected digest calls

An [assembly client](test/digest_client.s) calls the compiled
`vos_crypto_core_keyed_digest` through a [depth-one switcher](test/digest_switch.s)
using [scalar sentries](../../docs/implementation/contracts/purecap-abi.md#4-calls-and-returns).
The trusted test bootstrap gives the client a read-only input, a 32-byte
reply buffer and two kernel sentries for invocation and completion. The
switcher checks the caller stack and return link, assigned slot, exact
length and both buffer capabilities. Only the crypto compartment receives
the read-only grant over a 2 KiB test core containing both public fixture
slots. The caller and crypto code run without system-register access.

On a source-bound Sail simulator, both slots reproduced the
[resident exchange](resident-reads.md#typed-receipt-replay-on-purecap)
digests for the 39-byte payload and 164-byte receipt. The trace checks
the executable words, register transfers, selected slot reads, every input
and reply byte, the hardware return link and clearing of the 4 KiB service
stack and activation frame. Selecting the other slot, adding one to the
length or substituting the input grant for the reply ended each call at
its rejection branch with HTIF 91. None entered crypto or accessed the
input, key or reply bytes.

The fixture preloads public test keys and uses a separate image per call.
The [resident owner](resident-reads.md#protected-calls-during-purecap-resident-completion)
uses the same test keys in its protected calls. Boot provisioning remains open.
[Protected crypto digest calls](../../docs/implementation/retained-evidence/m53d-protected-digest-20261224/manifest.json), SHA256 `f18fd29e6aa7a094329a8e090b36d26358b8917bb39108c9d04bcfdf7394749b`.

#### Live protected storage and crypto-core join

[The target join runner](../../tools/vos/storage_target_join.py) exercises the
Q39 `qual-v2-1` compiled `crypto_core.c` and switcher call path on the shared
focused Sail simulator across both `slot 0` and `slot 1` (8 cases total: 2 passing
calls completing in `162,352` retired instructions with `1,552` scrubbed granules
zeroed, and 6 tamper controls—wrong slot, length+1, and output-grant
substitution—each terminating at HTIF exit `91` with `512` granules zeroed and
no reply digest). These assembly client cases cover the digest entry.
[Protected calls from the resident owner](resident-reads.md#protected-calls-during-purecap-resident-completion)
also use the live domain binding. The installed tree, private key provisioning
and production admission remain open under the
[storage and resident work items](../../PLAN.md#dispatch-view).
[Live protected storage and crypto-core Sail join](../../docs/implementation/retained-evidence/m53d-q44-live-protected-join-20261225/manifest.json), SHA256 `59f5ededa3855fc1f6ec2f626a94392a4d17fc0db3e7bda295ad0b35926118e3`.

### Authenticated publication and reopen

[The early publication and reopen producer](src/storage_publish.c) and
[its public header](include/vos_storage_publish.h) join `node_image.c`,
`tree_image.c`, `tree_update.c`, `resident_reads.c` and `crypto_core.c` under
[the recovery policy's early executable publication checkpoint](../../docs/implementation/storage-recovery-policy.md#early-executable-publication-checkpoint):

- `vos_storage_reserve` persists the monotonic key-wide nonce reservation record
  before any node block or journal frame is sealed with that generation's
  coordinate-derived AES-GCM nonce (R-10-022a, F-458), refusing exhaustion
  without wrapping or rolling back consumed reservations.
- `vos_storage_stage` starts from the authenticated private arena, executes the
  bounded CoW B+ tree candidate update (`insert`, `insert_batch`, `delete` or
  `compact`) alongside snapshot-aware deadlist classification, and seals each
  allocated or reused node block and redo journal frame with coordinate-derived AES-GCM
  and domain-separated keyed digests without mutating the committed root.
- `vos_storage_publish` binds the ordered redo payload manifest, per-block AEAD
  metadata, root digest and optional `Fresh` state into the HMAC-signed
  checkpoint before acknowledgment or journal reuse (R-10-002a, R-10-013c),
  supporting deterministic crash-cut injection (`VOS_STORAGE_CUT_AFTER_RESERVE`,
  `VOS_STORAGE_CUT_MID_PAYLOAD`, `VOS_STORAGE_CUT_BEFORE_CHECKPOINT`,
  `VOS_STORAGE_CUT_BEFORE_EPOCH_SEAL`, `VOS_STORAGE_CUT_BEFORE_ACK`).
- `vos_storage_reopen` discards volatile store state, verifies the durable nonce
  floor, independent checkpoint slots and `Fresh` epoch root (R-10-013e), finalizes
  a pending `Fresh` checkpoint only when the RoT independently seals its exact
  state and otherwise selects the prior valid checkpoint (R-10-013c), replays complete committed redo prefixes
  idempotently while discarding uncommitted suffixes and refusing torn/corrupted
  committed frames (F-460), and reconstructs the authenticated arena.
- `vos_storage_retain_snapshot` binds the pin to the active checkpoint and
  persists it in both checkpoint slots before acknowledgment when the store
  has an attached persistence callback. A reserved transaction excludes new
  pins. A repeat can return immediately when both slots authenticate the pin.
- `vos_storage_verify_resident` supplies Q44's real `vos_resident_verifier`
  callback for `vos_resident_complete` (R-10-006a, R-10-006b, R-10-001),
  checking the domain-separated object digest and verifying `(object_id, root, version)`
  membership in the store's authenticated B+ tree without mutating common
  owner state.
- `vos_storage_admit_resident` records authenticated membership in an owner-held
  receipt. `vos_storage_verify_admitted_resident` authenticates the resident
  bytes against that receipt while the checkpoint stays byte-identical.
  `vos_storage_verify_retained_resident` also handles a pinned rollbackable
  user-data predecessor under the [resident receipt
  boundary](resident-reads.md#authenticated-storage-and-crypto-verifier-join).
- `vos_storage_encode_blkdev_medium`, `vos_storage_decode_blkdev_medium`,
  `vos_storage_encode_blkdev_image`, `vos_storage_decode_blkdev_image`,
  `vos_storage_reopen_blkdev_image` and `vos_storage_apply_block_tear` map
  `struct vos_storage_medium` onto the modeled block device's 8192-byte
  (`64` blocks of `128` bytes) medium and 32-byte `"VOSBLK01"` persistent image
  header ([interfaces/block-device-contract.md](../../interfaces/block-device-contract.md)),
  with [the C++ `blkdev::image` join harness](host/storage_blkdev_join.cpp)
  linking `storage_publish.c` and `crypto_core.c` directly to
  [model/c_emulator/blkdev_image.cpp](../../model/c_emulator/blkdev_image.cpp).

`vos_storage_attach_persistence` connects those operation boundaries to actual
host-image writes: nonce reservation, complete redo, pending checkpoint, seal,
arena application and mirrored acknowledged checkpoint. The host adapter uses
packed bytes and writes changed logical blocks, with no whole-image rewrite on
each step. The undeployed `VOSCHK03` checkpoint keeps derived epoch evidence as
canonical zero on disk; recovery reconstructs it from the independent RoT seal,
so sealing does not tear a rewrite of the pending checkpoint. Older checkpoint
formats refuse. The bounded numeric instance records one region's permanent
Fresh-key membership, rejects rollbackable replacement/deletion of those keys,
and enforces increasing Fresh versions before reserving a nonce.

`python tools/run.py test --only storage_publish` checks the Python SHA-256,
HMAC-SHA-256 and domain-KDF oracle on both platforms; Linux additionally builds
and runs [the native C harness](host/storage_publish.c) and
[the `blkdev::image` join harness](host/storage_blkdev_join.cpp) across NIST
test vectors, all five crash cuts, `"VOSBLK01"` image header/geometry
validation, `verifiedos-blkdev-receipt-2` SHA-256 chaining across writer close
and reader open, non-prefix reset bit tears (`(old & ~m) | (new & m)`),
swap/rollback refusals, two-instance (`system-integrity` and `user-data`)
execution over the shared numeric and typed (`VOSTYP01` / `VOSEXT01`) L1 index
bodies (R-10-003), hash-mismatch refusal before returning extent bytes
(R-10-001), and Q44 resident-read completion with zero common per-read writes,
and kills compiled behavioral mutants across `crypto_core.c` and
`storage_publish.c`. `python tools/run.py test --only resident_correspondence`
runs [the native C-to-Gallina correspondence harness](host/resident_reads_correspondence.c)
and checks exact equivalence against [ResidentReads.v](../../proofs/ResidentReads.v)
under strict Rocq 9.3.0 and `rocqchk`. Target purecap/Sail execution and
Gallina refinement of the extended tree operations remain open.

The physical-image campaign additionally reopens after every changed block in
bounded rollbackable and Fresh update/compaction sequences, injects non-prefix
tears into changed checkpoint blocks, and interrupts immediately after the
trusted seal before further persistence. It independently checks the bytes on
disk and verifies that unchanged persistence emits no block writes. Complete redo
remains necessary for compaction that reuses live coordinates; AEAD, content
digests, frame MACs, payload manifests and checkpoint MACs bind different objects.
Fixed-capacity copies and metadata scans remain charged; path-local node
validation is no claim that the complete transaction has logarithmic cost.

### Modeled device PIO client

[The C PIO client](src/storage_pio.c) binds the serialized storage service to
the expected version, idle state and attested block geometry from the [modeled
device contract](../../interfaces/block-device-contract.md#register-layout). Its
[public interface](include/vos_storage_pio.h) binds an aligned device
capability for bounded 64-bit register accesses on the
[ordered device path](../../docs/spec.md#r-15-015b). The C stages decide each
transfer and consume the resulting register value. The native campaign executes
those stages with volatile accesses or an injected register transport. Under
`VOS_STORAGE_TARGET`, the [scalar assembly driver](src/storage_pio_target.s)
executes the same stages and surrounds each device access with `fence iorw, iorw`.
The block buffer supports the existing storage bound of 128 bytes in eight-byte
increments. The service supplies its admitted polling budget after command
submission.

A write stages every word, waits for durable completion and acknowledges the
terminal state. A read releases the complete little-endian byte snapshot after
acknowledgment. A reported device I/O error returns failure, including a possible
torn write. Timeout, transport and unexpected device states require reset,
rebinding and recovery before further commands. The driver issues no retries.
`python3 tools/run.py test --only storage_pio` checks the exact register
transcripts and refusal paths using the native transport. The direct-only
native build checks aperture and geometry refusal, preservation of an existing
binding after a failed rebind, command and staging writes, and reset-required
handling.

The Q39-compiled stages and scalar driver run against the modeled device on the
source-matched Sail emulator. One process writes and flushes a block. A fresh
process reopens the persistent medium and reads both blocks. Both refuse mismatched
geometry and an out-of-range block. The replay checks the complete medium, every device register
address, access width, tag, value and order, and the fences around every access.
[Qualified ordered PIO target replay](../../docs/implementation/retained-evidence/m53d-ordered-target-pio-20261204/manifest.json), SHA256 `2567581d13e402813ae3c9823b805f961c2b00dfb580b8e2a5c4d555eea10820`.

The two-volume replay uses an 8 KiB device with 64 blocks of 128 bytes.
The native typed publisher supplies ordered writes and flushes. The Q39-compiled
controller executes them on Sail, with a process boundary after an interrupted
system-volume delete. Each writer leaves the other volume byte-identical.
A fresh target process reads both volumes. Native storage recovers the acknowledged
generation in each from the bytes observed in the target caller's buffer.
Equal payloads have distinct keyed digests. Changing one system ciphertext byte
preserves both output arguments on refusal, and the user-volume read still succeeds.
The storage and crypto code in this replay executes on the host. The installed
purecap storage and protected crypto call path, stack placement and refinement
remain open.
[Two-volume publication and recovery replay](../../docs/implementation/retained-evidence/m53d-two-volume-pio-20261204/manifest.json), SHA256 `c96c7866633c9cba3b7a0510e1868944e3b683a3b5acbed1d8f091dfc8462a26`.

### Typed device persistence entry

The [typed node format](typed-entry.md#typed-node-and-routing-contract) requires
`32 + 144 * fan` bytes for a full leaf. Even the minimum admitted fanout of two
requires 320 bytes, so an encrypted typed node spans multiple blocks at every
block length supported by the [current PIO client](#modeled-device-pio-client).
The [numeric medium codec](#authenticated-publication-and-reopen) carries the
numeric node, frame and checkpoint representations. It cannot carry whole typed
keys or the typed ciphertext at those same offsets.

The [model's medium bound](../../interfaces/block-device-contract.md#review-and-implementation-handoff)
is an upper limit on the backing bytes. The [checked-in device fixture](../../interfaces/block-device-contract.md#composition-input)
selects smaller geometry. Even at the model's capacity, the arena alone from
the [native typed crash campaign](host/storage_publish.c) occupies the whole
medium, and either arena from the native two-instance campaign exceeds it.
The existing native typed profiles therefore refuse direct reuse as device
profiles before accounting for redo, checkpoint copies or extent ciphertext.

The target composition must bind the admitted PIO block length `B` and count
`N`, each store's domain and exclusive block interval, and the workload bounds
used to size each interval. The bounds cover the typed node length and arena
capacity, redo frame count, checkpoint capacities for Fresh keys, retained roots,
dead entries and node authenticators, and the extent ciphertext budget. Size for
the complete supported workload, including any simultaneous old and new bytes
required across a crash cut. Space saved by omitting bytes needs a canonical
encoding and exact reconstruction rule before it can count toward a fit.

Compute each reserved region's length in whole `B`-byte blocks, rounding up
from its maximum encoded bytes and charging its required alignment. Count the
nonce reservation, both authenticated checkpoint slots, arena, redo and extent
regions and every additional durable metadata region. For a region starting at
block `s` with length `l` in a store interval of length `n`, require `s <= n`
and `l <= n - s`. Require non-overlapping reserved regions within each interval
and disjoint store intervals within `[0, N)`. Check sums and products before
narrowing. Missing bounds, a one-block overflow, an overlap, an attested-geometry
mismatch or a workload exceeding its declared capacity must refuse. Refuse a
candidate layout before device writes. If an operation exceeds an admitted bound,
refuse publication, preserve the acknowledged state and keep any nonce already
reserved consumed. The selected interval must support its claimed workload and
recovery predicate at the admitted bounds.

The adapter must preserve the existing authenticated typed checkpoint, frame,
node and extent meanings. A logical typed node spanning several physical blocks
has no single durable write. A physical block shared by encoded records needs
an explicit crash case covering changes to either record. Persist the complete
ordered redo before the checkpoint that makes it eligible for replay. Checkpoint
publication and any required independent Fresh seal precede an
acknowledgment, and reuse must preserve the acknowledged state at every ordinary
reset. The [recovery policy](../../docs/implementation/storage-recovery-policy.md#early-executable-publication-checkpoint)
owns the authentication and fallback conditions.

The first encoding candidate must show an exactly fitting layout and neighboring
overflow and overlap refusals with the same size oracle. Its independent byte
controls must round-trip full typed fields and reject malformed or substituted
records before returning data. Exercise every changed physical block prefix
across a transaction, the Fresh seal boundary and journal reuse, reopening
from the resulting persistent bytes with volatile state discarded. Check that an
ordinary reset preserves the acknowledged transaction prefix and that declared
corruption refuses before object bytes return. The installed target run still
owes separate crypto ownership, device authority, qualified compiler provenance,
both storage domains and the C-to-Gallina refinement.
[M5.3d-ii](../../PLAN.md#dispatch-view) owns these joins.

#### Typed device layout and codec

[The typed device codec](src/storage_typed_device.c) validates two exclusive store
intervals against a supplied profile and attested geometry. The nonce reservation
and journal state each occupy one logical block. Arena ciphertext and redo
frames are packed within their separate block-aligned regions. Each checkpoint
slot stores the existing authenticated checkpoint serialization followed by its
MAC, with zero padding and epoch evidence reconstructed against the independent
seal. Each redo frame stores the existing frame serialization and its MAC.
The nonce reader reconstructs the nonce MAC's fixed domain-separation prefix.
Extent backing is supplied separately. Authenticated
extent descriptors name absolute logical block addresses in the store's
reserved extent interval.

[The native fixture](host/typed_device.c) checks that both exclusive intervals
fit exactly, that increasing one reservation by a block refuses and that
overlapping intervals refuse.

The [PIO adapter](src/storage_typed_pio.c) checks the bound geometry and
requires an active crypto slot for the selected domain before issuing a device
command. It reads only the selected volume into disjoint caller-owned work
buffers before authenticating its checkpoint and reopening the store. The
native controls exercise foreign, inactive and out-of-range slots in both
volumes and require zero block reads, writes and flushes on refusal.

The adapter attaches a persistence callback that writes changed blocks with
durable PIO completion.
It persists the nonce and staged extent bytes before redo. It persists complete
active redo and its journal state before the new primary checkpoint. When
recovering active redo, it applies the arena and persists the reusable marker
before replacing obsolete redo bytes. It mirrors the checkpoint and requires a
successful FLUSH before returning from each persistence callback. A failure
closes the store. Recovery reads the device again, after reset and rebinding
when the PIO client requires them.

The [PIO reservation entry](src/storage_typed_pio.c#vos_storage_typed_reserve_pio)
places each nonempty insert payload at the next unused block boundary within
its store's extent region. It checks capacity for the full insert or batch
before reserving a generation. The durable reservation precedes sealing with
that generation and one distinct extent nonce coordinate per payload. Empty
payloads consume no blocks. An insert reaches device publication only through
this reservation. The adapter refuses attempted changes to bytes in the
protected prefix before issuing any device write.

[The PIO read entry](src/storage_typed_pio.c#vos_storage_typed_read_pio) looks
up the key in the open store's authenticated index, checks the extent against
that store's exclusive region and reads its exact block range. It uses the
existing encoding buffer as ciphertext scratch, preserving the persistence
snapshot. An empty extent needs no device reads. Both empty and nonempty
extents pass AEAD and keyed-digest verification before the caller receives a
length or any bytes. A transport failure requiring reset closes the store
for rebinding and reopen.

On reopen, the protected prefix covers every nonempty extent named in the
recovered checkpoint's authenticated leaves, including leaves retained for
snapshots. It also covers every programmed block with nonzero extent bytes.
The append-only placement charges abandoned programmed blocks to the volume
and refuses a full extent region. Reuse of those blocks needs a separate
reclamation policy.

`python3 tools/run.py test --only storage_typed_device` exercises authenticated
reopen and ordinary reset at each changed block in both fixture volumes,
including the independent Fresh seal, committed redo recovery and abandoned redo
cleanup during compaction. An independent register fixture checks each accessed
block against the selected volume and exercises a lost ACK after a durable
write and a failed FLUSH. The codec refuses malformed checkpoints and
substituted ciphertext. The placement controls preserve the first acknowledged
payload through all writes of a second insertion, including a partially filled
last block. Exhaustion and an overwrite attempt issue no writes, and bypassing
placement refuses before publishing redo.
Live controls in both volumes check authenticated nonempty and empty reads,
cross-domain and short-buffer refusals before device reads, and ciphertext
corruption after open. For the same plaintext in both volumes, the fixture
also returns the other volume's intact ciphertext with `DONE`. It checks the
bytes received by the reader, refusal with the caller's buffer and length
unchanged, and successful retry on the correct block without reset or writes.
Corruption of the final ciphertext byte of a two-block
extent leaves the caller's buffer and length untouched. The earlier object
remains readable. Losing the second read acknowledgment also preserves both
outputs and requires reset and reopen before retry.

The deletion control retains a snapshot of both objects. After a failed redo
flush or a reset before checkpoint publication, the current root still returns
the second object. After publication but before acknowledgment, recovery
replays the deletion. The live lookup misses without reading payload blocks,
and the deadlist still identifies the retained leaf. Zeroing the extent region
before and after the deletion checks that the authenticated descriptors protect
its full allocation even when only the snapshot names the last blocks.

### Target lowering preflight

#### Fixed typed publication dispatch

The installed storage source closure uses the same canonical typed node, key,
extent and tree routines for both volumes. The preparation step removes the
mutable typed-operation table and makes those calls direct, keeping the
existing typed format and reopen interfaces. The target-style typed PIO
route selects `VOS_STORAGE_FIXED_TYPED_PIO` (also selected by
`VOS_STORAGE_TARGET`) and uses a direct call to the ordered PIO persistence
adapter instead of a mutable function pointer. The store and adapter must name
each other. Reservation, publication and snapshot retention refuse before
changing state when either binding is absent; the effect boundary rechecks the
same binding. Native builds retain the optional typed and numeric callbacks
for their reference controls, and the fixed typed source route does not
qualify numeric dispatch.

`python tools/run.py test --only storage_typed_device` in the guest lane builds
the callback and fixed-dispatch variants, checks identical two-volume crash
prefix outcomes, and compares the complete initial and ordered publication
bytes. The fixed variant additionally checks both missing binding directions
at reservation, publication and snapshot retention. The native publication
controls (`test --only storage_publish`) retain the existing callback
behavior. This source checkpoint supplies neither an installed target
binding nor protected crypto entry, full purecap execution or C-to-Gallina
refinement.

[Authenticated publication](src/storage_publish.c) now writes fixed
eight-byte labels as little-endian scalar words. Its checkpoint and frame
writers share those labels with the typed device decoder. The qualified
Q39 compiler advances through the global-layout check to its refusal for
calls without an admitted implementation. The installed call boundary still
needs the complete storage source closure and protected crypto transport.

The [numeric node codec](src/node_image.c) and [typed entry codec](src/typed_entry.c)
encode the `VOSNODE1` and `VOSEXT01` magic bytes as little-endian scalar words.
Bounded byte copies preserve the extent tag and keyed digest. The native
byte controls check their wire formats and refusal behavior.

The numeric tree reader uses a bounded depth-first traversal with one frame
per admitted level. Full lookup validates off-route branches, and path
lookup decodes exactly the selected path. The bounded numeric unit below
assembles both entries together with the updater.

The numeric updater's separate-arena compaction checks live backing bases with
the profile-bound `cgetaddr` primitive under `VOS_STORAGE_TARGET`. Native builds
compare the backing pointers directly. Native controls refuse shared byte
backing and shared generation backing independently and accept disjoint backing.
The extracted target helper's equal-base, disjoint-base and distinct-offset
cases pass on Sail. The compiler refuses the helper if its profile and
composition bindings are absent. Reclamation keeps visit counters separate
from its bounded ID arrays, and batch insertion alternates two level workspaces.
The prior numeric unit reached the Mach refusal for a recursive call path
without an admitted finite stack bound.
[Numeric updater lowering preflight](../../docs/implementation/retained-evidence/m53d-numeric-updater-lowering-20261129/manifest.json),
SHA256 `ceec6373f872171bf247d2f277728df8f632db4d1b6f6cff8c95c21301be10d4`.

The [bounded updater](tree-update.md) uses explicit depth frames for insertion,
deletion, batch insertion, compaction and reachability. The matched development
preflight reproduces the prior recursion refusal, then emits and assembles
50,652 bytes of numeric text with all 15 public tree entries. Native updater and
authenticated publication controls pass, including maximum-depth and
maximum-batch updates.
[Bounded numeric updater lowering](../../docs/implementation/retained-evidence/m53d-numeric-finite-lowering-20261129/manifest.json),
SHA256 `73dbda6d35a90884bc9acb2e1d368af0d0e77ce84f02bfa26f8e6cbc1a43574c`.

The direct-call audit of that assembly accounts for all 55 emitted functions.
Within the numeric unit, the maximum static stack-pointer displacement is
72,112 bytes from `vos_tree_classify_reclaim` and 31,216 bytes from each
batch entry. The sums cover each entry’s deepest direct call path. Installed
stack sizing still needs the caller, switcher and interrupt paths, the typed
publication and device closure, and representable capability bounds. The
[M8a composition](../../tools/composer/m8a-composition.json) leaves the storage
producer, entry, placement and imports unset. No storage stack is assigned
for that product.
[Numeric updater static stack audit](../../docs/implementation/retained-evidence/m53d-numeric-stack-20261129/manifest.json),
SHA256 `1de76e5b9ae074773a13fbcd199b156369507753198f7c4ad0ccb799ee29f174`.

The typed codec and tree use bounded element copies,
pointer-bound key ranges and caller-owned prefix images. Full and path lookup,
single and batch update, delete and compaction use explicit bounded walks.
The tree retains only live branch data across levels, decodes leaves in a
transient node, and keeps pending batch results in separately bounded typed
objects. The decoder clears unused fields after validating the entire block.
Native controls exercise maximum admitted depth, exact wire bytes, append
order, retained roots, unused decoded fields and refusal behavior. The
two-volume persistence and recovery controls pass with the revised tree.

The matched run at `7e4d1f8d` reproduces the prior Clight layout refusal and
assembles every public codec and tree entry from the retained development
compiler. The report records direct frame sizes and identifies the batch walk
as the largest frame.
[Bounded typed tree development lowering](../../docs/implementation/retained-evidence/m53d-typed-tree-lowering-20261129/manifest.json), SHA256 `4f7456b438d75313ddf551d413096a91791f71c1988e081c1727165eef624641`.

The direct-call audit binds the exact typed assembly to that lowering report.
The largest bound is 123,040 bytes of static stack-pointer displacement from
`vos_typed_tree_insert_batch`, through the batch walk, leaf merge and node
encoder. Branch predicates are unconstrained, and the audit uses the compiler's
saved-backlink convention. The report records the maximizing path at every
entry. The replay driver takes the compressed assembly, the lowering report
and the composition declaration from `a723a910` in that order. Its controls
exercise ordinary calls, tail calls after frame restoration, unresolved and indirect
edges, and a branch that bypasses restoration.
[Typed tree static stack audit](../../docs/implementation/retained-evidence/m53d-typed-stack-20261129/manifest.json), SHA256 `45cda94bd6c27902657a27024ec93cb9a783be850cef75da110de473d9e185f3`.

At `d3b41ecf`, the closed typed tree and entry codec compiled together under
the receipt-validated Q39 compiler with `VOS_STORAGE_TARGET`. The repository
assembler accepts all 13 implemented public entries (78,532 text bytes).
The independent retained stack reader audits all 50 emitted functions and
93 direct-call edges, with no tail-call edges. It records each entry's direct
frame, maximum displacement and maximizing path. The largest recorded bound
is 53,536 bytes from `vos_typed_tree_insert_batch`. The retained development
result above used different source and tool identities; this is not a
same-input optimization measurement. The positive ordinary-call and restored
tail-call control and all nine stack refusal controls pass. The focused guest
`run.py test --only storage_typed_tree` and `run.py test --only storage_typed_entry`
checks pass (six and one cases, respectively). The bound excludes installed
callers, protected crypto and persistence paths, the switcher, interrupts,
and stack capability placement. The reader that counts entries during
compaction admission needs fresh target lowering and stack evidence before
the installed two-instance join.
[Qualified typed-index lowering and static stack audit](../../docs/implementation/retained-evidence/m53d-qualified-typed-index-20261206/manifest.json), SHA256 `1b7cde8185569da9d5ff21e9f669278359a9fecad7bf7879842a173a70502891`.

The typed device codec and PIO writer pass span records by pointer. The codec
represents its three wire tags as little-endian words, and the two-volume
native controls check their exact bytes across persistence and recovery.

The current Q39 build of the [PIO stages](src/storage_pio.c) reproduces
the emitted assembly digest from the [ordered device replay](#modeled-device-pio-client).
The [scalar caller](src/storage_pio_target.s) also matches that replay byte
for byte. The publication header has changed. The stack audit assembles the
caller and current stages together and follows each public entry through its
command selector, effect loop and restored return. The caller keeps a single
272-byte frame live across successive stage calls. Including the deepest C
call chain, the static displacement bound is 400 bytes for MMIO bind and 368
bytes each for read, write and flush.

The audit explores both sides of each data-dependent branch. For control-flow
analysis alone it treats signed `blt` like `bltu`, preserving both successors.
It assumes disjoint device and stack memory and intact frame links. Controls
reject missing or repeated allocation, saved-link drift, an early return,
stack-pointer clobbers through `c2` or `x2`, indirect and unresolved calls,
wrong stage selection and a missing signed-branch target. The retained driver
takes the checkout root, a fresh work directory, the qualified compiler and a
fresh export directory. These bounds exclude the typed publisher and other
callers, switcher, interrupts and stack capability placement.
[Qualified target PIO stack bounds](../../docs/implementation/retained-evidence/m53d-qualified-pio-stack-20261223/manifest.json), SHA256 `52d81217855bb4ef181273363a8172bb8e5d9142fdb919a4f0fe3377ad9bd857`.

The earlier PIO reopen preflight installed the canonical typed operation table
and directly called
[the canonical decoder](src/typed_tree.c#vos_typed_node_decode) when reconstructing
the protected extent boundary. The matched development compiler replay
reproduces the old indirect-target refusal. The direct-call unit reaches the
external implementation check and emits no assembly. The native two-volume
campaign passes, including allocation protection when the ciphertext is all
zero. The target source closure still needs to supply the external
implementations and composition-bound code authority.
[Typed PIO decoder lowering replay](../../docs/implementation/retained-evidence/m53d-typed-pio-decoder-20261129/manifest.json), SHA256 `dabf41c50846edff4b19df5598f8954b05e213bed231026bbc2dfd59ca2b385d`.

Installed sizing needs the exact frames for the canonical typed publication
routines and the [persistence callback installed by PIO](src/storage_typed_pio.c).
It also needs the separate crypto boundary, switcher and interrupt paths, and an
exactly representable stack capability for each installed storage instance.
The [M8a composition](../../tools/composer/m8a-composition.json) still has no
storage producer, entry, placement or imports.

The installed source closure and placement must satisfy
[the scalar source-value contract](../../docs/implementation/contracts/compiler-source-values.md).

The installed call still depends on the
[scalar cross-compartment switcher](../../docs/implementation/contracts/purecap-abi.md#4-calls-and-returns)
and its composition-bound edges. The separate crypto-core product needs its
owned key state and entries, and both storage instances need their admitted
slot-to-domain wiring and device authority. [M5.3d-ii](../../PLAN.md#dispatch-view)
retains qualified purecap execution, recovery and refinement.
