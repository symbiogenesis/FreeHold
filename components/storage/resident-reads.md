# Bounded C resident adapter

[Q44's landed contract](../../docs/implementation/contracts/resident-object-reads.md)
owns acceptance. [The C adapter](src/resident_reads.c) adds executable reservation,
request and completion operations over service-owned immutable backing and two
independent holders. It copies publication bytes, binds exact owner, domain,
object, version, root, boot, token and window, and keeps each holder's request
sequence across retirement and crash. Exhaustion refuses before wrapping.

Two fixed slots each reserve up to 512 payload bytes. Initial publication
requires empty backing. Publication reads payload from outside the owner.
Explicit CoW replacement copies a newer version of
the same object into the free slot and admits new reservations only against that
version. An existing reservation or pending transfer retains its original slot,
full identity and byte window. Current authority, generation, expiry and the
per-read verifier still apply. A third version refuses while the predecessor
occupies its slot, including when the predecessor is closed in quarantine.

Exact-identity predecessor retirement closes its backing and cancels only the
holders and transfers using it. A completed barrier input allows that slot to
be zeroed and reused. A missing barrier preserves its bytes and capacity
charge. The current slot and other holders' transfers stay available. With
both slots occupied, whole-owner retirement closes both before releasing any
bytes, and crash closes both while keeping their backing occupied.

Individual close cancels exactly one holder's reservation and pending transfer,
including after expiry or grant/generation invalidation. It retains that holder's
monotonic request sequence, the peer's reservation and transfer, and the occupied
backing. Readmission allocates a fresh nonwrapping token, so a delayed old close,
renewal or completion cannot act on the successor. Close releases no backing and
supplies no sweep or reuse evidence.

One explicit renewal per admitted reservation may extend expiry up to the
composition's finite counter limit. Renewal requires the exact live handle and
current authority; it preserves identity, window, token and any pending transfer.
Refused renewal writes no owner state. These explicit lifecycle events are
outside the fixed-reservation repeated-read traffic class.

Matching completion checks current rights and expiry, calls the verifier on an
isolated snapshot of the whole actual backing, then checks that the owner and
pending request stayed unchanged before publishing exact window bytes. Empty
reads still invoke verification. Wrong identities, a stale completion, changed
system generation, revocation, failed authentication and output aliases into the
owner refuse without publishing payload. The root is an opaque identity supplied
by the caller: the adapter implements no cryptographic authentication or generation
admission. The native fixture's independent expected bytes and roots supply its
verifier seam.

The stored inventory has three parts. `common` contains backing, identity,
reservations, grants, admission/version/token limits and the generation/boot;
`pending` and `sequence` are holder-private; caller outputs are reply storage.
After initialization, every explicit native adapter store to those regions calls the
observer, including same-value stores. Initialization and bounded stack snapshots
are outside the repeated-read owner-state projection. The native observer derives
classification from the actual destination address and rejects a mismatched label.
With fixed admissions, successful begin/completion calls store only holder-private
state and replies, with both holders serving independently expected bytes.

The observer is a trusted read-only harness hook. Verifier implementation work and
arbitrary external writes through its opaque argument are outside that hook's
coverage. A fixture callback that changes common state receives no payload because
the completion snapshot check detects persistent drift; this is no rollback or
complete callback-write observation. The verifier's immutable-argument contract
also applies to its isolated identity and payload snapshots: casting away `const`
is outside the interface. Neither these explicit-store observations nor
an unchanged common snapshot establishes a complete caller-to-owner target trace.

Retirement closes admission and cancels the complete finite holder/request set
before touching backing. It never waits for holder cooperation. Without its
trusted barrier input it leaves closed, occupied, unchanged backing in quarantine
and refuses replacement. With that input it zeroes and releases backing. The
barrier is an explicit test seam; this source does not establish actual kernel
containment, sweep, zeroization completion or physical reuse. Crash invalidates
reservations and grants while retaining monotonic request counters; retained bytes
never recreate an old reservation.

## Scalar retirement adapter

[The scalar adapter](src/resident_scalar.c) specializes the accepted
[kernel producer](../../kernel/include/vos_effects.h) to the finite resident
holder/window shape. Its [private attempt record](include/vos_resident_scalar.h)
binds the current kernel epoch, the exact composition-declared closed victim
set and every configured holder slot, including slots with pending transfers.
An uncovered slot or stale initial epoch refuses before effects. Declared
kernel clearing regions must be disjoint from the retained owner and attempt.
These pointer checks do not establish the composition's complete machine
holder/base inventory or authentic capability bounds.

Prepare closes admission and cancels every reservation and transfer using the
existing resident owner, then obtains the actual kernel's one-use publication
ticket. A producer refusal leaves occupied bytes unchanged in closed quarantine
and never waits for holder acknowledgment. Finish checks the unchanged closed
owner and current epoch, consumes the actual publication ticket, invokes
`vos_kernel_retire`, and requires its semantic completion and exact successor
epoch. Attempt failure is sticky, including a partial teardown that advanced
the kernel epoch without complete architectural observations. Late transfers,
changed resident identity and replayed finish calls cannot advance the attempt.
The adapter has no read entry, so repeated reads introduce no attempt stores.

Semantic completion keeps both occupied slots unchanged in quarantine. The
attempt compares its complete closed snapshot, including both slots, before
kernel publication. Post-barrier sweep, complete
sanitization and reuse evidence remain with their machine owners under the
[retirement qualification order](../../docs/implementation/contracts/workflow-formal.md#concrete-retirement-adapters-and-qualification-order).
Actual bitmap publication/readback, resident-register scrub, exclusive dispatch
and complete composition ownership remain the scalar producer's trusted target
prerequisites; this source adapter manufactures none of them.

`python tools/run.py test --only test_resident_scalar --jobs 1` registers the
native campaign for Linux, including Host CI's Ubuntu runner. It links the real
kernel, supervisor, resident, storage-publication and crypto-core sources,
exercises both root kinds (`system-integrity` and `user-data`) over committed
CoW B+ tree roots verified through `vos_storage_verify_resident` with
independent pending readers and a failed holder, and checks actual clearing of
declared private bytes and saved capability slots. The existing architectural
observation seam is mocked. Refusals cover corrupted checkpoint MACs, incomplete
holder coverage, stale epochs, aliasing clearing regions, active copy work, an
open victim set, missing publication or scrub, owner drift and late completion.
Compiled defects omit coverage, epoch binding, cancellation or semantic
completion, change the retained binding, or release backing on semantic
completion; each must fail its intended oracle after compiling. This
source-level campaign supplies no target correspondence, complete writer trace
or safe-reuse proof.
The dual-backing case starts independent pending transfers against the
predecessor and a bounded fixture successor, then verifies whole-owner
cancellation and retention of both slots through semantic completion.

`python tools/run.py test --only test_resident_reads_c --jobs 1` compiles the native
fixture and every defect before executing it. The pristine fixture exercises both
root kinds, independent holders, finite repeated/empty reads, current rights,
identity/window checks, callback drift, quarantine, retirement, reuse, crash and
counter exhaustion. Close/renewal controls preserve peer payloads, exact pending
transfers, failed-operation state and nonwrapping reservation/request identities.
Their compiled defects omit cancellation or renewal authority/bounds, redirect a
pending transfer, cancel the peer, accept stale lifecycle handles, release backing
early or preserve an exhausted renewal count on readmission. Executed traffic
defects add a common increment/decrement, replacement
touch or hidden reacquisition, omit domain/authentication/sequence checks, exceed
the counter bound or zero retained bytes early. A compilation failure is reported
as stillborn and supplies no kill evidence.

The predecessor controls exercise both root kinds, independent expected bytes
and exact transfers across replacement, closed-quarantine capacity, zeroization
after a barrier, reuse, system-generation change and crash. Compiled defects
overwrite an occupied predecessor, read current bytes using a predecessor
handle, cancel a peer transfer and release the predecessor without a barrier.

The same fixture includes the real [node-image producer](src/node_image.c) and
decoder under their committed interface. For both root kinds, it independently
constructs the expected canonical leaf bytes, publishes the actual encoder output,
serves two independent entry/full-image windows and decodes the returned whole
image. This concrete byte witness retains the fixture-verifier seam and supplies
no equivalence to cryptographic storage authentication.

## Authenticated storage and crypto verifier join

[The storage publication producer](src/storage_publish.c) and
[crypto-core compartment](src/crypto_core.c) supply the real cryptographic
verifier callback `vos_storage_verify_resident` for `vos_resident_complete`
under [its public header](include/vos_storage_publish.h). Given an open
`vos_storage_store` (`system-integrity` at `VOS_RESIDENT_SYSTEM` or
`user-data` at `VOS_RESIDENT_USER`), `vos_storage_bind_resident_identity`
computes the domain-separated `vos_crypto_core_keyed_digest` (R-10-016) over the
object bytes and encodes the deterministic B+ tree authenticator entry
`resident_tree_value(root, version)`. During every `vos_resident_complete` call,
`vos_storage_verify_resident` validates the store's domain, root kind, active
authenticated checkpoint and any sealed `Fresh` epoch floor (R-10-013e). It
recomputes the domain-separated object digest over the isolated backing snapshot
and looks up `identity->object` in the store's authenticated CoW B+ tree (R-10-001,
R-10-003, R-10-006a, R-10-006b). Any tampered backing byte, wrong domain,
uncommitted object or rolled-back store state refuses before `vos_resident_complete`
copies a byte to the caller, while repeated reads across independent holders
record zero writes to `VOS_RESIDENT_COMMON`.

`vos_storage_admit_resident` authenticates the identity, bytes and tree membership
once into a receipt held privately by the serialized owner.
`vos_storage_verify_admitted_resident` reuses that membership while the exact
store, medium, crypto slot, checkpoint, key epoch and resident identity remain
bound. It checks key availability, its admitted key-context token and the current
`Fresh` seal, and hashes the actual mutable host backing on each completion.
A checkpoint change requires new admission for this callback. A locked key,
advanced seal, changed backing, identity or length refuses. Reopening, replacing
the storage or crypto objects, or cycling the key requires new admission.
Repeated reads leave the receipt and common resident state unchanged.
Previously authenticated resident bytes remain valid if only the external arena
blocks change. A new storage lookup detects that corruption. The
[persistent-image join](host/storage_blkdev_join.cpp) uses the receipt callback.

The [receipt campaign](host/resident_receipt.c), registered by
`python tools/run.py test --only storage_resident_receipt`, exercises both root
kinds, independent reader windows, unchanged owner/receipt state, admission
refusal, backing/checkpoint/identity substitution, lock and Fresh-epoch
invalidation. The same actual verifier serves a pending read past its original
expiry after renewal, refuses a closed transfer and serves both holders after
fresh-token readmission. This host adapter retains byte authentication.
Eliminating that hash requires the protected immutable backing and lifetime evidence in the
[resident contract](../../docs/implementation/contracts/resident-object-reads.md).

### Typed PIO admission and completion

[The typed PIO adapter](src/storage_typed_pio.c) publishes the complete
authenticated extent into an empty resident owner. It accepts a nonzero
version in either the system or user crypto slot. The storage caller supplies
its current domain and the owner supplies its own identifier. A failed lookup,
oversize extent, corrupted ciphertext or refused publication leaves both the
owner and the [private receipt](include/vos_storage_typed_pio.h) unchanged.

The volatile `VOSTRES2` root binds the six-word key, owner, open epoch,
crypto key context, committed generation, slot, length, checkpoint MAC,
payload digest and eligibility for pinned reads. The authenticated extent
open supplies the checked digest at admission. The on-device format stays
unchanged. Initialize the adapter's open epoch to zero once. Each successful
open advances it and exhaustion refuses before device reads. Discard receipts and reservations
on reset and before replacing the adapter. This counter covers successive
opens in one adapter lifetime.

Before returning bytes the verifier checks the store and device binding and repeats
the authenticated tree lookup, including the current Fresh seal check.
It authenticates the entire mutable backing against the leaf's content
digest even for a partial or empty request. This path reads the in-memory
authenticated tree and issues no device command. The strict callback
`vos_storage_typed_verify_resident_pio` requires the original checkpoint,
including its signed snapshot list.

`vos_storage_typed_replace_resident_pio` checks the prior receipt against
the occupied backing, requires the same typed key apart from a higher version
and authenticates the successor through the device. It publishes into the
second slot with a separate receipt. The original reservation keeps its own
version, window and pending request. A system generation change invalidates
the old read. The system owner advances its generation before publishing the
new version.

`vos_storage_typed_verify_retained_pio` also accepts the original user-data
version through one direct rollbackable successor. Both authenticated
checkpoints must pin the original generation. The original pin comes from the
admission root and the current pin from the checked live checkpoint.
A later pin cannot extend an earlier reservation. The active tree must still
authenticate the original typed key, length and payload digest. Deletion,
overwriting that key with different bytes, a sealed Fresh successor and a
second commit each refuse. The original digest in the root prevents a
changed backing and a matching new leaf from redirecting an old read.

On Linux, `python3 tools/run.py test --only storage_typed_device` runs
[the two-volume campaign](host/typed_device.c) with both callback and fixed
PIO dispatch. Each volume reopens from the device and serves two independent
holders across suffixes of their admitted windows. The harness checks each
reply against its original payload, classifies explicit resident stores by
address and checks private and reply store counts and byte totals at each
prefix against completed reads and payload lengths. During reads it maps the
common owner, typed store, medium, crypto core, device adapter, working
buffers and receipt read-only. The [shared guard](host/resident_write_guard.h)
exercises same-value stores in child processes. A writable mapping fails
the control.

In fixed PIO builds the serialized owner supplies a private typed receipt
and selects either exact-checkpoint verification or the pinned predecessor
policy. [Completion](src/resident_reads.c) calls the corresponding storage
function directly. A missing receipt or unknown selection preserves the
request, output and length. The [compiled controls](../../tools/tests/test_storage_typed_device.py#_dispatch_controls)
exercise both policy substitutions, an unknown selection and a discarded
failure from each verifier. The callback and fixed builds also compare
their complete publication bytes and recovery observations.

The campaign also challenges an empty read with damaged backing outside
its window, substitutes a second valid empty extent at another attribute,
cycles the system key, advances the user Fresh seal, reopens at the same
addresses and exhausts the open epoch. A pending read across snapshot
publication must preserve its output and length on refusal.

The version campaign reopens each changed device prefix and exercises both
occupied slots under the write guard. The resident reads issue no device
commands. Closing only the predecessor leaves the peer transfer live.
With a failed holder, the [scalar adapter](#scalar-retirement-adapter)
cancels pending transfers and the kernel clears the actual handle records
and modeled capabilities. Both slots remain occupied in quarantine after
semantic completion. Reopen invalidates both receipts. The
[compiled controls](../../tools/tests/test_storage_typed_device.py#_version_controls)
challenge the original pin, the successor check, system and Fresh invalidation,
generation bound, digest bindings and deleted key. The bitmap and register
observations remain modeled. The installed protected call path, complete target
writer inventory, lifetime correspondence and sweep before reuse remain open under
[the resident contract](../../docs/implementation/contracts/resident-object-reads.md#qualification-and-controls).

### Standalone purecap resident reads

The [target fixture](test/resident_target.c) compiles the owner with
`VOS_STORAGE_TARGET`. This selects fixed verification, removes the native
observer and uses the [address observation primitive](../../docs/implementation/contracts/compiler-source-values.md#2-conversions-null-and-address-observations)
for overlap checks. The owner initializes and snapshots the payloads with
bounded loops and compares each typed field, including inactive slots.
The fixture supplies finite byte and identity checks at both verifier
entries. Real authenticated storage runs separately in the native campaign.

For each root kind two holders keep their reservations across full, partial
and empty requests. Each completion first refuses a missing pin and a
shortened receipt, then succeeds with the exact receipt. The C caller checks
the returned bytes. The trace reader independently compares every output
store with the expected address and value, including the caller's sentinel.
It takes the owner, private-state and output bounds from the scalar argument
registers on entry to each window marker. Inside each window it counts
stores to the common owner, private requests and sequences, output bytes,
and the remaining fixture stack. A write outside the stack fails the run.
The retirement check uses an explicit barrier result after the read window.

The replay uses the receipt-checked Q39 compiler and a development Sail
simulator identified by digest. Run the retained driver with the checkout
root, a new native work directory, the compiler, the simulator and a new
export directory. The harness places data at `0x80010000` to fit the emitted
text. This fixture leaves the protected storage and crypto calls, actual
holder inventory, containment, sweep and installed writer coverage to the
[target qualification](../../docs/implementation/contracts/resident-object-reads.md#qualification-and-controls).

Both root kinds completed four reads each, with 1,024 independently checked
payload bytes per kind. Neither window wrote common owner state. Each
compiled defect preserved the output bytes. Incrementing and decrementing
the token counter caused eight common stores per window. Touching the
replacement version and reacquiring the live reservation caused four each.
[Standalone resident owner and target store observations](../../docs/implementation/retained-evidence/q44-resident-owner-20261223/manifest.json), SHA256 `9fd1dcd89f66d18794dc77e67cc08141dd2b8ee45f0cd8a528801e4a31e10830`.

### Typed receipt replay on purecap

The [native device campaign](host/typed_device.c) exports both versions from
each volume after authenticated publication, reopen and replacement. The
exchange includes the durable ciphertext, authenticated leaf descriptor,
key, plaintext, checkpoint MAC and receipt root. The two target programs
share these exact inputs, the Q39 compiler and a development Sail simulator.

The [crypto program](test/crypto_resident_target.c) compiles the full C core.
For each exported extent it unlocks the designated domain with the public
test key, opens the ciphertext and reproduces the payload digest and
`VOSTRES2` root. The same plaintexts in different domains give different
digests. Altered ciphertext and the peer domain's block refuse.

The [owner program](test/resident_pio_target.c) runs the actual resident
owner, typed key codec and PIO completion checks. It imports the native
successor lookup and replays the crypto responses for the exact inputs
checked by the other program. The private PIO links compare addresses
of live, disjoint objects under the [scalar placement assumptions](../../docs/implementation/contracts/compiler-source-values.md#3-pointer-arithmetic-and-comparison).
Reopen identity still depends on the open epoch. A reset, changed epoch,
damaged backing or lost predecessor pin blocks delivery. After the system
generation advances, the old request refuses. The pinned user request
continues to return the original bytes. Predecessor quarantine cancels
the old request and preserves the pending successor.

Across three rounds, the trace reader checks each call count and every
reply byte, including sentinel writes on refusals. The system and user
windows delivered 117 and 231 bytes respectively with zero common stores.
The compiled reacquisition control returned the same bytes and added three
and six common stores respectively. The fixture accounts for stack writes
separately and rejects undeclared writes. The
[protected client](#protected-calls-during-purecap-resident-completion)
uses this exchange as input to live calls.

The retained driver takes the checkout, fresh native work directory,
qualified compiler, simulator and fresh export directory. The recorded
crypto and owner runs used independent work directories and one native
binary. The driver combines those phases for replay.
[Typed storage and crypto resident replay](../../docs/implementation/retained-evidence/m53d-q44-typed-resident-exchange-20261224/manifest.json), SHA256 `5ecab0738114b5d3d4b6698b0acfe3cddbf8203172b707c079ec0301136af191`.

### Protected calls during purecap resident completion

The [resident image builder](../../tools/vos/storage_resident_join.py#build)
places the two storage instances in disjoint grants for their stacks, owners,
typed stores, media and retained input rows. They run serially on one hart.
Before either enters, the switcher invokes the separately compiled crypto
core and checks the system domain and key context. For each instance it
checks the stack and return link, enforces the assigned slot, narrows the
arguments and gives the crypto compartment its own stack and a read-only
view of the public test key slots.

The Q39 compiler refuses unresolved external calls in this unit. The
[link adapter](../../tools/vos/storage_resident_join.py#_client_stream)
checks the direct calls emitted for the earlier two-image fixture. It
replaces both transcript definitions with [sentry imports](test/resident_imports.s).
The resident owner and PIO completion checks now request the live domain
binding and keyed digest. The successor lookup still reads native fixture
results. This assembly adaptation needs its own correspondence evidence.

The [observer](../../tools/vos/storage_resident_join.py#Observer) consumes
the storage span of the shared boot trace. It checks instruction bytes and
order, per-instance grants, the selected crypto slot, cleanup of the 4 KiB
service stack and 256-byte activation frame, and each digest against the
actual input reads and reply writes. It checks two rounds of payload and
receipt inputs, output stores and refusal sentinels against the retained
versions. It rejects common owner writes during either read window.

The [focused controls](../../tools/vos/storage_resident_controls.py#run)
exercise the same clients on the shared Sail build. Changing the slot,
incrementing the length or dropping the output capability stopped the
first digest request at HTIF 91 before entry to the digest function.
The compiled reservation reacquisition completed with HTIF 0 and returned
the expected 78 system and 154 user bytes. The observer rejected its two
system and four user common writes.
[Protected resident storage controls on the shared Sail simulator](../../docs/implementation/retained-evidence/m53d-q44-resident-controls-20261227/manifest.json), SHA256 `86d4db4c2f364650b379759121cfebd1f20060f5d2cfa5aba918abb4922a1337`.

The [qualification predicate](../../docs/implementation/contracts/resident-object-reads.md#qualification-and-controls)
still needs the installed tree, actual provisioning, the remaining writers
and lifecycle cuts, and containment and sweep through physical reuse.
The [standalone authenticated reader](#authenticated-successor-lookup-on-purecap)
checks one tree shape on the target.

### Paired reads of one version on purecap

```console
python tools/run.py boot probe-resident --build BUILD --ccomp CCOMP --out out/paired-resident
```

Use a fresh output directory with the focused Sail build and qualified
compiler. The [paired client](test/resident_traffic_target.c) admits two
holders of the same successor in each domain. Both requests remain pending
until the second holder completes first. The three rounds cover each full
window, its last byte and an empty read at its end. Even the empty read
requires a live protected digest of all 39 bytes and of the receipt.

The [observer](../../tools/vos/storage_resident_join.py#PairedObserver)
matches each retired store to exactly one write using its decoded width,
offset, source and tagged base registers. It checks address, tag and value
and charges private requests, caller and crypto stacks, switcher, replies
and common storage separately. It trusts the simulator's retired stream,
register effects and window arguments. The clean run delivered 79 bytes
in six reads per domain with 42 private stores and no common stores.
Compiled reacquisition and replacement touches each added six common
stores per domain. Increment and decrement added twelve. All three still
returned the expected bytes and exited with HTIF 0.
[Protected paired readers and compiled write controls](../../docs/implementation/retained-evidence/q44-paired-resident-20261227/manifest.json), SHA256 `fd5c795f7f0a28fa3031e3e15994236514f526efe4cf9945a470c20aeebc1ff8`.

Outside the windows the client exercises revocation, renewal, close,
readmission and a stale handle. The renewed peer refuses changed backing
outside its window, then delivers its original byte. Expiry and crash
cancel access. The absent barrier keeps the backing in quarantine. The
baseline uses the native successor lookup and public test keys.

### Authenticated successor lookup on purecap

```console
python tools/run.py boot probe-resident --authenticated --build BUILD --ccomp CCOMP --out out/resident-tree
```

Use a fresh output directory. This development replay requires the
[retained Q39 compiler and lock](../../tools/vos/compiler_provenance.py#q39_lock).
For a shared focused Sail build, add `--build-source CHECKOUT` for its
original checkout. The [native publisher](host/typed_device.c) exports both
durable volumes, each serialized successor checkpoint and the corresponding
opened leaf for the observer. The [input check](../../tools/vos/storage_resident_tree.py#publish)
matches all four admission rows to the [retained exchange](#typed-receipt-replay-on-purecap)
and compares the checkpoint, MAC and extent ciphertext with their physical
blocks. The runner verifies both checkpoint MACs and root digests. Each target
client obtains the checkpoint, MAC and ciphertext from the
[modeled device](#protected-reads-from-both-modeled-volumes).

The [target lookup](test/resident_tree_target.c) calls a
[verification sentry](test/resident_verify_import.s) with read-only
grants for the checkpoint and expected MAC. It checks the authenticated
domain, key epoch, generation, rollbackable mode, snapshot and root
coordinates against the live instance and fixed one-leaf shape. It
checks the full block digest through the protected crypto core before
the [typed tree reader](src/typed_tree.c) decodes the two entries,
checks their order and looks up the six-word key. The PIO verifier then
compares the returned extent length and content digest with the admitted
bytes. The [observer](../../tools/vos/storage_resident_join.py#PairedObserver)
recomputes the protected verdicts from traced inputs and checks the
actual calls and reply stores.

Each volume delivered 79 bytes over six reads, with 42 private stores
and no common stores. Outside these windows the client changed a byte
of the checkpoint's manifest digest and then a tag byte of the neighboring
extent. Each change left the requested key and its payload untouched.
Both attempts withheld the reply. Restoring the inputs allowed the same
pending request to complete. A separate owner kept a pending read across
replacement. Exact-checkpoint completion refused both old requests.
Retained completion delivered the original 38-byte user suffix and
withheld the system reply after the generation change. Before returning,
this separate owner checked that retirement without the barrier left the
predecessor bytes intact in quarantine.

The retained `--reclaim` run used the native successor plaintext. It
repeated the authenticated reads and the
[physical sweep](#physical-sweep-of-both-resident-service-allocations)
of both paired service allocations. The clean run scanned 1,659,456 bytes,
cleared 14 tags and zeroed all 16,384 bytes before reuse. Omitting the
user typed store left aliases live. The switcher stopped at HTIF 92
before zeroing or reusing either allocation.
[Authenticated typed-tree replay and physical reuse on both volumes](../../docs/implementation/retained-evidence/q44-resident-tree-20261228/manifest.json), SHA256 `8bddad2a3f77579ca61f0b601dbc973bc7111f48769f9f2865113d97edc4e6a6`.

The native side publishes the transaction and supplies the pinned predecessor.
The [current client](#overlapping-reads-across-replacement) constructs the
successor admission on target. The test uses public fixture keys, adapted
assembly imports and the single-hart switcher. The signed development
roster continues to use its original storage client.

### Protected extent opening before resident admission

The [authenticated command](#authenticated-successor-lookup-on-purecap)
gives each [client](test/resident_traffic_target.c) the successor's
ciphertext. The [grant builder](../../tools/vos/storage_resident_join.py#_tree_inputs)
withholds its plaintext and the separately calculated tag, nonce and
associated data. The client calls the [typed extent reader](src/storage_publish.c)
to look up the descriptor in the authenticated leaf, derive the nonce and
associated data, open the extent and verify its content digest before publication.

The [import adapter](test/resident_tree_target.c) packs a fixed request
containing the tag, ciphertext, nonce and associated data. The
[switcher](../../tools/vos/storage_resident_join.py#_edge) checks the
caller, slot and length and narrows the grants to a read-only request and
the exact reply span. The [crypto entry](test/resident_open_target.c)
expands the selected public fixture key on its own stack and calls
`vos_crypto_core_open`. The switcher clears the stack and activation
frame before restoring the caller.

The [observer](../../tools/vos/storage_resident_join.py#PairedObserver)
expects one changed ciphertext byte before the intact request. It checks
the request bytes, crypto verdict and all reply stores against the native
exchange. Refusal must zero the crypto scratch reply and leave the reader's
plaintext and length outputs untouched. Success must write the exact
payload and length, then publish from that same buffer.

In the earlier Sail run the native publisher supplied the opened leaf.
Both volumes refused the changed ciphertext and published the 39-byte
successor on retry. The paired reads delivered the expected bytes
without common stores. This run stopped at quarantine. The earlier sweep
used the separate input layout described above.
[Protected extent opening on both Sail volumes](../../docs/implementation/retained-evidence/q44-resident-open-20261228/manifest.json), SHA256 `3b08dbfe331c639a7995f0b2e27e6d6af93feb4347998390dac9ceb9a2c7e396`.

### Protected reads from both modeled volumes

The [authenticated replay](#authenticated-successor-lookup-on-purecap)
uses the [typed layout](README.md#typed-device-layout-and-codec) for a
single-leaf replacement with space for two redo frames. The
[device configuration](../../tools/vos/storage_resident_pio.py#device)
changes the scalar profile's block geometry and backing. Each half of
the 64-block device holds one 4 KiB volume. The target's
[bootstrap reader](../../tools/vos/storage_resident_pio.py#reader) is
the sole device caller. It checks the geometry and issues ordered reads
of both complete checkpoint slots, three leaf blocks and the successor
extent block per volume. Each 128-byte transfer ends with an acknowledgment.
The bootstrap fills disjoint writable snapshots and hands the clients
read-only capabilities. The [trace comparison](../../tools/vos/storage_resident_pio.py#verify)
checks all register transfers and snapshot stores against the durable
media. The [observer](../../tools/vos/storage_resident_join.py#PairedObserver)
checks both fences around each MMIO access and rejects further device
operations or snapshot writes once the first client starts.

Each [client](test/resident_tree_target.c) verifies the checkpoint before
opening its leaf. It recovers the node tag and generation from the
checkpoint and uses the [storage publication code](src/storage_publish.c)
to derive the nonce and associated data. The [protected requests](test/resident_open.h)
use distinct lengths for the node and extent. The observer reconstructs
the node request independently, checks every reply byte and requires the
root digest calls to consume the same buffer. A changed first ciphertext
byte must yield a zeroed leaf. Retry must recover the native publisher's
complete leaf before the first extent read.

The paired replay reached HTIF 0 with 111,597,865 retired instructions. Both
clients refused the altered 320-byte leaf and 39-byte extent and
accepted the intact retries. Each delivered 79 bytes over six reads
with 42 private stores and no common stores. Only the user client
returned the 38-byte predecessor suffix. This run ended at quarantine.
[Protected root and extent openings from both modeled volumes on Sail](../../docs/implementation/retained-evidence/q44-resident-device-20261229/manifest.json), SHA256 `bf5943a8ac4682c015159a10278429487809df8679ebb97bcd45cd00836e0613`.

These are fixed block selections over native publications. The installed
PIO service still needs full device reopen, recovery and publication
under kernel authority. General trees, production key installation,
refinement, complete holder and writer coverage and scheduled reclamation
remain open.

### Overlapping reads across replacement

Run the [authenticated client](#authenticated-successor-lookup-on-purecap)
with `--reclaim` to compare this workload through the
[physical sweep](#physical-sweep-of-both-resident-service-allocations).
For the successor, the [loader](../../tools/vos/storage_resident_join.py#_tree_inputs)
supplies only the expected generation and typed key. Each
[target client](test/resident_traffic_target.c) derives the payload digest
from the opened bytes and constructs the resident root with the
[PIO receipt code](src/storage_typed_pio.c). Before publication the
[observer](../../tools/vos/storage_resident_join.py#PairedObserver)
checks the protected calls against the independent native payload, digest,
serialized receipt and root.

The predecessor owner now holds two outstanding reads over the same
38-byte interval. The first begins before replacement and the second
afterward. Their sequence numbers match. The observer follows the two
handles, receipt addresses, caller domains, grant changes and reply
stores in order. A wrong domain, either exchange of receipts or loss
of the old grant must leave the destination untouched. While the old
grant is absent the new holder must receive the successor bytes.
Restoring the grant permits the original user read to complete with its
pinned predecessor. The system read must still refuse after the generation
change. These reads run outside the fixed-reservation traffic windows.

On Sail both fresh holders received their replacement suffix and only
the older user read returned its original bytes. Both runs matched on
device reads and resident observations. The full sweep allowed reuse of both allocations.
Omitting the user store stopped both releases before zeroing. All seven
[checkpoint cases](#selection-between-durable-checkpoint-copies) passed
without supplied successor digests or roots.
[Protected admissions and overlapping reads on both Sail volumes](../../docs/implementation/retained-evidence/q44-replacement-20261230/manifest.json), SHA256 `48ee59a511ad28bc0a7858bb5a58220b12a7981f811b4eb414a03594e8f3f4f4`.

The fixture retains the old admission and uses a single leaf per volume.
The [resident-read contract](../../docs/implementation/contracts/resident-object-reads.md#qualification-and-controls)
still requires the installed owner, writer and holder coverage and
retirement under the kernel schedule.

### Selection between durable checkpoint copies

```console
python tools/run.py boot probe-resident --authenticated --checkpoint-recovery --build BUILD --ccomp CCOMP --out out/resident-selection
```

The [native publisher](../../tools/vos/storage_resident_tree.py#publish)
must first reproduce the exact admitted checkpoint, MAC and zero padding
in both four-block slots of each volume. The [client](test/resident_traffic_target.c)
receives a read-only snapshot through the same bootstrap as the paired
reader. It checks both copies through the protected verifier before opening
the store. The [candidate reader](test/resident_tree_target.c) uses the
[typed device layout](README.md#typed-device-layout-and-codec) for the
original, replacement and deletion checkpoints. Each has a different
record length and MAC offset. Check the domain, active key epoch,
rollbackable mode, retained snapshot, single-leaf shape and zero padding.
Only the newest authenticated generation may satisfy the admission row.
If it differs from the requested generation, keep the store closed. Two
eligible copies at that generation must agree byte for byte.

The selection cases stop before root opening and resident admission.
The [observer](../../tools/vos/storage_resident_join.py#CheckpointObserver)
matches each MAC check to its physical snapshot range, recomputes the
verdict from the traced bytes and checks the result register before the
switcher proceeds to the peer. A successful selection requires a further
protected check of the installed checkpoint. HTIF reports completion of
the two attempts. The per-volume results distinguish refusal from success.

The [retained results](../../docs/implementation/retained-evidence/q44-checkpoints-20261229/manifest.json)
cover both sound copies, independent primary and mirror damage, loss of
both copies on either volume, padding faults and a requested generation
ahead of the durable state. Every case read the same 24 blocks. Each client
used the mirror when its primary failed. Failure of both copies on one
volume left its peer's selection intact.

The fixture supplies the expected generation and public test keys. The
following replay also tests selection during publication.

### Publication and recovery on the modeled device

Run the [checkpoint command](#selection-between-durable-checkpoint-copies)
to replay a replacement and its deletion on both volumes. Start each volume
at generation 2. The [native publisher](host/typed_device.c) supplies the
changed blocks and flushes for the [single-leaf layout](README.md#typed-device-layout-and-codec).
Interleave corresponding commands on the modeled device. After each pair,
read back the entire device. Also read it between volumes when the last
changed block of either new primary checkpoint reaches the first volume.
Require the expected block order, data, fences, successful completions and
acknowledgments. Every readback must match the corresponding native bytes.

Reopen each readback in a fresh native process. Check each volume's
reserved and recovered generations independently. The original version
must remain readable throughout. The second version must be readable
only at generation 3. At generations 2 and 4 its lookup must miss and
the read must preserve the caller's buffer and length.

Run the protected clients on selected readbacks before and after the
primary changes, during mirror publication and after deletion. While the
deletion checkpoint is incomplete, recover generation 3 from the intact
mirror. As soon as a complete generation 4 checkpoint authenticates on
one volume, refuse generation 3 there even while its mirror remains valid.
Check that the other volume can still select generation 3 until its own
deletion takes effect. Also exchange the primary and mirror positions on
both volumes to check that the result is independent of copy order.
Retain the [damaged-copy controls](#selection-between-durable-checkpoint-copies)
on the completed replacement. The target replays commands and selects
checkpoints. It also [reads the replacement from the journal](#protected-reads-from-committed-redo).
The [cold repair replay](#repairing-a-committed-replacement) supplies
independent reference commands for the [purecap writer](#target-repair-after-protected-reads).
The installed writer, Fresh seals and full target
reopen remain with the [target storage transaction](README.md#typed-device-persistence-entry).

The [controller replay](../../tools/vos/storage_resident_publication.py#run)
on Sail completed 70 writes and 16 flushes. Native recovery of all 45
readbacks preserved the original version. At the two points between
primary updates the system and user volumes recovered generations 3 and 2,
then 4 and 3. In the original selection run, only
the system client admitted generation 3 when its primary completed first.
Both clients refused it after deletion.
[Two-volume publication replay and protected checkpoint selection on Sail](../../docs/implementation/retained-evidence/q44-publication-20261231/manifest.json), SHA256 `77018d7148f3ce685eb82c3706cea9934d5551e6b28234819c8cc38c64bfc787`.

The extended Sail run passed all 16 selection cases. During deletion,
both clients selected their mirrors until the system primary completed.
The system client then refused generation 3 while the user client still
selected its mirror. With both deletion records complete, all four copies
authenticated and both clients refused generation 3 in either copy order.
Native recovery also selected generation 4 from both exchanged mirrors.
[Recovery while the two checkpoint copies disagree on deletion](../../docs/implementation/retained-evidence/q44-deletion-20261231/manifest.json), SHA256 `67f32ea70286fdeb15324c38aca408d6b1906e093cf59b724c05aa3d22ae3e23`.

### Protected reads from committed redo

The [checkpoint command](#selection-between-durable-checkpoint-copies)
also tests the [first read after replacement](../../docs/implementation/contracts/resident-object-reads.md#reading-committed-redo-before-home-installation).
The native publisher has committed generation 3 on both volumes. The
mirrors still name generation 2. Neither new leaf has reached its home
address. The bootstrap reads both checkpoints, the journal state,
the four blocks containing the first frame and the extent block on
each volume. The clients receive no home leaf.

The [purecap client](test/resident_traffic_target.c) checks the active
single-frame journal against the selected primary. It verifies the frame
and reconstructs the ordered manifest for the separate crypto compartment
to verify. Only then can it open the leaf, check its digest, look up the
typed key and authenticate the extent. The [trace observer](../../tools/vos/storage_resident_join.py#RedoObserver)
compares the exact protected calls and every caller output store with
the native publication. An HTIF success reports the end of the two
attempts. The per-volume length and stores decide delivery.

The [paired control images](../../tools/vos/storage_resident_controls.py#_redo_cases)
change the frame ciphertext or frame MAC in each volume. A third control
changes the manifest commitment and recomputes the checkpoint MAC with
the public fixture key. The primary and mirror must still authenticate.
The affected check must refuse before opening a leaf or writing a reply.
All controls use the same compiled reader. The protected clients recover
the requested bytes in memory. Only the switcher can issue device
commands after they both return.

The Sail replay read 28 blocks per case. Both clients delivered the
expected 39 bytes in the intact run. All three changed media returned
zero bytes on both volumes. The frame check stopped both frame changes.
The manifest check stopped the third after the frame check passed.
[Protected reads of committed redo before home installation on both Sail volumes](../../docs/implementation/retained-evidence/q44-redo-20261231/manifest.json), SHA256 `bc21acf87871ca0ff6df809c6ba989f1405d307b0bb9bf03553f7ba24077c72e`.

### Isolating a failed redo read

The [checkpoint command](#selection-between-durable-checkpoint-copies)
also runs two [single-volume changes](../../docs/implementation/contracts/resident-object-reads.md#failure-isolation-during-committed-redo).
One changes the system frame MAC. The other changes the user extent
ciphertext without touching its journal. In each trace, check the
protected calls, private reply and stores to each caller independently.
The clients share a serial switcher. A refusal on either volume must
leave the other able to deliver its replacement once.

These are storage integration tests with public test keys. They exercise
the [existing implementation](README.md#storage-executable-boundary)
of HMAC-SHA-256 under FIPS 198-1 and AES-GCM under FIPS 197 and
NIST SP 800-38D. The [authentication assumptions](../../docs/assurance/aes-gcm-premise-dossier.md#selected-construction-and-claim)
and production key lifetimes remain separate.

On Sail, the changed system frame stopped at its authenticator before
leaf opening. The user client delivered 39 bytes. With the changed user
extent, the system client delivered 39 bytes. The user client verified
the journal, opened the leaf and refused the extent. Its private reply
was zeroed and it skipped the payload digest. Both refusals issued zero
caller stores. [Shared replay evidence](#repairing-a-committed-replacement)

### Repairing a committed replacement

The same run gives a fresh [native PIO writer](host/typed_device.c)
the interrupted medium from before home installation. It reopens both
stores and checks both versions on each before issuing any write.
The [repair reader](../../tools/vos/storage_resident_publication.py#repair_plan)
checks the order and contents of every command against the uninterrupted
publication. Each home leaf must reach the device before its journal
becomes reusable. The writer then refreshes the mirror and flushes.

The [controller replay](../../tools/vos/storage_resident_publication.py#_repair)
starts with that same interrupted medium on Sail. It reads all blocks
after each write and flush. Separate native processes reopen each
readback and repeat the repair, writing only what remains. After a new
open, deletion must reproduce the generation-four medium exactly.
A [test copy](../../tools/vos/storage_resident_publication.py#home_only)
with the journal frames and mirrors removed checks that the installed
home leaves can serve both keys on their own.

Inspect `publication.repair` in the report for the readback digests and
remaining writes after each interruption. `native_repair_replayed` covers
the [native writer and controller](../../docs/implementation/contracts/resident-object-reads.md#completing-interrupted-replacement-on-the-modeled-device).
The original replay left `durable_redo_repair` false.
The modeled device retains writes in memory. This test restarts from
captured bytes and leaves persistent host-image restart, the installed
writer, general tree recovery and service reactivation open.

Sail completed 14 repair writes and two flushes. Cold recovery passed
after all 16 operations. Repeating the final repair issued no writes.
Both home leaves served both keys after removal of the alternate copies.
The [native controls](../../tools/tests/test_storage_resident_join.py#_native_successor)
refused a changed home leaf on either volume. Changing a frame, its
authenticator or the replacement extent on either interrupted volume
stopped the native writer before it issued a repair command.

The shared report binds the storage sources at `a141c90f4`, Q39
`qual-v2-1` and the no-GDB focused simulator built from the model tree
`3d98b0959fb3c88fc2ffef210df42f8fa018f7e2` at `b843b8c61`.
The simulator SHA-256 was
`6214680a2b39747041350b77641876c0caf0ef774b21adedc4b0aa0a39b26d9f`.
The build receipt SHA-256 was
`50d029affdcc01aca181f965d04b4424d0eec0045432180e96652f846d80e78d`.
[Isolated protected reads and replay of cold repair on both volumes](../../docs/implementation/retained-evidence/q44-isolation-20261231/manifest.json), SHA256 `69546d07f0bd2d6d11f4de24d2780288b49204a53a750c7c9458fd9511ce2472`.

### Target repair after protected reads

The [checkpoint command](#selection-between-durable-checkpoint-copies)
runs the [protected repair](../../docs/implementation/contracts/resident-object-reads.md#repairing-from-the-protected-reader-on-sail)
in the same image as the two redo clients. Each returns its delivered
length through the checked return link. The [switcher](../../tools/vos/storage_resident_join.py#_kernel)
records these results in its private frame. Its [writer](../../tools/vos/storage_resident_pio.py#repair)
skips a volume on zero, accepts only a complete replacement and holds the
only grant to the block device.

The writer takes the home leaf from the authenticated frame. It preserves
the adjoining bytes in the last sector using the previous device readback.
After installing the whole leaf, it sets the reuse flag in the checked
journal header. It copies the changed primary checkpoint sectors to the
mirror and flushes. The image contains neither the reference commands
nor the expected repair data.

Inspect `redo_cases[].target_repair` for the commands and full-device
readback digests. The [comparison](../../tools/vos/storage_resident_publication.py#target_repair)
uses the native writer's independently recovered prefixes and keeps
any refused volume at its exact input bytes. `durable_redo_repair`
covers the write-through [modeled block device](../../interfaces/block-device-contract.md)
at this single-leaf geometry. The serialized switcher still uses
development grants, public test keys and a supplied generation.
The installed writer, independent Fresh seal, persistent host-image
restart and general tree recovery remain open.

The [native controls](../../tools/tests/test_storage_resident_join.py#_native_repair_sources)
at `d3a3d71ef` checked both candidate leaf copies after every repair
command. Before journal release, an intact frame recovered a changed
home leaf. A changed frame stopped reopen even when the home leaf was
already complete. After release, the home leaf alone decided these
cases. Both versions and reservations survived all 16 successful
reopens. The other 16 trials refused at store reopen before reporting
the affected volume.

At `df1d8bf5e`, Q39 `qual-v2-1` and the focused Sail build of the
model at `bbe0483c7` passed 16 selection and six redo cases. In the
intact case, both clients returned 39 bytes. All 14 writes and both
flushes matched the native reference at every readback. A cold native
reopen recovered both versions on both volumes. The changed system
frame MAC and changed user extent each left just the peer's seven
writes and flush. The three paired refusals issued no repair commands.
[Purecap replacement repair and refusal on the modeled block device](../../docs/implementation/retained-evidence/q44-target-repair-20261231/manifest.json), SHA256 `904d50f03f206766522a93a59c9cc0d9287637996691a0bf27faae3c703c4fec`.

### Physical sweep of both resident service allocations

Combine `--reclaim` with `--authenticated` to include both durable
checkpoint copies, root and extent opening and both writable device
snapshots in the [paired comparison](../../docs/implementation/contracts/resident-object-reads.md#authenticated-reads-through-physical-reuse).
The [observer](../../tools/vos/storage_resident_controls.py#_compare_reuse)
compares both read windows before accepting the effect of omitting one
typed store. This mode uses two independent traces of one publication.
The `--checkpoint-recovery` trial ends before these paired reads.

Add `--reclaim` to the [paired reader command](#paired-reads-of-one-version-on-purecap)
with a new output directory. This layout places both 8 KiB service
allocations inside the scalar profile's revocation interval. Each contains
the actual owner's backing, both handles and the reply buffer. The typed
store's crypto and persistence pointers include an interior cursor.

After both clients return in closed quarantine, the privileged switcher
scrubs the stacks, its private state and registers. It publishes and reads
back each service's revocation bit. The [reclamation loop](../../tools/vos/storage_resident_join.py#_reclaim)
executes `creclaim` across the writable image in 64-byte groups.
The [observer](../../tools/vos/storage_resident_join.py#SweepObserver)
matches this inventory to the writable sections, checks every granule
read, cleared tag, preserved data word and surviving tag mask, and
checks the zero stores before bitmap release. It uses the cursor ranges
of this fixture's saved pointers to identify service aliases. Each client
uses one grant for its entire service allocation.

The complete run scanned 1,659,456 bytes and cleared ten tags. Both
typed stores' saved pointers reloaded untagged after bitmap release.
Fresh bounded grants read zero and wrote distinct words. A second image
omitted the user typed store from the pass. The stored-tag check found
both surviving pointers and stopped at HTIF 92 before either allocation
was zeroed or released.
[Protected resident sweep and delayed-holder refusal](../../docs/implementation/retained-evidence/q44-resident-reuse-20261227/manifest.json), SHA256 `334af45a75f14f09a477f2dd50d7db3fba689aa8d0a21093ccfb859efa249943`.

The switcher serializes these operations on one hart using the loader's
root. The fresh write demonstrates physical reuse. Resuming a storage
service, covering the installed kernel, device and saved-context holders,
and proving containment and scheduled completion still belong to the
[retirement qualification](../../docs/implementation/contracts/workflow-formal.md#concrete-retirement-adapters-and-qualification-order).

### Native sweep and reuse of private resident buffers

The [native sweep](host/resident_sweep.c) handles the closed, stopped scalar
fixture. Its [inventory](host/resident_sweep.h) names both actual holder
records and their host capability slots. Each holder receives a handle and
copied bytes. Neither holds a pointer into the storage owner's backing.
After [scalar containment](#scalar-retirement-adapter), the first pass checks
the publication, retired sets, epoch and unchanged owner snapshot. It scans
all admitted units' saved slots, frame slots, grants, private bytes and
external regions. Each region must cover exactly its declared record. No
loan, device transfer, reader or reply may remain active.

The second pass repeats those checks under dispatch exclusion before any
backing write. Failure leaves the occupied slots in quarantine and consumes
the attempt. Success removes the reader grants, clears the private payload
snapshot and runs the owner's zeroing and release path. The observer checks
every byte before each slot loses its occupancy charge. Kernel revocation
bits stay set. Resuming the units requires fresh kernel roots and disjoint
masks. Reader admission requires a new grant.

The [typed device campaign](host/typed_device.c) publishes four versions in
one authenticated batch per volume. Both slots fill and a third version
refuses. After containment and sweep, those same slots serve versions three
and four with increasing tokens and request numbers. Keeping the checkpoint
fixed leaves the old receipts valid for their original bytes. Delayed closes,
requests and crossed receipts cannot consume the new transfers. Each damage
case runs in a separate process before the scan and again between the passes.
The [compiled controls](../../tools/tests/test_storage_typed_device.py#_sweep_controls)
challenge coverage, premature release, publication, a write behind the sweep
cursor, grant removal and snapshot clearing.

This finite host campaign reuses only the private payload buffers. Physical
grant reuse, machine inventory completeness, register and bitmap observations,
scheduled sweep cost and target sanitization remain with the
[machine owners](../../docs/implementation/contracts/workflow-formal.md#concrete-retirement-adapters-and-qualification-order).

### Paired recovery after native reuse

The [device campaign](host/typed_device.c) keeps both recovered stores open
on one serialized PIO device and one crypto core. Each store has a distinct
volume, key slot, typed index, receipt set and resident owner. The two volumes
contain the same plaintexts at matching version numbers. The active readers
alternate across both versions of each volume after private buffer reuse.
Both stores, the common resident records, the receipts and the shared
crypto and device state remain read-only during this phase. Each request
first presents the other volume's receipt. Only the correct receipt can
deliver. The observer checks private and reply writes after each delivery.

Each reset case starts from pending transfers on both volumes. In separate
processes the fixture crashes one owner and loses the acknowledgement of
each possible block read during its reopen. The failed open leaves its
epoch unchanged. The shared device requires reset, so the peer must keep
its pending transfers and withhold the replies. After reset, rebinding and
authenticated reopen, the peer completes both transfers even while the
crashed volume refuses a substituted block from the peer. The peer issues
no device commands and its durable image stays unchanged.

The fixture restores the original block and reopens the same adapter again.
The successor uses separate backing while the crashed owner's bytes stay
in quarantine. Old receipts fail despite identical key, generation and
plaintext. Fresh admission returns the original bytes and delayed handles
cannot consume either new request. The [compiled controls](../../tools/tests/test_storage_typed_device.py#_version_controls)
remove the shared reset check, open-epoch advance or open-epoch binding.

This test exercises native serialized calls with the modeled register
transport. It keeps the device reset separate from a whole-machine power
loss. The [installed storage and crypto paths](README.md#modeled-device-pio-client)
and the [complete target writer inventory](../../docs/implementation/contracts/resident-object-reads.md#qualification-and-controls)
remain open.

### Pinned predecessor

`vos_storage_verify_retained_resident` adds a bounded rollbackable user-data
path for an owner-held receipt issued after pinning its original generation.
It checks the original authenticated checkpoint and the producer's exact
active successor checkpoint. The pin must appear in both checkpoints and the
current authenticated lookup must still find the same object key. Membership
in the original checkpoint comes from the retained admission. Each completion
rehashes the actual original backing and checks its exact receipt identity
under the same key context. The callback refuses a checkpoint beyond the direct
successor, a changed system generation, and a predecessor under sealed
`Fresh` state. Receipt disposal and resident reservation invalidation are
required on reopen, even when the same objects are reused at the same addresses.

The native receipt campaign uses the storage producer to pin, stage and publish
a replacement for both root kinds. The pending user-data read returns original
bytes across CoW replacement. The corresponding system-integrity read refuses
following a generation change. The campaign checks backing and checkpoint
damage, refusal after deletion or a sealed `Fresh` successor, retirement
that preserves an independent successor transfer, and invalidation at
crash/reopen. Compiled controls remove the original pin, original checkpoint MAC,
current membership, system-generation and `Fresh` checks. Full authenticated
lifetime correspondence, complete writer observation and target qualification
remain open.

`python tools/run.py test --only storage_publish` exercises
`vos_storage_verify_resident` across both storage instances and kills a compiled
mutant that skips the authenticated B+ tree lookup.
`python tools/run.py test --only resident_correspondence` additionally builds
[the C-to-Gallina correspondence harness](host/resident_reads_correspondence.c)
with `-fsanitize=address,undefined` across `resident_reads.c`,
`resident_scalar.c`, `storage_publish.c` and `crypto_core.c` for both
`SystemImage` and `UserData` (two-holder repeated reads with zero common
writes, two-slot CoW predecessor replacement, barrier/quarantine retirement,
close/renew/fresh-token readmission, crash/reopen and scalar kernel
retirement), translates the observed trace into a finite Gallina module compiled
under strict Rocq 9.3.0 against [ResidentReads.v](../../proofs/ResidentReads.v)
with `rocqchk`, rejects a tampered trace, and kills compiled C behavioral
mutants. Purecap/Sail target execution and complete concrete writer/resource
qualification remain open. Complete hosted model/proof acceptance follows the
repository validation handoff; behavior counts here supply no benchmark or
throughput claim.

## Callback effects and completion identity

Q49e-iii checks the [observable callback interface](../../docs/assurance/proof-reuse/systems.md#sys-cris-executable-effects-with-ownership-assertions)
in the [native correspondence harness](host/resident_reads_correspondence.c).
Run `python3 tools/run.py test --only test_resident_correspondence` with the
guest toolchain. The [comparison generator](../../tools/tests/test_resident_correspondence.py#_callback_gallina)
checks each attempt against an executable Gallina relation over the same
[two-slot state](../../proofs/ResidentReads.v#TwoSlotState) as the storage campaign.

At publication, the first holder has an outstanding read of the original
object. One branch completes it alone. A second branch admits the peer to
the successor and starts a read inside its window. The original user-data
request fails the current-tree check and then succeeds with its pinned
receipt, returning exactly the original bytes. A system-image generation
change prevents the original verifier call altogether. Quarantine prevents
a late completion and leaves the peer's request intact. The peer receives
the successor slice. Replaying its sequence immediately or during a fresh
read of that same slice yields no call or bytes. Only the fresh sequence
can discharge the new request.

Each attempt records the following observations.

- The call event contains the actual isolated identity, whole backing and
  verifier verdict. A wrong domain or substituted version fails before the
  call. In separate forks the verifier authenticates the successor, then
  the harness revokes its grant or advances the owner generation before
  returning success. Both attempts leave the caller's buffer and length
  untouched. The generation cut exercises the adapter's common-state
  stability check even for user data.
- The Linux harness places the complete common owner state, storage,
  medium, crypto core and receipt in a read-only mapping during completion.
  Only the injected grant or generation change temporarily enables writes.
  The next page starts at the holder-private requests. Child processes
  attempt same-value stores to the common token counter, committed generation
  and receipt version. Each must fault, including stores invisible to the
  adapter's explicit write observer. That observer checks the classified
  stores and snapshots check the final state.
- The Gallina observation includes the payload, grants, clock, generation,
  both reservations with their complete handles and expiry, and each
  holder's sequence and pending token, interval and request identity.
- The model preserves the event on a failed verification or authority
  recheck. C retains the pending request for retry in these cases.
  [L2 terminal completion](../../proofs/ResidentReads.v#ts_complete) clears
  a matching request even on refusal. The comparison takes that transition
  only on delivery. A refused attempt can still change authority and the
  event history. A protocol treating every attempt as terminal would lose
  the pending identity on the retry.

The [ordinary atomic history](../../docs/assurance/proof-reuse/systems.md#sys-lhl-compositional-linearizability-beyond-one-atomic-point)
with separate attempts suffices for these serial traces. The prefix fixes
the authenticated root, version and handle window. Publication changes
the current root while the outstanding reservation still selects its own
backing. Retirement removes only that reservation. The holder, token and
sequence determine each completion, so the trial needs no alternative
history set or extra [permission model](../../docs/assurance/proof-reuse/systems.md#sys-tulip-permissioned-state-machines).

Compiled controls omit the verifier, publish a length before rechecking,
or ignore the supplied sequence. This finite comparison covers the two
storage verifiers and the named cuts. It supplies no general C refinement,
callback termination or cost bound, or coverage of arbitrary opaque writes.
Q44 retains the [target writer and lifetime checks](../../docs/implementation/contracts/resident-object-reads.md#qualification-and-controls).
Q47 retains the [linked native callback obligations](../../docs/implementation/contracts/runtime-boundary-hardening.md#callback-safety-predicate).
For the 8-case live Q39 `qual-v2-1` and shared Sail protected crypto-core call
checkpoint across both slots, see
[live protected storage and crypto-core join](README.md#live-protected-storage-and-crypto-core-join)
and [storage_target_join.py](../../tools/vos/storage_target_join.py).

This document uses `CC-BY-4.0` under [COPYRIGHT.md](../../COPYRIGHT.md).
