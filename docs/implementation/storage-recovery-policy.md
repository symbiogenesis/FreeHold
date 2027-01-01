# Storage recovery policy decision

This is M5.3's contract for its policy-independent recovery work and implementation of the policy selected by R-10-002a. The [register](../requirements-register.md), [JournalIndex.v](../../proofs/JournalIndex.v), [block-device contract](../../interfaces/block-device-contract.md), and [Q22f comparison](comparisons/storage-index.md) retain their existing authority. M5.3's target execution and M5.4's policy-dependent transactor behavior remain open.

## The observable choice

JournalIndex.v's header states: "The recovery discipline is a parameter and not a choice made here." Its `scan` stops at the first record for which `intact` is false. Its `sieve` discards that record and continues. `recover_under` computes the committed transaction set from the selected records and replays those records in order; `spec_recover` instantiates `scan`, and `sieve_recover` instantiates `sieve`. The word `spec` in the first name does not confer a register decision.

Both satisfy `AdmitsOnlyIntactRecords`, `IsIdempotent`, `LeavesUntouchedBlocks`, `LandsEveryCommittedWrite`, `ReadsOnlyWhatTheDisciplineAdmits`, and `ReplayIsIdempotent`. The first two concern the record filter; the next four concern replay under that filter. None establishes that the selected records contain every payload of an originally acknowledged transaction.

The source's `what_each_recovery_reading_reaches` evaluates the same `tear_at 2 0 demo_journal` and initial store. In block-index order, stopping reaches `[0; 11; 12; 3; 4; 5]`; skipping reaches `[0; 22; 12; 3; 4; 5]`. Block 1 therefore changes observably. This is not two representations of one recovered store. The stop arm's selected log is `take 2 demo_journal`; the skip arm retains the intact suffix, including a closing record whose earlier payload may be missing.

The policy-independent companion `proofs/StorageRecovery.v` reuses these definitions and examples rather than defining another journal. Its agreement theorem covers an entirely intact log. Its refinement theorem states when two filters select the same records and therefore replay to the same store. Neither theorem equates the disagreeing torn-log stores.

## Costs and forfeits

Let `L` be the composition's bounded record count and `P` the bound on changed node images per transaction. These are parameters, not a selected layout or measured capacity.

| Question | Stop at first invalid record | Skip invalid records |
| --- | --- | --- |
| Scan work | Inspects at most `L` records and may stop earlier | Inspects every declared record before deciding what can be recovered |
| Successful replay bound | Bounded by the admitted prefix and its committed writes | Bounded by all surviving records and their committed writes; suffix salvage receives no extra unbounded budget |
| Unprotected missing payload | Can lose a later closing record and mistake damaged committed work for uncommitted work | Can retain a closing record after losing a payload and apply a partial transaction |
| Journal size | Requires the bounded redo images, transaction manifest and commit evidence | Requires the same complete transaction evidence; safe salvage may additionally need independent authenticated record framing/indexing |
| Write amplification | Inherits Q22f's full-block redo, home-copy and checkpoint-publication accounting only if its complete transaction protocol is also selected | Gets no endurance discount for skipping; authentication, repair or salvage writes must be charged separately |
| Worst-case execution time | Needs target coefficients for record parsing, authentication, block service and bounded replay | Needs the same coefficients plus the complete scan; neither a Python operation count nor early stopping is a WCET certificate |
| Failure tradeoff | Refuses or abandons an unauthenticated suffix; simple sequential framing | Can recover independently complete later transactions only after proving they are complete and eligible; raw `sieve` does not prove that |

The replay choice acts at L0. L1 must publish only a complete authenticated CoW root and preserve retained roots under either arm. L2's object, metadata and secondary-index effects stay in the same transaction, and post-commit notifications must follow that transaction's validated publication. L3's domain authentication and `Fresh` epoch acknowledgement remain separate: a recovered mutable-volume root does not become rollback-fresh, and no recovery arm authorizes cross-domain deduplication or bypasses the sealed epoch. [KeyspaceDomains.v](../../proofs/KeyspaceDomains.v) owns those statements.

Q22f's measured redo experiment uses an authenticated commit that binds payload count, order, addresses and content identities; durable acknowledgement follows checkpoint publication, and a complete commit with a bad payload refuses recovery. That is stronger than bare `scan` or `sieve`. Its write, barrier and reservation formulas remain owned by the [comparison's shared contract](comparisons/storage-index.md#shared-journal-recovery-and-integrity-contract), which distinguishes full-block redo double-writing (`2p + 2` writes, three barriers) from direct out-of-place CoW shadow-paging into fresh arena blocks (`p + 1` writes, two barriers, where the commit/root manifest binds the fresh CoW block addresses and parent-held authenticators); copying its preferred scan into an implementation without its commit and acknowledgement contract cannot inherit its measurements.

## Selected policy and implementation criteria

R-10-002a selects bounded prefix redo with independently authenticated complete-transaction manifests, durable checkpoint publication before acknowledgement or journal reuse, and explicit refusal when a known committed transaction cannot be reconstructed. Every acknowledged transaction survives an ordinary reset or crash within the declared persistence contract. Corruption or unavailable authentication evidence causes refusal of the affected store; refusal does not substitute for ordinary-reset preservation. Independent suffix salvage is declined. Neither raw `scan` nor `sieve` alone implements this full protocol.

The implementation must settle record framing, authentication and commit representation, bind every ordered payload/address/content identity, and implement acknowledgement/reuse ordering and durable evidence that distinguishes incomplete uncommitted work from corruption of acknowledged work. Recovery returns no partially updated object/metadata/index transaction. It preserves current and retained root authentication, R-10-036 atomicity, R-16-005's committed-work guarantee and the [durable-save acknowledgement](../spec.md#r-10-013j). Lower-level rollbackable publication alone cannot complete a user-visible save. The persistent data must precede the Fresh checkpoint seal. Detect a reverted, diverged or missing acknowledged snapshot during recovery before publishing data. The owner may separately authorize a historical restore. Refusal neither lowers the floor, erases other stores nor authorizes unverified reads. Finite scan/redo/retention/recovery reservations precede admission; the measured composition supplies their worst-case storage and crypto costs.

The block-device contract remains unchanged. It permits non-prefix bit tears, misdirected reads and arbitrary recorded corruption. `rec_landed = rec_len` is a symbolic predicate and cannot decode or authenticate those bytes. A decoder/verifier and transaction-completeness bridge must be reviewed before any device trace is presented as one of JournalIndex.v's record traces. Missing, invalid or over-limit evidence is a refusal, not an invented intact record.

## Correction below authenticated recovery

The [BeamFS layout assessment](../background/architectural-alternatives.md#beamfs-style-single-device-fec-deferred) records optional logical-block FEC under R-10-021, beyond R-12-026–R-12-030's mandatory media correction and patrol. It selects no additional format. Reconstructed bytes still pass the independent decoder/authentication and complete-transaction bridge above. Successful correction neither establishes freshness nor authorizes suffix salvage. Any persistent repair must preserve the same acknowledged prefix and retained roots across its own crash cuts; a readable authenticated candidate alone supplies no durable repair verdict.

The [Bcachefs 1.40 releases](https://github.com/koverstreet/bcachefs-tools/blob/v1.40.1/Changelog.mdwn)
add independent journal replication settings and stripe identities on
backpointers. They also report lost failure-domain settings, premature loss
of a good copy during relocation and volatile writes counted as durable.
Use these cases when qualifying the [availability-only block services](../spec.md#r-10-021).
They leave the journal protocol and media layout choices with their existing owners.

* **Journal copies.** Vary journal and data placement independently. Drop a
  failure-domain assignment and check that the affected copies earn no credit
  for independent survival. Present stale, torn and unflushed copies at reset,
  including a failed flush during a transition to read-only operation. Check
  recovery against the authenticated checkpoint and complete payload. Replica
  count alone cannot select a generation or authorize acknowledgment.
* **Stripe replacement.** Let old and replacement stripes share a block.
  Check that each backpointer identifies the right stripe. Corrupt a later
  fragment during relocation and reopen at every persistent write. The last
  good source must survive until the replacement is durable and verifiable.
  Check both the current and retained roots before allowing reuse.
* **Bounded progress.** Exhaust the byte and operation limits on outstanding
  writes separately. Charge stripe buffers and bound retries and copying GC
  scans. With a device offline or the reserve exhausted, check that foreground
  writes cannot consume the repair reserve and that incomplete work reports
  backpressure or failure without acknowledging a partial transaction.

### Repair placement and stale repairs

Adapt [3FS's balanced recovery](https://github.com/deepseek-ai/3FS/blob/main/docs/design_notes.md#balanced-traffic-during-recovery)
to the [mandatory NAND parity layer](../spec.md#r-12-027). Compare placements
with identical capacity, redundancy, normal load and parity rotation. Generate
candidate stripes offline. Independently enumerate each declared failure set,
including shared failure domains. Reject missing or aliased fragments and any
loss beyond the code's recovery capability before ranking candidates. Minimize
the busiest surviving resource's repair work within the admitted service
budget. A balanced incomplete block design can spread the reads evenly when
the geometry permits it. Retain an explicit table with its format and topology
identity so replay never depends on a solver's tie breaking.

The finite `storage-index` comparison uses cyclic triples on seven dies, one
parity fragment per stripe. Check each die loss against independent pair
counts and a matched consecutive-triple baseline. Require a smaller worst
survivor read load and exercise a shared-channel loss beyond parity. For the
[physical device](../../interfaces/block-device-contract.md#physical-nand-refinement-boundary),
repeat with actual die, plane, block and shared-path mappings, repair writes,
spares, foreground traffic and patrol. A synthetic count gives no service bound.

Race reconstruction against a newer committed mapping and a second failure.
Recheck source and destination identity, stripe generation and mapping at
publication. Discard a delayed repair of the old mapping. Neither a returning
device nor a completed copy may bypass authentication or retire the last good
source before durable verification.

### Physical space through retirement

The [3FS overwrite and deletion workload](https://github.com/deepseek-ai/3FS/blob/vnext/src/storage/chunk_engine/docs/continuous-stress.md)
lets an outstanding reader keep a deleted slot. At each allocation,
publication, crash and release cut, charge the union of physical ranges still
occupied by live, staged, retained, in-flight and abandoned allocations.
Count shared backing once and distinct copies separately. Track the peak
simultaneous charge by pool, including journal, mapping, parity and repair
reserves. A logical deletion, an unreferenced torn write and the end of a
read are each insufficient evidence of reusable capacity.

Reserve the complete transaction before mutation. Make replacement data and
its authenticated mapping durable before retiring the old mapping. Require
all retained roots and [reader and transfer lifetimes](../spec.md#r-10-006b)
to release the range and complete the applicable reclamation and erasure
barriers before reuse. Account at reservation and retirement without a shared
write on every resident read. After reset reconcile allocation hints against
recovered authenticated reachability and device quiescence. Quarantine
uncertain ranges and preserve durable nonce reservations. A bitmap alone
cannot establish freedom to reuse.

Exercise exact fit and one unit short, two references to one range, deletion
under a snapshot and a delayed reader, interrupted allocation, restart during
reclamation and successful reuse after the last barrier. Compare the allocator
with independent reachability at every cut. The finite comparison charges
payload allocations only. The installed allocator must include all pools and
their worst-case overlap. The append-only fixture retains its refusal on full.

### Scrub and space recovery under load

In [Padoka's filesystem comparison](https://www.padoka.org/2026/09/25/checksums-won-btrfs-bcachefs-openzfs-xfs-ntfs-and-refs-in-late-2026/),
the tracked file could survive because an overwrite missed its blocks or a
read selected a healthy copy. The [benchmark](https://github.com/fenio/modern-fs-benchmark#the-point-is-data-integrity-not-the-winners-podium)
limits its verdict to that file. Adapt its [corruption, snapshot and capacity workloads](https://github.com/fenio/modern-fs-benchmark#why)
when qualifying the
[physical storage service](../../interfaces/block-device-contract.md#physical-nand-refinement-boundary).

* **Confirm the fault.** Select data and metadata reachable from current and
  retained roots. Record the root, logical block and physical copy, verify
  the changed bytes independently and trace which copy the read or patrol
  examined. An unconfirmed hit is inconclusive. A deliberately missed injection
  and a read from a healthy alternate copy must earn no repair credit.
* **Verify repair.** Record detection, refusal before release, authenticated
  reconstruction and durable repair separately. For repair, trace the persistent
  rewrite and any mapping change. Discard volatile state, reopen and verify the
  repaired copy or its replacement against the expected parent authenticator
  with fallback disabled. Check repaired parity against an independent
  recomputation over authenticated data. Fail any case that delivers incorrect
  bytes.
* **Recover space.** At allocation failure, distinguish a committed deletion
  from reusable space. Keep a snapshot pinning the deleted extent and check
  that it remains readable. Release the last reference, bound reclamation
  and use the reclaimed capacity for a new write. Verify the acknowledged
  write after reset. This case requires a reclaiming allocator. The
  [append-only PIO fixture](../../components/storage/README.md#typed-device-layout-and-codec)
  still refuses exhaustion.
* **Measure interference.** Compare small [durable saves](../spec.md#r-10-013j)
  at idle and during bulk writes, patrol and reclamation with retained snapshots.
  Record p99 and maximum observed time from acceptance through sealing and
  acknowledgement. Count refusals, time spent under backpressure and physical
  bytes written through deferred cleanup. Check the declared service bound
  separately. A measured percentile cannot establish a worst case.

### Patrol across short sessions

[Linux 6.19 Btrfs](https://github.com/torvalds/linux/blob/v6.19/fs/btrfs/scrub.c#L1951-L1972)
interrupts scrub for suspend. On the laptop each lid close locks the machine
and wake repeats [measured boot](../spec.md#r-09-010). The safe Rust FTL
must reach the last physical page even when no session lasts a full
[patrol](../spec.md#r-12-029).

* **Define the round.** Independently enumerate the physical copies that
  need retention protection, including metadata, parity and retained roots.
  Identify each by physical location and allocation generation. Count a
  page only after a check and durable verification of any required rewrite,
  or after independent evidence establishes retirement.
  Carry unsatisfied work through remapping. Give new allocations a bounded
  first visit. Neither hot pages nor continuous allocation may starve the tail.
* **Persist progress.** Bound the work to quiesce at lid close. Publish
  an authenticated checkpoint of the medium, geometry, round, position,
  mapping identities and outstanding repairs. Advance only past accounted
  work. On wake validate freshness independently and reconcile with the
  recovered mapping before taking credit. Repeat uncertain work. A missing,
  torn, replayed, mismatched or exhausted checkpoint cannot skip a page.
  Recheck [repairs](#repair-placement-and-stale-repairs) at publication.
  Keep keys and execution state out of the checkpoint. Progress grants no
  read authority, freshness of user data or permission to reuse a range.
* **Bound the gap.** Derive a maximum number of scheduled patrol visits
  per round from the geometry, minimum work per visit and bounded retry,
  repair, checkpoint and restart costs. Reserve service for both urgent
  ECC work and the round. Charge foreground load and checkpoint wear.
  Declare a minimum uninterrupted interval for durable work and the maximum
  admissible interruptions per round. Compare the worst revisit and rewrite
  delay, including declared time without power, with the measured retention
  and read-disturb margins. Unknown age, repeated cuts outside those limits
  or insufficient service require a conservative recheck or an availability
  failure. The laptop has [no persistent clock](../spec.md#r-09-012).

Generate short sessions with cuts around each read, rewrite, mapping switch
and checkpoint write. Include one durable unit per session, a weak final
page, hot early pages and a remap behind the cursor. At the bound compare
actual physical reads and durable repairs to the independent inventory.
Check the prefix one visit earlier and a control that restarts at page zero
on every wake. Neither earns credit for an untouched tail. Reopen at each
cut and retain the [scrub and load checks](#scrub-and-space-recovery-under-load).
Finite histories test accounting. The selected device and measured boot path
still owe the [physical qualification](../../interfaces/block-device-contract.md#physical-nand-refinement-boundary).

## Predecessor interpretation

[3FS issue 368](https://github.com/deepseek-ai/3FS/issues/368) records different
placement orders for one persisted shuffle seed across library versions.
For each supported predecessor, open frozen bytes with the candidate reader
before running its writer. Compare exact key ordering, current and retained
root lookups, misses, extent selection and refusals against independently
retained answers. Include keys differing only in attribute or version. When
regenerating a layout from a durable recipe, compare the complete mapping.
Do not regenerate the expected bytes or answers in the conformance run.

Start with the [two-volume PIO recording](retained-evidence/m53d-two-volume-pio-20261204/manifest.json).
Check its recorded readback and corruption identities, reopen in both native
dispatch modes and require volume-local corruption refusal. A compiled codec
that changes field interpretation consistently on write and read must fail
on the unchanged predecessor. This small history covers one key per volume.
M5.3d and M5.4 own the multi-key, snapshot and installed upgrade cases.
An incompatible successor follows the [schema transition rule](../spec.md#r-10-036a).
Check migration beside the byte-identical predecessor or whole-image delivery,
and exercise health-gated fallback before collecting old structures.

## Early executable publication checkpoint

### Storage critique repair acceptance

The bounded producer's repair must preserve authenticated complete publication,
retained roots, nonce uniqueness and acknowledged-state recovery. Its acceptance
uses generated native cases for full-arena compaction and subsequent allocation,
snapshot-protected reclamation, state-digest substitution, interleaved domain
epoch seals, every primary-checkpoint block tear, and authenticated path-local
updates. Recovery must distinguish an interrupted checkpoint from corruption of
acknowledged payload; a fallback cannot silently discard acknowledged work.

Performance changes must remove repeated work at its actual caller and retain
the independent evidence each authentication layer supplies. Resident admission
may retain verified immutable bytes only with explicit backing ownership,
invalidation, bounds and retirement checks; mutable host buffers still require
verification. Persistent adapters must compare and write changed logical blocks
without treating a partial checkpoint write as atomic. CoW publication and
reclamation must account for every retained checkpoint and snapshot before reuse.

The bounded numeric instance admits one Fresh region per store. Its authenticated
checkpoint records every key admitted to that region; rollbackable insert, batch
replacement or deletion of such a key refuses. Fresh versions advance and region
identity cannot change through an ordinary transaction. Compaction preserves the
logical map. A general manifest-driven multi-region implementation remains a
separate producer obligation.

A persistent host join must install complete redo and an authenticated pending
Fresh checkpoint before advancing the trusted seal. Recovery may finalize that
pending checkpoint only when the trusted seal independently authenticates its
exact region, version and state digest; otherwise it selects the prior valid
checkpoint. Every physical persistence prefix and the seal/final-checkpoint gap
must preserve the applicable acknowledged state, with no unauthenticated bytes
returned. A final-image-only adapter supplies no such ordering evidence.
The undeployed numeric checkpoint encodes derived seal fields as canonical zero;
its MAC binds the region, version and state digest, while the independent trusted
seal supplies epoch/root evidence. Sealing therefore changes no authenticated
checkpoint bytes on disk. Recovery reconstructs that evidence from the trusted
per-domain seal after verifying the checkpoint, rather than overwriting the only
recoverable pending checkpoint during seal completion.

The specification review must decide path-local object authentication, typed key
and extent codecs, bounded backup streaming and the logical-device/physical-NAND
refinement boundary at their existing owners before dependent implementation.
Executable replacements require equivalence/refusal witnesses and focused native
checks; changed Gallina additionally requires the portable proof workflow and
user-managed fresh hosted acceptance. Functional host results supply no target,
constant-time, physical-media or production-throughput verdict.

M5.3d owns one bounded stage, publish and reopen interface over its selected
storage implementation. Qualify this interface before expanding M5.4's update,
Q32b's semantic-checkpoint or Q42a's restore adapters. This is an early checkpoint
inside the existing integration item, not completion of M5.3d or a second
transaction engine. It retains the same L0 journal, L1 retained roots, L2 atomic
effects and L3 domain/freshness boundaries described above.

The interface contract separates these operations; concrete types and encodings
belong to M5.3d's executable producer:

| Operation | Input and checked boundary | Result |
| --- | --- | --- |
| Reserve | Store/domain identity, intended transaction and bounded staging/recovery space; the real key-wide nonce-reservation producer persists its advance before sealing | An attempt with finite resources and a nonreusable nonce reservation; refusal exposes no staged data and never rolls back a consumed reservation |
| Stage | That attempt, exact ordered object/metadata/index effects and authenticated candidate identity | Unreachable candidate bytes beside the retained state; failure leaves prior reachable state intact and charges bounded cleanup |
| Publish | Complete candidate, independent payload/root/checkpoint verification and the consumer's operation-specific authorization | Durable authenticated checkpoint publication before acknowledgment or journal reuse; the result binds the attempt, store, root and exact ordered acknowledged prefix |
| Reopen | The resulting persistent device image and independently authenticated checkpoint, after volatile state is discarded | The selected protocol's authenticated complete state or its declared corruption refusal; no partial transaction or fabricated record-validity flag |

Ordinary rollbackable publication and `Fresh` publication have distinct results.
The former supplies no freshness evidence. The latter additionally waits for the
existing epoch-seal owner before its acknowledgment; a durable root alone cannot
satisfy R-10-013c. Nonce reservation is neither consumer data nor restorable
checkpoint payload. Exhaustion, rollback of reservation state and a missing
independent checkpoint verifier cannot become successful publication.

The first executable witness uses real bounded node-image bytes, storage and
crypto through the persistent device adapter. It records each operation above,
then reopens the same image in a new execution. M5.3d owns the reusable crash-cut
campaign at reservation persistence, payload writes, commit/checkpoint publication,
acknowledgment and journal reuse; Fresh cases add the epoch-seal boundary. It
retains image, source, configuration, decoder/verifier and trace identities, the
acknowledged prefix and selected root, and independently checks returned bytes.
Ordinary resets preserve every acknowledged transaction; declared corruption
refuses before object bytes return. Non-prefix tears exercise the declared
incomplete-versus-committed recovery boundary; wrong-block reads, checkpoint
substitutions and nonce-state rollback exercise their required refusals.
The bounded symbolic bridge and a host-only adapter fixture cannot pass this
checkpoint.

Consumers reuse this operation boundary and campaign runner on their actual
executable paths, adding their own assertions: M5.4 binds candidate admission,
boot/counter and health fallback; Q32b binds semantic document equality, current
grants and resume; Q42a binds whole-object authentication, consent, schema plans
and Fresh initialization. Their policy state machines remain separate. Evidence
is reusable only for identical relevant source/configuration/image inputs;
changed adapters rerun the affected cuts. This ordering supplies no performance
credit or estimate reduction before measured integration evidence exists.

[The C publication and reopen producer](../../components/storage/src/storage_publish.c) and
[crypto-core compartment](../../components/storage/src/crypto_core.c) implement `Reserve`,
`Stage`, `Publish` and `Reopen` over real bounded node-image and CoW B+ tree
bytes (`node_image.c`, `tree_image.c`, `tree_update.c`), coordinate-derived
96-bit AES-GCM nonces (R-10-022a, F-458), domain-separated keyed digests
(R-10-016), HMAC-signed complete-transaction payload manifests and checkpoints,
RoT-sealed `Fresh` epochs (R-10-013c, R-10-013e), and canonical 8192-byte
logical-block serialization (`64` blocks of `128` bytes) with `"VOSBLK01"`
header framing (`vos_storage_encode_blkdev_image`,
`vos_storage_reopen_blkdev_image`, `vos_storage_apply_block_tear`) joined
directly to the emulator's [persistent `blkdev_image` adapter](../../model/c_emulator/blkdev_image.cpp)
in [`components/storage/host/storage_blkdev_join.cpp`](../../components/storage/host/storage_blkdev_join.cpp).
`python tools/run.py test --only storage_publish` exercises all five crash cuts
(`VOS_STORAGE_CUT_AFTER_RESERVE`, `VOS_STORAGE_CUT_MID_PAYLOAD`,
`VOS_STORAGE_CUT_BEFORE_CHECKPOINT`, `VOS_STORAGE_CUT_BEFORE_EPOCH_SEAL`,
`VOS_STORAGE_CUT_BEFORE_ACK`), `blkdev::image` create/persist/reopen with
`verifiedos-blkdev-receipt-2` SHA-256 chaining, non-prefix block bit tears
(`(old & ~m) | (new & m)`), journal tear/swap/rollback refusals, two-instance
(`system-integrity` and `user-data`) execution and Q44's
`vos_storage_verify_resident` join, and kills eight compiled behavioral mutants.
Purecap Sail target execution remains open under M5.3d.

## Acceptance fixed before companion authoring

This decision document passes when it names both existing arms and their computed store difference; separates their shared obligations from full-transaction completeness; accounts for L0 through L3 and Q22f's conditional costs; states the selected policy and exact register boundary; and identifies every producer the final crash predicate needs. It does not pass by marking M5.3 complete or choosing an arm in source code.

The policy-independent companion passes a focused Rocq compilation, native assumption/type audit and kernel recheck; carries constructed accepted and rejected instances; reuses JournalIndex.v's `Rec`, `Discipline`, `Store` and `recover_under`; proves intact-input and equal-selection agreement, bounds recovery output to selected records, and exhibits the torn-log disagreement. It must also distinguish symbolic record completeness from byte authentication and reject a closing record whose required payload is absent. These checks apply before any policy-dependent lowering starts.

The writable crash-half predicate feeds one recorded device-produced image through a separately qualified bytes-to-record decoder, runs the selected complete authenticated prefix-redo protocol; a separate comparison may report both raw filters over identical decoded inputs. Decoder or authentication refusal returns no reconstructed store. It records image identity, fault trace, decoder identity, selected policy and final root identity. Policy-independent properties are preservation of untouched blocks, replay of every selected committed write, idempotent replay, complete required payload before publication, and retained-root integrity.

The final success predicate is R-10-002a preservation of all acknowledged transactions within the declared persistence contract, or the separately declared corruption/refusal outcome. Its execution uses the emulator's persistent host-image adapter and reopen boundary, and still requires the reviewed bytes-to-record/authentication bridge, M5.3's real storage/crypto execution and one-index-body evidence, and M3.5's boot/counter join. A run of `python tools/run.py model corpus` must then show the policy-selected root after each declared crash cut, corruption refusal before returned object bytes, and no acknowledged partial transaction. `python tools/run.py storage-index --json` and `python tools/run.py test --only storage_index` exercise Q22f's bounded experiment; they do not supply those missing producers.

## Adopted boundary and remaining evidence

The bridge format remains a bounded specification, not a production device-trace
format. Its public writer and decoder must enforce positive fitting geometry,
exact medium length, octet values, and one-byte transaction, position, target,
value and payload-count fields. Raw framing helpers are internal definitions;
only an admitted writer result can be presented as a serialized journal.

The selected nonce repair retains the twelve-byte format and admits generations
0 through 255 only. A key-wide reservation state supplies each generation once,
advances before the associated journal is sealed, and refuses at 256 without
wrapping. The nonce proof must cover the AES-GCM reference's actual bit encoding
for admitted generation, position and kind, not equality of unbounded naturals.
The initial state belongs to a fresh key; restoring an old reservation state or
starting another journal with the same key and state is outside the invariant.
Durable reservation, crash ordering, key replacement and recovery of that state
remain executable-producer obligations. A pure reservation function cannot prove
that its caller persists or consumes the returned state.

The decoder consumes a declared authenticated checkpoint containing generation,
journal identity, layout and the exact ordered acknowledged transactions, each
with its identity and ordered target/value writes. It compares every binding to
the caller's intended journal and requires the acknowledged transactions to equal
the recovered prefix. Missing transactions and equal-count substitutions both
refuse. The preservation theorem must state exact prefix equality, retaining the
existing authentication and boundedness theorems and distinguishing rejected
identity, content, order, generation and journal substitutions. Checkpoint
construction and equality checks do not authenticate this input: the independent
checkpoint verifier, durable publication before acknowledgement or journal reuse,
and ordinary-reset preservation remain M5.3d's operational joins.

The repair's source acceptance requires the quantified admission, reservation,
encoded nonce-injectivity and exact-prefix theorems, an inhabited checkpoint and
writer, accepted boundary cases beside malformed geometry/length/octet and
exhaustion/substitution refusals, focused candidate compilation, and the existing
fresh hosted proof/assumption/kernel gate. No theorem assumptions may be added.
The format's payload remains one byte; full node-image serialization, executable
storage and crypto, measured bounds and real crash cuts remain outside this repair.

The requirements register and paired specification own R-10-002a; B-05/P-2 cites its authenticated recovery boundary. The policy-choice findings F-194b and F-223c are closed. The [block-device contract](../../interfaces/block-device-contract.md) records the emulator's host image adapter, which supplies the persistent image and reopen boundary. [StorageBridge.v](../../proofs/StorageBridge.v) specifies a bytes-to-record decoder under this policy, with AES-GCM authentication through the functional reference and its layout, commit-representation and nonce decisions left explicit. This decision leaves M5.3 and M5.4 open for that bridge's separate review, the concrete format and measured bounds, executable storage and crypto, the independently authenticated checkpoint and durable nonce-reservation producer, and target crash tests. The policy-independent comparison functions remain useful refuters and are not relabelled as the implementation of the selected protocol.
