# Bounded resident object reads

R-10-006a and R-10-006b in the [requirements register](../../requirements-register.md)
own the obligations. This contract owns their implementation and qualification
recipe. Q44 owns the new reference, retained-read source and evidence; M5.3d
provides the executable storage/authentication and target join, and M5.4 consumes
the same interface. The contract is landed design input, with implementation and
qualification open. [The finite resident-read host reference](../../../tools/resident-reads/README.md)
implements the first bounded reservation/read checkpoint with an explicit abstract
stored-cell observer and executed Python defect controls. Locked proof
qualification, actual scalar/storage correspondence, compiled controls and
complete concrete writer observation remain open.

[The first reservation proof increment](../../assurance/resident-read-qualification.md) supplies a
separate bounded Gallina model with focused native proof evidence. Its abstract
transitions and write journal are not a refinement of the finite host service;
the concrete storage, verifier, lifecycle and target qualification below remains
required.

## Assessment and scope

Repeated readers need safe lifetimes; they need not each write a common lifetime
counter. Linux's [folio-read proposal](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/%2B/refs/heads/noref-filemap-read-with-llm)
addresses that bookkeeping and its CPU cache-coherence cost. FreeHold excludes
that coherence machinery, but atomic counters still consume scheduled memory-bank
and owner service work. An immutable resident window permits retention to be
established at an explicit boundary and reused for several reads.

Adopt that narrow obligation. A blanket reference-count ban would conflict with
mutable CoW extent sharing and contained `Arc` use. A promise of linear scaling
would exceed the finite memory, crypto, ring and storage-service budgets. Retaining
a window also spends memory and adds a retirement proof, so admission charges that
cost beside the avoided common writes. No Linux code or reclamation algorithm is
incorporated, and RCU is not a required implementation.

The qualifying operation reads an exact byte interval of one already resident,
immutable version under a live admitted reservation. A reservation is bounded
retention, not a new authority source. The service checks the current caller's
rights at each operation; namespace deletion, grant revocation or profile teardown
cannot be bypassed by holding a reservation. Resident bytes and retained metadata
stay inside the existing domain/island and delegation rules.

## Interface and resource record

The selected representation declares these typed inputs and transitions:

- Admission binds a storage owner, domain, exact object version, resident byte
  window and applicable authenticated root. It establishes a charged live range
  before acknowledging success. System-image roots identify the admitted generation;
  a generation change cannot silently rebind an existing reservation.
- Read supplies that reservation and an in-window offset/length. It checks current
  authority, identity and byte authentication before returning payload. Admission
  authentication may be reused only while the exact root/version/window resides
  in owner-controlled backing with no writable alias, capability-enforced write
  exclusion, end-to-end ECC and the retirement barrier. Every read validates the
  retained binding and current key/root/reservation epoch; close, reset, key
  erasure or identity change invalidates it. This preserves R-10-001's root binding
  and R-10-012's authenticate-then-return rule without rehashing protected bytes.
  A mutable host buffer or an unproved exclusion boundary still requires byte
  authentication on every read; a prior descriptor alone is insufficient.
- Renewal and retirement are explicit operations. The owner closes admission and
  prevents new reads before completing outstanding operations and the existing
  revocation/reuse barrier. A holder cannot force indefinite waiting for its
  acknowledgement. Reset/crash does not restore volatile reservations as authority.

Composition records finite bounds for resident backing and metadata, holders,
outstanding reads/transfers, request length, retention/renewal policy, retained
predecessors, quarantine and retirement steps. Those bounds include bytes held
while a CoW replacement, deletion or generation change is pending. Counter
exhaustion cannot wrap into a live identifier or count. Exhaustion returns the
declared refusal or enters a separately bounded lawful fallback; it does not
silently fall back to unbounded pinning or reclaim live backing.

Statically retained generation bytes and revocable owner-held windows are possible
representations, subject to these same identity, authority and lifetime obligations.
The contract selects no cache geometry or replacement algorithm. Retained capacity,
admission/renewal/retirement work and each fallback are inputs to the existing
memory plan and temporal admission, rather than amortized costs omitted from WCET.

Q44's resident adapter begins with M4.4b-i's accepted scalar effects and the
existing revocation interface, under the [retirement ownership and qualification
order](workflow-formal.md#concrete-retirement-adapters-and-qualification-order).
It establishes correspondence for its actual holder/window shape and adds any
required bounded read/transfer completion and reusable-backing evidence; scalar
fresh replacement alone proves no sweep. Later group/elastic extensions and
Q32b/Q34f's two-consumer checkpoint are not prerequisites for Q44 or M8a.
Sharing receipt construction cannot add common per-read writes or a wait for
holder cooperation. Current authority and authentication are still checked on
every read, and an unavailable retirement operation refuses the candidate shape
rather than weakening the holder-independent bound.

## Traffic classification

For successful reads under fixed live reservations, the complete caller-to-owner
path issues no read-triggered write to lifetime, pin/reference-count,
replacement-recency or hit-count metadata common to reader sessions. A common
counter updated by one storage owner on behalf of every reader is still common
metadata. Performing a release/reacquire around each read is a hidden per-read
reservation event and does not satisfy the path.

Enumerate the concrete stored state and classify every observed write. Bounded
request/session-private state and SPSC publication retain their own counts; any
other read work, including authentication and diagnostics, is separately enumerated
and charged. This classification cannot hide a common lifetime or replacement
write behind a ring handler, callback, statistics label or batch wrapper. Mutable
CoW extent accounting, cache misses/fills and explicit admission/renewal/retirement
are outside the zero-per-read class and have their own declared resource bounds.

Record read count N, explicit reservation events, bytes returned and writes by
class. With admission/renewal/retirement events fixed, varying N through the declared
finite witness range adds zero writes in the prohibited common class. Total work
need not be zero or independent of N: copies, authentication, private bookkeeping
and publication still cost work, and a single storage owner may serialize requests.
Counts are behavioral evidence, not timing measurements or throughput benchmarks.

## Qualification and controls

Use an inhabited implementation with at least two independent reader sessions
reading the same resident version repeatedly under a fixed reservation schedule.
Return independently checked expected bytes, including boundary-length reads;
missing payload, an always-refusing reader, singleton-only execution and omitted
or incomplete observation cannot qualify. Complete execution and independently
checked payload must establish that the reads actually ran and every concrete
writer was covered; a complete execution may legitimately issue zero stores. Bind evidence to the exact source, configuration,
reservation bounds, write classification and executable/target artifact.

Exercise lifecycle cuts during admitted reads and outstanding transfers: eviction,
delete, CoW replacement, generation-root change, close, grant revocation, holder
failure and reset/crash. Old authorized operations see the exact retained version,
or the existing bounded refusal; an old handle never redirects to replacement
bytes. Mutation and zeroization wait until no authorized reader or accepted transfer can
access the range; reuse follows completed containment, sweep and zeroization under
R-08-004, R-08-006 and R-08-007a. No crash snapshot recreates the old authority.
Wrong domain, version, root, out-of-window request or failed authentication returns
no payload. Exhaust each declared resource and exercise the chosen refusal/fallback
and counter limits; verify the retirement bound without a cooperative holder.

Keep a passing control beside each deliberately defective construction. Compile
controls that add a common per-read increment/decrement, replacement touch or
hidden reacquisition; each must fail the traffic predicate while serving the same
correct bytes. Premature reuse, old-handle rebinding, omitted domain/root/authentication
checks, counter wrap and unbounded holder-wait controls must fail their intended
lifetime/resource predicate. Distinguish a control that does not compile from an
executed rejection; investigate any survivor.

The reference theorem states preservation of version/authority and reuse safety,
the bounded resource and retirement obligations, and the classified traffic
property. Review its inhabited premises and rejected examples, then compile and
check assumptions through the locked proof workflow. The concrete storage owner
and target trace must refine that reference; a fixture count does not provide this
connection. M5.3d's target join runs the system-image and user-data instances
through the same implementation. Complete proof/model/RTL suites and all benchmarks
remain GitHub Actions-only under the repository's validation handoff.

### Authenticated reads through physical reuse

Run the [paired reader](../../../components/storage/resident-reads.md#physical-sweep-of-both-resident-service-allocations)
with both `--authenticated` and `--reclaim` on the focused simulator.
The two images must agree through the closed read windows on both volumes,
including the device profile, ordered block reads, verified contents,
predecessor behavior and store classifications. Both snapshots belong to
the writable inventory even though the clients receive read-only grants.
Compare the complete sweep with a second run leaving the user typed store
unscanned. Require the omitted span and two remaining saved references to
account for the entire difference. The second run must halt before either
allocation is cleared or released. Check zeroing and fresh use of both
allocations after complete coverage.

Use separate logs and the same simulator, compiler and native publication.
Exercise the comparison with changed window, device and retirement results
in the [observer tests](../../../tools/tests/test_storage_resident_join.py).
The fixture omits the installed kernel, device holders and scheduling.

### Reading committed redo before home installation

Use the [publication replay](../../../components/storage/resident-reads.md#publication-and-recovery-on-the-modeled-device)
at the first barrier after both replacement primaries have landed.
Require cold native recovery of generation 3 on each volume while the
durable home leaves still differ from the replacement. Give the two
purecap clients read-only snapshots from the modeled device, including
the journal state and first frame. Use the existing protected crypto
imports and public development keys.

For this one-leaf transaction accept only the authenticated primary
and its exact active frame. Verify the count, target, generation,
domain, epoch, tag, content identity, frame MAC and ordered manifest
against the checkpoint. Open the journal ciphertext and look up the
typed key before delivering the authenticated extent. Compare protected
arguments, results and the caller's actual returned bytes against the
native publication. Change frame ciphertext and MAC bytes on copies of
the same medium. Require refusal before opening a leaf or returning
payload, even with a valid older mirror. Exercise both volumes.

This checkpoint covers read-only recovery of one rollbackable
transaction. The [storage recovery policy](../storage-recovery-policy.md#selected-policy-and-implementation-criteria)
still requires general reopen, durable repair, subsequent reuse and
acknowledgment under the installed writer and independent Fresh seal.

### Failure isolation during committed redo

Q44-xvii uses the same interrupted publication, protected reader binary
and public keys as [the two-volume redo trial](#reading-committed-redo-before-home-installation).
Change a single volume in the modeled medium. On the system volume,
change the frame authenticator. On the user volume, change the extent
ciphertext after leaving the complete journal and both checkpoints
intact. Exercise each change in its own run. Require the exact failing
verification on the affected volume and zero caller stores there.
An extent failure must clear the entire private reply, skip the
payload digest and report no bytes. Require the unchanged volume to
authenticate the original request and deliver the exact replacement
bytes once. Check both individual outcomes against the protected calls,
ordered stores and returned lengths. Reject swapped or missing verdicts
and attempts to deliver either payload before its own digest.
The fixture still supplies the expected generation and the snapshots.

### Completing interrupted replacement on the modeled device

Q44-xviii starts from the [same pre-installation readback](#reading-committed-redo-before-home-installation).
Give a cold native PIO client just that two-volume medium. Check both
retained and replacement values before generating a single repair write.
Use the existing typed PIO persistence path and capture its actual writes
and flushes. On Sail, replay the commands from that readback and compare
every transfer with the independently captured uninterrupted publication.
Install each home leaf before its journal can be reused, preserve
the peer throughout each write, and match both mirrors and both original
nonce reservations at completion.

Stop after each repair write and flush. Recover the old and new keys
from every resulting device image in a fresh process. Repairing the same
cut again must issue only the remaining changed writes and reach the
identical final bytes. Reopening the completed medium must issue no
repair writes. Verify that the subsequent deletion can still commit
generation 4. Reject wrong write order, changed transferred bytes,
early journal reuse and missing flushes. This bounded controller
replay uses the native writer and rollbackable test volumes. The installed
purecap writer and Fresh seals remain open.

### Repairing from the protected reader on Sail

Q44-xix starts with the [interrupted replacement](#completing-interrupted-replacement-on-the-modeled-device)
on the same two rollbackable volumes. Run the protected redo clients
and a serialized purecap writer on Sail in one image. Only a successful
read of that volume's complete replacement authorizes repair. Derive
the home leaf from the verified frame, the reusable journal marker from
its checked header and the mirror from the selected primary. Keep device
authority with the switcher and the snapshots read-only for the clients.
The image receives no native repair commands or precomputed repair bytes.

Match ordered device writes, fences, completions, acknowledgments and
flushes with the independent native repair. Require the complete readback
after success to match the uninterrupted publication and reopen both keys
in a fresh native process. Compare intermediate states to the native
repair prefixes that passed cold recovery. Reuse the [failure cases](#failure-isolation-during-committed-redo).
Require no repair commands for a refused volume and exact repair of its
healthy peer. Reject premature journal release, wrong destinations, changed
bytes, missing barriers and incorrect readback. This fixed-geometry run
does not qualify the installed writer, general recovery or Fresh seals.

Check the transition to the home copy independently in the native
[two-volume recovery fixture](../../../components/storage/host/typed_device.c).
After each repair command, change the last ciphertext byte of the
affected leaf on separate copies of the medium. Before journal release,
a sound frame must restore a damaged home leaf and a damaged active
frame must stop reopen even if the home leaf is complete. After release,
require the reverse outcomes. On success check both versions on both
volumes and the reservation. On failure check the exact reopen refusal
before either value is reported for the affected volume.

## Acceptance boundary

A successful qualification establishes the stated no-common-write path and its
safe bounded lifetime. It does not establish cache-hit rate, arbitrary linear
throughput, immunity to all shared metadata costs, NAND endurance, physical memory
retention or completion of the remaining storage proof chain. The existing storage
recovery policy, confidentiality, temporal admission, revocation and hardware
isolation obligations remain prerequisites at their own boundaries.
