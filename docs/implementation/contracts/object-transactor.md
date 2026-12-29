# Object-store and transactor authoring contract

M5.4-i supplies the [bounded C transactor](../../../components/transactor/README.md) and the
Gallina proofs below. M5.4-ii retains purecap integration with storage, boot,
admission and witness checks in the [project plan](../../../PLAN.md). R-06-005,
R-10-001, R-10-001a, R-10-009, R-10-032, R-11-001, R-11-002, R-11-005 and R-13-023b
govern the boundary. [Requirements register](../../requirements-register.md)

The source artifact is `proofs/ObjectTransactor.v`. It uses [JournalIndex.v](../../../proofs/JournalIndex.v) for journal records, stores, filters and replay. [KeyspaceDomains.v](../../../proofs/KeyspaceDomains.v) retains the keyspace, domains and freshness-epoch semantics. The transactor changes signed image roots and never redefines that mutable-store algebra. [RotFirmware.v](../../../proofs/RotFirmware.v) and [RomVerifier.v](../../../proofs/RomVerifier.v) retain the counter and boot verifier. The transactor reads the floor; advancing or resealing a counter is not one of its effects.

## Source-level acceptance

Journal replay builds the selected prefix's transaction-closure index once and
replays against that index, rather than rescanning the prefix for every record.
The binary-ID index must prove lookup equality with `JournalIndex.commits` for
every transaction and exact `apply_all` result equality for every initial store.
The selected cut, record order, closing-record semantics and rejected incomplete
transactions remain unchanged. Space is bounded by admitted transaction-ID bits
and selected records; lookup follows ID bits, never a sparse array sized by an
untrusted maximum ID. Positive, absent and repeated-closing cases plus both
recovery disciplines have executable agreement witnesses. This is an equivalent
executable refinement; it supplies no target WCET or complete recovery protocol.

The artifact must compile and pass the repository's native constant inventory, exact empty assumption-set check, theorem-type binding, record-witness check and kernel recheck. General properties need jointly satisfiable premises and a positive constructed machine. A checksum, signature, proof-checker or health boolean is an explicit abstract interface, not a proof that its real implementation is trustworthy.

The following independent failures must be exhibited and refused by the relevant obligation:

- Returning bytes whose content address differs from the requested name, and returning an object outside the boot-attested root's authenticated closure. Every traversed object must be authenticated before its links can authorize descendants. Exhausting the declared walk depth with children still pending refuses the image rather than treating its truncated prefix as complete.
- Selecting an unverified root copy, selecting a lower verifying version over a higher one, or following an untrusted stored slot pointer.
- Modifying the running slot during staging, retaining a stale admission verdict after replacing a candidate, or flipping after verification refused the candidate.
- Booting a candidate below the floor, lowering the floor, or having the transactor itself advance/reseal that floor.
- Remaining on an unhealthy candidate when a permitted predecessor is available, or falling back through the floor. The retained predecessor is the exact previous live root recorded by a flip; restaging invalidates it. Fallback rechecks retention, signature/root bytes, complete image, admission and both floor guards. A staged or unauthenticated root cannot become a predecessor merely because its version is high enough. The absence of a permitted predecessor is an explicit unresolved recovery handoff, not permission to boot the refused predecessor.
- Treating journal commit membership alone as evidence that the staged image is complete, or pinning an inconsistent checkpoint. The exact base and admitted package identities require the qualified witness-evidence decision; selective delivery of separately valid logged variants remains possible.

Generated crash prefixes and every declared tear location in the staging journal run through both raw recovery arms as comparison/refutation evidence. R-10-002a selects the complete authenticated prefix-redo implementation; neither raw filter alone supplies that protocol. A completely staged candidate is admitted when all independent guards hold; each required guard has a refusing witness. Generated checks and focused mutation probes report their actual domain, and any survivors remain findings rather than being hidden by changing that domain. The authorable source slice has no blanket requirement to mutate every fixture literal; its theorem and refusal obligations above are the fixed acceptance criteria.

## Execution predicate and open producers

### Path-local runtime reader

R-10-001's runtime reader accepts an explicit bounded root-to-object witness.
Starting from the boot-attested root, it reads and authenticates the current
object before using any child address, checks that the witness's next address
occurs in that object's ordered child list, and repeats until the requested
object is reached. The canonical encoding covers both object bytes and the
ordered child addresses. Missing bytes, a hash or link mismatch, a wrong final
address, a cycle or exhausted depth bound returns no object bytes. Work is
proportional to the supplied path and encoded objects on it, never the population
of unrelated descendants. The witness is untrusted routing data, not authority.

The existing `dag_intact` and `spec_read` model a cold whole-image audit and its
stronger completeness property. A path reader cannot prove that an unrelated
subtree is currently intact; preserving that theorem by adding a whole-tree scan
would defeat the runtime contract. Admission/commit still checks completeness,
and a runtime theorem instead proves authentication of every followed link and
the requested object's root-bound content. Cryptographic binding of the canonical
encoding remains the existing hash/descriptor premise, never an axiom that
silently equates an arbitrary hash with an injective function.

The executable path witness must have inhabited root and descendant cases,
refuse a correctly named leaf reached through an unauthenticated parent, refuse
wrong-root/link/hash/depth substitutions, and continue to read a valid path when
an unrelated subtree is unavailable. Its success theorem preserves the exact
returned bytes and authenticates every visited object; a generated family varies
path length and sibling population independently to check bounded work. Focused
compilation and kernel recheck precede user-managed fresh hosted proof acceptance.
This is a new runtime specification beside the cold audit, not a repair that
weakens the audit's existing statement.

M5.4 consumes M5.3d's [early executable publication checkpoint](../storage-recovery-policy.md#early-executable-publication-checkpoint)
for bounded staging, independently verified publication and persistent reopen.
Its adapter reuses that crash-cut campaign and adds candidate-admission,
floor/witness, next-boot and health-fallback observations. It owns those policy
decisions and their refinement; it does not duplicate the storage transaction
engine or treat a successful storage publication as generation admission.

### Checked package handoff

The bounded [reuse transaction](production-admission.md#fixed-artifacts-and-authenticated-checking-reuse)
uses a single trusted writer. Store the complete authenticated generation
record and canonical package snapshot together in the inactive host slot.
Read them back before advancing the separately protected boot selection.
A fresh reader uses that selection alone. Test cuts before slot replacement
and before and after selection, stale writers, wrong keys, substituted bytes
and reuse after reopening with fresh layout, linkage and generation checks.

For the native comparison, the signed root object has one child naming the
base DAG. Its payload is the eight bytes `VOSCHK1\0`, a positive little-endian
64-bit version, then the SHA-256 identities of the image, generation input
and checked set in that order. Require agreement with the trusted checker
outputs and the signed version. Check the [snapshot](fixed-packages.md#reusing-checked-proofs-across-generations)
extent, ordered membership and digest before the protected commit entry
can flip. Reuse the existing signature, floor, witness and whole-DAG checks.
Restore only from the verified live root, including after health fallback.
Cross-check host-produced bytes with native C and refuse changes to each
binding, malformed snapshots and missing children without releasing a
checked root or changing the live selection.

The host selection and checker callbacks are trusted fixtures. The installed
RoT, persistent device, checker refinement and measured boots remain required.

### Persistent update and fallback observations

Adapt the [VioletOS staged update and reboot test](https://github.com/Immortal-Protocols/VioletOS/blob/9dd12980b26fe04e2988a78fe897cfa14e92ebfc/targets/qemu/test_system.py#L515-L551)
to M5.4-ii's target campaign with `python tools/run.py model corpus`. Stage
through the installed device and storage path. At staging, publication and
each subsequent boot, independently decode the persisted slot copies,
candidate and retained roots from the device image. Compare with the signed
inputs, actual counter and witness pin, and the boot measurement. Flush only
as the protocol directs. Drop all volatile state between runs and reopen the
same media with the surviving RoT state. Neither the writer's in-memory
selection nor its success message supplies the expected bytes.

* Stage without flipping and reboot. The running slot remains unchanged.
  Corrupted or misbound objects return no bytes and cannot enter publication.
* Publish a verified candidate. Observe its measured trial boot, pass health
  and reboot again to establish durable selection. Repeat from the initial
  state with failed health. Require the exact eligible predecessor at the
  next measured boot, including its [retained data interpretation](../storage-recovery-policy.md#predecessor-interpretation).
* Repeat with a substituted predecessor, a raised floor and stale witness
  evidence separately. Require the corresponding refusal. If no permitted
  fallback remains, observe the recovery handoff. No failure authorizes an
  unverified generation, reverses a pin or lowers a floor.

Replay cuts on both sides of each durable transition. Check that no
unpublished candidate becomes bootable merely by having a higher version.
Each boot starts [before first unlock](../../spec.md#r-09-017). Confirm that
protected data remains inaccessible to the restarted system until authorized
unlock and that the admitted reader recovers acknowledged state afterward.

The selected [storage recovery policy](../storage-recovery-policy.md), persistent image adapter, byte decoder/authentication bridge, executable storage package, health/escalation policy, root-publication interface and M3.5 boot/counter path are needed for that predicate. M6.2b owns proof checking; M6.2c owns the actual witness-evidence reader and its refinement. Until those joins exist, completing the reference artifact is partial M5.4 progress and cannot close the implementation item.
