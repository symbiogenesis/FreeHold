# Paired inbox on two host endpoints

Q50j's [host model](../../../tools/vos/paired_inbox.py#Transfer)
exercises the [private pair](../../spec.md#r-09-006d)
and [remote inbox effect](../../spec.md#r-12-032b). Each enrollment epoch
permits one transaction in each direction. A transaction names its epoch,
ordered devices, principals, running images and inboxes. Reversing the endpoints
selects a separate transaction and independent inventory. The sender's
trusted path binds the exact snapshot identifier and document bytes to that
transaction. The receiver independently admits the transaction and identifier.
Both bindings stay fixed until revoked or expired.

## Service window and custody

The public schedule has two rounds. In the first, the sender can transmit
one document of up to 64 KiB and the receiver can return a receipt. In the
second, the sender can ask about that same publication and the receiver
can return its status. Each slot has a fixed envelope size and an inactive
operation sends cover. The document slot ends at the publication deadline.
Receipt and status slots cannot extend it. The two directions can run
concurrently. Success requires delivery within the slots, sufficient
inventory, surviving custody, both live authorizations and sealed storage.

Each endpoint independently reserves a whole round in rollback-resistant
state before using either slot. Reserve one pad byte per envelope byte
including padding and cover, and one separate authentication allocation
per slot. Both copies of each allocation are specific to the ordered
transaction and slot. Each endpoint has one attempt per slot, including
failed authentication. Power loss destroys volatile rights to the rest
of a reserved round. It cannot restore inventory. Unused, independently
provisioned reconciliation material can still resolve an uncertain result.
Exhaustion closes the affected operation. There is no alternate transport.

The adversary can drop, delay, repeat, reorder or replace public frames.
A frame exposes the transaction, scheduled slot, fixed extent and two opaque
values for the sealed body and its authentication. Ideal custody opens
only the issued frame in its original context. The model assumes endpoint
integrity, independent matching material, trusted enrollment and time,
private storage, no accessible backup and no compromise. It models no
concrete key or cryptographic algorithm.

The [private decoder](../../../tools/vos/paired_inbox.py#decode)
reads an operation byte, a nonzero 64-bit snapshot identifier and a
32-bit body length in network byte order. Only the document slot has
space for payload bytes. Bytes beyond the declared length are zero
and an all-zero envelope represents cover. The authenticated public
transaction supplies the rest of the identity.

## Ordering and persistence

The local holder can cancel before transmission. After transmission, no
remote cancellation follows from a sender-side change. The receiver checks
its own live grant at publication. If its revocation, crash or deadline
intervenes between staging and publication, the pending document cannot
commit. The only publication transition seals the inbox object and duplicate
suppression record together. Its receipt can only describe that sealed
outcome. A status query reads the same outcome and confers no new write.
Without authenticated evidence of a commit, delivery remains unknown.

Each persistent transition consumes an admitted
[freshness epoch](../../spec.md#r-10-013c) at that endpoint. The host
abstracts atomic epoch publication and an independently protected current
head. Recovery rejects a missing or changed head, including stale media
with apparently available inventory. A fence permanently closes the old
namespace before replacing a peer or reclaiming its transaction record.
A replacement needs a greater epoch and independent provisioning. The
inbox object survives ordinary retirement.
Each endpoint seals its successor once. If only one seal succeeds,
the route cannot be reused. Fresh provisioning and recovery from that
outage remain external.

## Acceptance boundary

Run `python tools/run.py test --only test_paired_inbox` for the
[host controls](../../../tools/tests/test_paired_inbox.py).
Exercise both directions with distinct full-size documents. Verify exact
decoded meaning, cover and silence, endpoint and image binding, forged
and replayed frames, repeated submissions, conflicting contents, independent
resource exhaustion, crash cuts around both reservations and publication,
receiver revocation races, lost acknowledgements, query-only recovery,
stale media and replay across retirement. Check every prefix of the bounded
publication races for at most one durable write and compare the loss and
restart cases with an independent outcome calculation.
The races permute two deliveries, two publication attempts, a receiver
restart, cancellation and expiry. The second campaign crosses every subset
of lost frames with one cut per endpoint at each modeled boundary. The
schedule comparison renames opaque values in first-seen order.

### Receiver proof boundary

The [publication and receipt theorem](../../../proofs/PairedInbox.v#publication_and_reply_safety)
quantifies over all finite interleavings of reservation, arrival,
publication, power loss, revocation, expiry,
authenticated status requests and retirement for one ordered epoch.
The trace contains at most one publication, even on untrusted
arrivals. Every success response has an earlier matching durable
publication. Under the separate hypothesis that every frame passing
authentication carries the holder's exact release, the
[content theorem](../../../proofs/PairedInbox.v#committed_exact_release)
shows that the committed document equals that release and its request
matches the receiver's independent admission. A
[counterexample](../../../proofs/PairedInbox.v#rebound_content_violates_provenance)
demonstrates the need for this hypothesis. If the channel authenticates
changed bytes under the same request, the receiver publishes those bytes.

This projection starts after the receiver checks its current media. A rejected
restore cannot replace the protected head. A crash discards a staged candidate
and burns any reserved rights. Inventory remains available only if the
reservation never sealed. Replenishment opens a separate epoch.
The proof allows repeated status requests through an abstract
authenticated interface. Key and slot accounting, concrete message decoding,
sender behavior and the correspondence between this projection and
the host model stay outside the theorem.

### Finite comparison with the host

In the provisioned guest, run
`python3 tools/run.py test --only test_paired_inbox_comparison`.
The [comparison](../../../tools/tests/test_paired_inbox_comparison.py)
drives both directions with small binary documents, maps the fixed endpoint
names to distinct natural numbers and compares each observed payload byte.
The generated equalities compare the host's publication, receipt or status
and durable inbox with the receiver projection. The cases cover ordinary
delivery, a lost receipt followed by restart and reconciliation, a missed
deadline, interruption before publication, cancellation, admission mismatch,
tag substitution, repeated publication attempts and retirement. The test
requires kernel replay of the matching results. Changing one observed
payload while keeping the request and input trace fixed must fail conversion.

## Ideal channel observations

Fix the ordered endpoints and images, epoch, public schedule and initial
observer information. Each direction has a document opportunity, a return
receipt, a query and a return status. For each opportunity the public
controller, given the observed prefix, selects transmission, silence,
abort or reset and the permitted metadata. The private controller may
choose the document or cover and the contents of the return slots on
the basis of private state and that prefix. A final public function
includes the last channel action, teardown and permitted outcome.

The [paired window equality](../../../proofs/PairedTranscript.v#paired_window_equality)
gives identical event counts and total weights for every Boolean test
of the joint history. It specializes the
[schedule result](../../../proofs/PairedTranscript.v#equal_event_weights)
to the two 64 KiB opportunities and their return and reconciliation slots.
The two private runs share the public controller and opening disclosure.
Each can choose cover independently in every slot, including a return
slot. A [visible change to the outcome](../../../proofs/PairedTranscript.v#public_outcomes_matter)
can distinguish runs outside that boundary.

Each pad bit is an independent uniform choice. On a message bit, exclusive
or either retains or exchanges the two equally weighted branches. The
[resulting permutation](../../../proofs/PairedTranscript.v#uniform_mask)
preserves multiplicity. After matching ciphertexts, the same public
context, slot and ciphertext enter the tag projection under fresh
independent authentication material. Matching observations feed the
same next public decision. The
[sample count](../../../proofs/PairedTranscript.v#exact_sample_space)
includes unused draws on silent paths so adaptive choices preserve
probability. The proof uses induction and never enumerates a full window.

The [same comparison](#finite-comparison-with-the-host) checks the
[private message](../../../proofs/PairedTranscript.v#message)
against the host's network-order header and small binary body in each
direction and slot. It checks that the host pads the remaining extent
with zero bytes and every cover slot has that same fixed extent.
The [body bound](../../../proofs/PairedTranscript.v#bounded_body)
requires a document within capacity. Its 64-bit snapshot identifier
comes from the host's bounded input.

Assume authenticated, confidential provisioning, private endpoint
storage and no visible backup or commitment to private data or keys.
Freeze the active channel's auxiliary randomness in the controller.
The ideal channel accepts only its unmodified emissions. All visible
timing, responses to interference, disclosures and failures must follow
the common public functions. Establishing those facts for the executing
endpoints remains separate.

This checkpoint leaves real provisioning and destruction, executable
correspondence for both admitted images, physical storage and epoch rate
qualification, all observable setup, reset and backup behavior, and the
composable transcript and forgery proofs with Q50j. It supplies no
disaster-survivable acknowledgement or liveness under partition.
