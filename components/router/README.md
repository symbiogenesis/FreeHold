# Contained Object Router and Credential Handles

The [router](src/router.c) implements the [namespace and credential contract](../../docs/implementation/contracts/service-authoring.md#1-object-router-and-credential-handles)
in C17. Its [API](include/vos_router.h) uses bounded caller-owned storage.
[Namespace model](../../proofs/ObjectRouter.v) · [Credential model](../../proofs/CredentialHandles.v)

## Validation <a id="files"></a>

Use the [component test commands](../README.md#running-component-tests) with
[`test_router_c`](../../tools/tests/test_router_c.py) to run the reference
comparisons and, on Linux, the [native controls](test/test_router.c).

## Scope and boundaries

- **Namespaces.** The router rejects tagged index keys, cross-domain writes
  or extents and stale session epochs. Returned capabilities must derive
  from the caller's namespace capability.
- **Subscriptions.** Only committed changes produce deltas. A full queue
  cannot stall the commit. Overflow leaves one `VOS_DELTA_RESCAN` marker
  and suspends deltas until rescan. Reboot erases all subscriptions.
- **Credentials.** Delegation may only narrow the rights in the handle.
  The server checks trusted-path consent, shares the account counter across
  handles and refuses raw export. The logical C handles model sealing.
  Hardware sealing and key custody still require separate evidence.

## Read one member

The [member view](../../docs/implementation/contracts/service-authoring.md#browsing-a-structured-object)
operates on an immutable source and a validated table of uncompressed
spans. The owner supplies a read-only source capability, its domain-keyed
content address, and a conversion record with the selected
[edge ID](../../tools/composer/README.md#review-and-compare-routes),
package version and checked bounds. The host uses the byte limit for this
conversion's resource bound. All records and buffers have separate storage.

1. Call `vos_router_member_at` with a bounded ordinal. The returned count,
   label and length contain no source pointer. Render label bytes as
   untrusted text. Even identical labels identify no object. Check the
   separate `extraction` status. A different type or oversized member can
   still be listed. To change the conversion, select the appropriate
   reviewed edge and obtain a fresh selection on the same source version.
2. Pass the selection to `vos_router_member_read`. The router repeats
   the live checks and compares the complete selection before using
   the domain's private, initially empty cache. The ordinal is the only
   conversion parameter here. Supply a separate destination and consume
   only its returned length after success. Failure leaves the output alone.

The owner serializes both operations with revocation and keeps the projection,
session and route immutable during each call. The single cache entry stays
private to one domain through its whole lifetime. Admission, authenticating
the projection and conversion record, verified format decoding, storage
commit and issuing the resulting object capability remain target work.

## Live-query handoff

The [host rescan contract](../../docs/implementation/contracts/service-authoring.md#resuming-a-live-query)
uses a single serialized owner. Establishment keeps the
[initial live subscription and rescan marker](../../proofs/ObjectRouter.v#spec_establish).
The owner leaves that marker alone until the first cut. Earlier commits are
already covered by the snapshot at that cut. This guard extends the host
protocol beyond [the publisher model](../../proofs/ObjectRouter.v#spec_publish),
which admits appending to the initial marker. On marker-free live inputs the
original delta publisher retains its bounded prefix and overflow behavior.

1. At the cut, call `vos_router_rescan_begin` with the current session and
   an immutable sorted projection retained by the owner. Its array, the
   subscription, queue and output storage are separate. Keep composition
   fixed. The owner supplies the query, root and commit position. The
   subscription consumes the marker and obsolete prefix.
2. Call `vos_router_rescan_page` with the same view and current session.
   The ordinal of the first unchecked object separates adjacent pages.
   Only the explicit end result allows release. Pass a null view on source
   failure. The projection and each page are bounded by `result_bound`.
3. Starting immediately after the cut, use `vos_router_publish_at` for each
   commit, including those without matching changes. During a scan,
   `queue_bound` independently caps committed positions and pending deltas.
   The owner keeps the queue private until handoff. A discontinuity or
   overflow requires a fresh scan. A publication error concerns the
   subscription only and cannot undo or stall a commit.
4. Serialize `vos_router_rescan_finish` with publication at the current
   position. It rechecks session and source before copying the complete
   snapshot and exposing the queued suffix in order. Continue publishing
   with positions after handoff. Reboot clears all volatile scan state.

The host controls compare results and changes with direct replay. The
storage and ring integration still owes real authenticated snapshots,
serialized capture, lifetimes, delivery and proof of the extended protocol.
