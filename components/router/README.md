# Contained Object Router and Credential Handles

GC-free ISO C17 implementation of the host-authorable object-router and
protocol-credential boundaries specified in
[ObjectRouter.v](../../proofs/ObjectRouter.v),
[CredentialHandles.v](../../proofs/CredentialHandles.v), and
[service-authoring.md](../../docs/implementation/contracts/service-authoring.md#1-object-router-and-credential-handles).

## Files

- [vos_router.h](include/vos_router.h): public types and entry points using
  explicit caller-owned bounded storage with no heap allocation or recursion.
- [router.c](src/router.c): private namespace index write validation,
  session-scoped capability routing, bounded live-query delta publication,
  reboot erasure/rescan recovery, and sealed seven-binding credential handle
  authorization and monotone delegation.
- [test_router.c](test/test_router.c): host C17 positive and negative control
  suite executed under ASan/UBSan and compiled mutation controls via
  `python3 tools/run.py test --only test_router_c`.

## Scope and boundaries

- **Private namespaces (`R-10-005b`, `R-12-024a`, `R-12-024e`)**: rejects
  tagged words inside declared index extents, rejects cross-domain index
  extents and cross-domain writes, enforces session revocation-epoch matching,
  and guarantees returned object capabilities are derivable from the caller's
  presented namespace capability.
- **Bounded live-query delta streams (`R-10-005c`, `R-08-046`)**: validates
  composition-fixed queue and result bounds, publishes only after commit without
  backpressuring commit on full rings or overflowing subscriptions, collapses
  overflow to a single `VOS_DELTA_RESCAN` marker with no subsequent deltas, and
  erases all subscriptions on reboot so recovery re-establishes with rescan.
- **Sealed seven-binding credential handles (`R-12-015a`, `R-12-015b`)**:
  binds protocol role, principal, peer/origin scope bitset, permitted operations
  bitset, transcript/domain separator, use-count ceiling, and expiry over a
  shared server-owned account counter; refuses raw handle export and widened
  delegation; enforces server-side trusted-path consent. Logical handle values
  in C do not establish hardware CHERI sealing or cryptographic key custody.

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
