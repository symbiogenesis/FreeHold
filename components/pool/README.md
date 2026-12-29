# Elastic Pool Service and Member Heap Library

Original Apache-2.0 GC-free C17 implementation of the elastic pool service and
default member heap library (`Q34c-ii-a`), authored against
[ElasticPool.v](../../proofs/ElasticPool.v) and
[elastic_pool.py](../../tools/vos/elastic_pool.py). Incorporates no CheriBSD or
other upstream allocator code.

## Files

| Artifact | Purpose |
| --- | --- |
| [include/vos_elastic_pool.h](include/vos_elastic_pool.h) | Composition-fixed size-class table (`16`–`65536` bytes), plan/slot/holder/domain structures, and public status codes |
| [src/elastic_pool.c](src/elastic_pool.c) | 5-phase two-generation quarantine, eager zeroing, exact granule narrowing without runtime `CRRL`/`CRAM`, per-island 8-byte revocation-granule separation, `LinkedMetaState` holder barrier wired to [vos_effects.h](../../kernel/include/vos_effects.h), nested heap lifetime invalidation, and exhausted-class refusal |
| [test/test_elastic_pool.c](test/test_elastic_pool.c) | Native ASan/UBSan self-checks and `--trace` differential harness |

Every nested heap depends on a live grant from its parent. The service walks
to the root once, checking each grant against the issuing pool's live slot.
The walk uses constant stack space. A stale link or failure to reach the root
within `VOS_POOL_MAX_SLOTS` pool visits returns `VOS_POOL_ERR_PARENT_DEAD`.

## Profile and Verification

Authored under [c-language-profile.md](../../docs/implementation/c-language-profile.md):
caller-owned backing buffers, zero dynamic allocation, bounded loops, and no
pointer-to-integer casts. Run `python3 tools/run.py test --only test_elastic_pool_c`
on Linux for the native ASan/UBSan suite, differential comparison against
`vos.elastic_pool`, and compiled behavioral mutation controls.

The native fixture owns its diagnostic history and retains the first 256 events
by default, counting later events as dropped. Its build enables capture with
`VOS_POOL_TEST_TRACE`. The standard pool object has no history, and its build
omits the capture calls. Capacity telemetry is governed by
[R-16-028](../../docs/spec.md#r-16-028).

## Purecap pool acceptance

For the executable portion of Q34c-ii-b, compile the service with the
qualified Q39 compiler, assemble it and exercise a single-slot plan on a
source-matched Sail build. Use a bounded pool, stack, backing region and
grant records. Check allocation, writes, release, delayed holder refusal,
barrier and sweep transitions, exhaustion during quarantine, zeroing on
reuse and stale release refusal with the new grant intact. Bind the report
to the service and harness sources, compiler, image, simulator and trace.

Keep the kernel effect pointer unbound. Any kernel effect call must fail
this exercise. The live M4.4/R2 bitmap and revocation sweep, installed
authority, Gallina correspondence and cold hosted qualification remain
open. The exercised grant is the service's checked record.
