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

[Native reader histories](native-readers.md) exercise the separate client
that binds each borrow to a holder and receipt.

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

Run the [target probe](../../tools/vos/elastic_pool_target.py#run) with a
fresh output directory from the checkout root.

```console
python tools/run.py copy-service probe-pool --ccomp CCOMP --build BUILD --out out/pool
```

Use the [qualified Q39 compiler](../../tools/vos/compiler_provenance.py#q39_lock)
and a focused simulator build. Add `--build-source CHECKOUT` for a simulator
from a separate worktree. The [test unit](test/target_pool.c) includes the
service, a fixed history and four refusing kernel imports. It supplies the
size class through the plan. `VOS_POOL_TARGET` omits the unused aggregate
table because the scalar compiler refuses that global definition. The
ordinary native service retains the table.

At `06ef250e9` the qualified compiler emitted all 22 public pool functions.
The assembled service and test unit occupied 50,176 bytes including entry
and padding. The [controller](../../tools/vos/elastic_pool_target.py#_switch)
entered through a sealed sentry without system authority. Its service
reservations were 16 KiB each for the stack and pool state, 256 bytes for
backing, 96 for two grant records and 432 for observations. These are
fixture bounds. Installed sizing and stack high-water measurements remain
open.

The [observer](../../tools/vos/elastic_pool_target.py#_observe) checked
the entry grants, return link, executed words and individual service stores.
Sail executed 17 distinct public functions and retired 40,204 instructions
through HTIF exit 0. All 54 observations, grant fields and final backing
bytes agreed with the expected results and the native C17 sanitizer run.
The service rounded 129 bytes to 132 and zeroed the whole 256-byte slot
before publishing each grant. The register, saved context and stored cell
each held the barrier independently. The stored cell covered the last byte
of the class, outside the narrowed payload. Allocation stayed exhausted
until sweep completion. After reuse, the old grant failed release, read
and write. Changing any one of the seven fresh grant fields also failed
release. The new slot remained live at epoch 1 with byte 131 equal to
`0xa6`.

[Purecap pool history and native comparison](../../docs/implementation/retained-evidence/q34c-pool-target-20261229/manifest.json), SHA256 `ea5332bb190cb9c0d1932465c12ad07b86888e65133db869554dd87ed4fa01ea`.
