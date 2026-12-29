# Native pool reader histories

For Q34c, run the [pool accounting histories](../../PLAN.md#pool-accounting-across-clients)
from the [bounded client](../../tools/vos/holdfast_pool.py) against the
[native allocator](src/elastic_pool.c). The pool client owns a fixed reader
table per root pool and a private range of saved holder IDs disjoint from the
allocator's register IDs. The serialized owner supplies authenticated holder
identities, distinct issuer IDs and live disjoint storage for state and outputs.
No other writer may clear these holders, reset this table or bypass its write
check. No allocation or reset occurs behind the client's back.

Each borrow must acquire a separate receipt and participate in the native
barrier. Check the issuer, holder and individual borrow on close. Exercise
two loans to the same holder, a wrong holder, capacity and serial exhaustion,
a repeated close and a stale close after slot reuse. A write needs a live grant
and no readers. Release may enter quarantine while readers remain. Clear the
register independently and require a delayed reader alone to stop the actual
barrier. Drain and sweep before issuing a fresh zeroed allocation.

Run `python3 tools/run.py test --only test_pool_readers` in Linux or WSL.
Compare every generated prefix's outcome, retained copy, peak and final
payload, occupied and quarantined bytes with the host reference. A refusal
must preserve the pool, backing and active loans. Require sanitizer-clean
execution and controls detecting changed close, write and barrier decisions.
Report the host layout separately from the abstract budget. The live kernel
and RTL sweep, target authority and stack cost, and proof replay remain open.
