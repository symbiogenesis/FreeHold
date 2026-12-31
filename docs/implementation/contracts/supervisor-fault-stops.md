# Supervisor fault stops

Q49b-vii extends the [read-only grant checks](../../assurance/proof-reuse/hardware.md#read-only-supervisor-grants-across-restart)
with [stopped scalar state](../../assurance/proof-reuse/hardware.md#stopped-scalar-authority-on-the-signed-development-image).
Run `python tools/run.py boot probe-supervisor-grants --build BUILD --authority-stops`
with a focused emulator. Preserve ordinary mode.

## Acceptance

For both supervisor read-only grants on every acknowledgment visit, derive
the refused store order from the retained direct-kernel dispatch order and
the checked supervisor path. Select the instructions immediately before
the store executes and at the trap vector before its first instruction.
Require adjacent orders. Check the full observations against the ordinary
diagnostics including the tested image, read values, trap cause, operand,
kernel cleanup, HTIF failure, events, console and trace digest.

At each stop compare the complete merged register file, trap bank and
tagged RAM with committed effects from reset. Independently check the
installed supervisor grants, trap authority, PCC, next PCC, MEPCC,
registers used by the diagnostic and the complete revocation bitmap.
Only the expected trap transition may change authority. Preserve all
general registers, tagged RAM words and bitmap words across the refused
instruction. Require no store effect in the trace. Retain the observations
with the ordinary diagnostic and emulator identities.

The controls must reject a shifted stop, different grant, trap authority,
saved PC, bitmap or RAM tag and any drift from the ordinary result. These
unsigned images enter the kernel directly. The stopped tag scan omits
untagged data bytes. This comparison covers neither signed boot nor a
complete installed authority or production verdict.

## Save and scrub on the fault path

Follow the same permission fault through the installed trap prologue.
The [kernel adapter](../../../tools/vos/lifecycle_target.py) saves the
registers and scrubs them before distinguishing a timer interrupt from
a synchronous exception. Stop at the end of the save, immediately before
the scrub, and again at scrub completion. Bind both PCs and orders to the
straight-line prologue reached through the actual trap vector.

Compare every store in this interval with the general registers at trap
entry and the saved faulting PCC, including untagged data and register zero.
Check the resulting tagged words independently in the stopped frame, with
no tag changes elsewhere. Check the temporary registers after the save and
require the private trap root in c31 and zeros in all other general registers
after scrubbing. Preserve trap authority, frame and bitmap through the scrub.
Refuse missing, reordered or altered stores, a substituted saved PCC, a
changed tagged frame and any surviving general register outside c31.

## Reading a capture

The [probe](../../../tools/vos/roster_permissions.py#run) emits one
`authority_stops` entry per ordinary case in the same order. Its `states`
contain the emulator records at `store`, `handler`, `saved` and `scrubbed`.
In each `save_writes` row the instruction PC and order precede the target
address, width in bytes, tag and data bits from the commit stream. The
[offline controls](../../../tools/tests/test_roster_permissions.py#_stops)
reconstruct the selected instructions and grants and check the retained
records with `python tools/run.py test --only test_roster_permissions`.
