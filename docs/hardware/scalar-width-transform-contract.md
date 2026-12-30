# Scalar width staging contract

R1b seam 2 binds the imported scalar datapath to the frozen capability widths
through explicit semantic transforms of its pinned sources. The integrator
authorizes this staging route: imported bodies remain behind the existing
`upstream/cva6-cheri` gitlink, and only the transformations are authored here.
This contract precedes their implementation. It supplements the
[reparameterization delta](rtl-reparameterization-delta.md) and does not select
instruction semantics for later seams.

## Transform boundary

The transform registry names each source, its SHA-256 identity, an ordered set
of exact replacements with match counts, and the resulting SHA-256 identity.
The runner rejects a missing source, an identity mismatch, a changed match
count, or an unexpected resulting identity. Source decoding uses UTF-8 and
normalizes source line endings to LF before these identities and replacements;
this makes the identity independent of Git's host text checkout conversion.
The selected source pin remains recorded separately.

The [CVA6-CHERI update branch](../../.gitmodules) is `mocha_0.9.3`, whose
tip matches the [transform registry](../../tools/rtl-width-transforms.json).
The [2026-12-24 source review](../implementation/evidence/cheri-source-refresh-20261224.json)
found incompatible changes on the `mocha` branch. Its RVY 0.9.10 core
replaces the `RVZcheripurecap` setting with `RVY` and removes the branch
unit's `target_pcc_meta` declaration and capability exception block.
The current transformations use that block to encode the fault cause and
register for a jump. Moving to that core requires adapting the configuration,
decoder and fault paths and checking them against the
[live scalar comparisons](core-port-contract.md#live-scalar-execution).

The pinned front end generates a bypass when the return stack is absent.
Its configuration checker still asserts a positive depth at startup. The
curated transform replaces that assertion with a check for zero return
stack depth, branch target entries and branch history entries together.
The [live scalar run](core-port-contract.md#live-scalar-execution) exercises
startup and the resulting static fetch path.

Only the curated elaboration arm applies these transforms. The stock arm
continues to measure the stock source. Staged files retain all original notices
and add a modification notice naming this contract. The build lane contains
the input/output identities, exact replacements and source-to-staged diffs.
No imported body is copied into tracked `rtl/`. This is source provenance,
not formal equivalence or a synthesized absence result.

## Seam 2 decisions

`CLEN` is the frozen capability memory width, equal to `XLEN`, in both
`ariane_pkg` and `build_config_pkg`. Register and PCC transport widths continue
to derive from `$bits(cva6_cheri_pkg::cap_reg_t)`, the typedef of the Sail-owned
decoded record. No padded legacy register shape is introduced. The store
alignment function rotates bytes within one frozen word and has no upper
capability half; only the low address bits within that word select rotation.
Full-width accesses still require alignment at their architectural boundary.

The [store helper](../../rtl/vos_scalar_width_pkg.sv) checks the complete
aligned access against the composed physical map. Only writable first-class
memory outside IO permits retirement into the committed store queue. For
other stores the staged commit and store buffer logic present the pending
head directly when it is eligible to retire and older committed stores
have left the queue. Completion requires the adapter's successful response.
The [live controls](core-port-contract.md#scheduled-stores-and-platform-devices)
check this handshake through the ordered bus.

The imported bounds metadata temporaries disappear. Their declarations,
assignments, and metadata-only helper arguments are removed together; the
frozen helpers derive bounds directly from the capability record. No replacement
`cap_meta_data_t` or ignored compatibility argument is introduced. The
permission-report, exception-type and mode consumers are seam 3's below. This
seam must not invent aliases for those unresolved architectural choices.

## Seam 3 decisions

A capability violation reports one `mcause` code and its detail in `mtval`: the
violation's own code in the low five bits and the register that raised it above
them. The imported 22-bit trap-value layout, its four-bit check-type field and
its reserved and ignored bits have no counterpart, and the payload moves from
`tval2` to `tval`. Each imported violation constant takes the model's own cause.
A bounds failure is a length violation, and the one imported permission
violation resolves per site into the execute, load, store or
access-system-registers cause according to the check that raised it. The three
check-type constants report nothing the model's payload carries, so they are
removed rather than re-encoded.

**The reported register follows the authority the model's own clause names.**
An instruction fetch checks `PCC` and reports `PCC_IDX`, and so does a jump
naming no register (`ext_fetch_check_pc` and `ext_control_check_pc` in
`model/model/core/addr_checks.sail`, and `CJAL` in
`model/model/extensions/CHERI/cheri_insts.sail`). `cjalr` checks its source
register and reports `capreg_idx_of_regidx(cs1)` for each of its causes, tag,
seal, execute and length alike. A data access reports its base register's index,
`cap_mode_auth` naming exactly one authority because there is one mode. So the
branch unit's bounds check reports `PCC_IDX` where its jump base is the program
counter and the operand's own index on `cjalr`, whose jump base is that operand,
and the load/store unit reports the base register the control record carries as
a five-bit `rs1`. Both the incoming request and the buffered load/store
check take authority directly from the base operand.

The branch unit checks the XLEN target against the original authority with
`in_cap_bounds` before reducing the cursor to the address field. `cjalr`
checks tag, seal and execute permission before alignment and length. A
taken direct transfer checks length before alignment.

`candperm` intersects the capability's own expanded permission bitmap with the
operand mask and narrows the result to the largest admitted set inside it, so
the nine independent architectural bits, the software-defined bits and the pair
of report/architectural conversions become calls on the format package's
expansion and narrowing. `cgetperm` answers in the expanded bitmap and reads its
width from the format package. The permission enumeration is total, so the two
malformed-permission tests are constant false and nothing legalizes an encoding.

The capability mode is the only instruction-encoding mode (R-15-001c,
R-15-242). The jump-into-integer-mode mispredict and the mode field in
the capability record have no counterpart.

Issue forwards `writes_link` from the destination register index. A `cjalr`
call admits a forward sentry. A jump with no link admits either sentry.
A sentry requires a zero displacement. The branch unit unseals the admitted
target and seals the link as a backward sentry (R-15-068, R-15-071).
A fault suppresses the changed PCC and link.

## Seam 4 decisions

Seam 4 resolves the three name classes seam 3 left, the decoder's mode path and
the member layer behind them. Each decision reads the model's own clause.

**`csealentry` seals to the forward edge.** The model's `CSealEntry` mints the
forward-edge sentry from a capability whose tag it clears where the input was
sealed, and the backward edge is minted only by a call's link
(`model/model/extensions/CHERI/cheri_insts.sail`, R-15-071). The CHERI unit's
seal-entry arm takes `SENTRY_FWD_CAP`, so a return capability cannot be
fabricated by an instruction, and its operand check already clears the result's
tag where the input was sealed, which is the model's `clearTagIfSealed`.

**The curated pipeline has no mode state or default data capability.**
The [guarded edits](../../tools/rtl-width-transforms.json) remove the decode
mode register, redirect history, issue feedback and scoreboard field. No
mode instruction is selected. Direct and indirect jumps select `CJAL` and
`CJALR`. The disabled compressed decoder retains a constant zero on its
imported mode input. The CSR path selects capability access without an
instruction mode qualifier.

The default data capability has no CSR selector, reset grant, register,
access exception override or transport into execute. The `use_ddc` fields
and selectors are removed from the scoreboard, functional unit and buffered
LSU path. The imported RVFI record's reserved `ddc_q` observation is wired
to zero. These are source and elaboration checks. The absence audit and
architectural CSR behavior remain open.

**Reset hands out the model's split root set, and nothing else.** The model's
`ext_reset` puts the execute-side root in `PCC`, `MTCC` and `MEPCC`, the
store-side root in `c1`, the seal and unseal bootstrap authorities in `c2` and
`c3`, and the null capability in `MTDC` and every other register
(`model/model/postlude/step_ext.sail`, R-15-007l, R-15-007p). The ariane
package supplies `REG_ROOT_CODE` only to the reset assignments for `PCC`,
`mtvec` and `mepc`. The disabled supervisor,
virtual supervisor and debug registers reset to null. The debug DPC write
and debug trap vector use a null capability. The [staging guard](../../tools/vos/rtl_width.py#transform)
checks that the only `REG_ROOT` references in the transformed CSR source
are the two machine reset assignments. This includes the inactive debug
and injection branches.
The register file takes a per-register
reset file, `REG_RESET_FILE`, which grants `REG_ROOT_DATA_CAP`,
`REG_ROOT_SEAL_CAP` and `REG_ROOT_UNSEAL_CAP` to `c1`, `c2` and `c3` and null
elsewhere, through an `INIT_FILE` parameter on the imported register file whose
default keeps the single `INIT_VAL` everywhere. The format package carries the
two object-type roots beside the two memory roots, bounded to the nonreserved
types with the cursor at zero as `cap_common.sail` states them. The
test-injection arm's all-root register file has no split reading and takes the
same grants. `mtvec_q` holds the code root at zero until a write. No reset
reload derives the trap address from the boot vector. Direct vectoring
matches the [model configuration](../../model/config/verifiedos.json).
Integer writes to `mtvec` and `mepc` align the address and update the
existing capability. `mscratch` uses the integer view. Exception return
unseals sentries only.

The decoder refuses CSR operations outside the candidate address set.
The [independent reference](../../tools/vos/rtl_decode.py#csr_reference)
uses the assembler bank, removes [vstart](isa-profile.md#52-absent) and
includes `mscratch` from the [model](../../model/model/core/sys_regs.sail).
Admission at decode still requires the bank to check access. The
`mstatus` read exposes only the model's SD, MBE, XS, VS, MPIE and MIE
fields. The [live trap comparison](core-port-contract.md#synchronous-traps)
covers status reads, direct vectoring and exception return.

**The excluded instructions' arms go whole with their decode rows.** Capability
reconstruction and the subset test (R-05-136, R-15-002, R-15-006, R-15-007m)
carry the reserved-field test beside them, and the representable-alignment mask
carries the bounds-return record's `mask` (R-15-007k, R-08-011). The upper-half
read and write go with reconstruction: `csethigh` rebuilds a capability from a
register's bits and `cgethigh` goes with it, the pair being a property of a
capability wider than a register (`cheri_insts.sail`, R-05-136), and at the
frozen width their arms selected bits 127 to 64 of the 65-bit memory form. The
capability-width atomics go because the retained atomics stop at doubleword and
the reservation pair is excluded (R-15-024, R-15-025). The CHERI unit loses the
reconstruction and subset-test arm, the two upper-half arms and the mask's branch
of the bounds arm. The decoder loses the five rows of reconstruction, the subset
test, the mask and the upper-half pair, and the capability-width branch of the
atomic opcode with its three rows, so those eight encodings decode as illegal,
and the comment rows naming the deleted encodings go with them. The curated
configuration leaves the atomic extension off, so that branch was unreachable
there already; the deletion holds once the retained word and doubleword atomics
turn it on.

**The levels signals become the load's transitivity.** The imported load/store
unit derived three clears from the levels bits and the load-mutable bit. The
model's `cap_load` clears the tag where the authority lacks load-capability, and
its `load_transitivity` makes a tagged result local where the authority lacks
load-global and strips its three store permissions where it lacks load-mutable
(`model/model/extensions/CHERI/cheri_mem.sail`, R-15-074). The control record
carries `clr_load_global` and `clr_load_mutable` in the place of the levels pair,
each read through the format package's permission accessors, and the load unit
narrows a tagged result's expanded permissions through `set_cap_perms`, over the
tag it keeps and never over data. The imported datapath lacks the revocation
filter that the same clause applies first (delta [§2.5](rtl-reparameterization-delta.md#25-behaviour-the-frozen-format-requires-and-the-imported-tree-does-not-have), item 5).
The [live scalar trial](core-port-contract.md#live-scalar-execution) supplies
the filter on the ordered bus.

**Storing authority is checked by traps and never by a tag clear.** The model's
`cap_access_checks` faults a store of a tagged capability without
store-capability, and of a local one without store-local, and otherwise stores
the value with its tag. The imported store path cleared the stored tag where the
authority lacked store or capability permission or failed the levels test. The
stored tag is now the value's own, and the data check
raises `CapEx_PermitStoreCapViolation` and `CapEx_PermitStoreLocalCapViolation`
on the capability store, below the permission, seal and tag checks and above the
length check in the model's priority. The imported clear covered every store and
the two traps test `SC` alone, which is sound because `SC` is the one capability
store that decodes: the capability-width atomics that would otherwise store a
tagged value past both traps are excluded above.

**Every bounds test the width collapse made modular is the format package's.**
The collapsed top is 37 bits, so the imported load/store test summed the 64-bit
address and size in 64 bits and wrapped, and exempted any capability at the root
exponent, whose bounds now cover 2^36 bytes and not the whole space. The issue
stage's fetch test cast the 64-bit PC to the 36-bit address type. Both call
`in_cap_bounds`, which states `inCapBounds` over the effective address at 65 bits
and is held by the crosscheck. An eight-byte data access at `2^64 - 8` passed the
imported bounds test through any capability, its end wrapping to zero, and a
fetch at `2^36 + 0x100` passed it under a code capability with bounds
`[0, 0x1000)`, its PC aliasing to `0x100`. Each is a length violation in the
model, and `in_cap_bounds` refuses both by its own arithmetic; no simulation of
the staged core has exercised either case.

**The merged file's integer view is the memory form.** The model's register
holds the decoded capability, and its integer reading and writing are
`regval_from_reg = capToMemBits` and `regval_into_reg = int_to_cap`
(`model/model/core/reg_type.sail`). The imported `reg_to_x` read the register's
low 64 bits and `x_to_reg` set a null capability's address, which the imported
layout made equal to the integer. At the frozen record the address is 36 bits
and the upper 28 bits of the record are decoded fields, so both helpers now call
`reg_to_int` and `int_to_reg`. Reading back an integer write returns the
integer, by the packed form's decode and encode being inverse on its bits and
the null transform cancelling; the width check exercises that over 65,732
integers, every single-bit, single-cleared-bit and low-mask pattern among them.

## The next layer

**Register consumers.** Boot, commit, trap and exception-return PCs,
jump and link cursors and the data base use `cap_addr_bits`. Integer reads
and writes use the memory form through `reg_to_x` and `x_to_reg`,
including arithmetic and integer store data. Immediate values in the
scoreboard retain their raw bits until used as a register operand. The
capability transfer size is eight bytes and only the low three address
bits select the lanes. Load permission clears use the incoming operation.

The [register checkpoint](#register-and-control-transfer-checkpoint) tests
selected consumers directly. Verify the paths through instruction decode,
CSR access, memory and retirement when the staged core is attached.

## Canonical capability decode

The staged decoder takes a canonical 32-bit word. The [guarded edits](../../tools/rtl-width-transforms.json)
replace the imported capability operations under `OP`, `OP-IMM` and
`OP-IMM-32` with the ISAv9 map under `0x5b`. The
[decoder reference](../../tools/vos/rtl_decode.py) derives word masks,
operand layouts and immediate extension from the Sail-derived dialect
table. It refuses an unclassified operation or overlap with an implemented
row. The read-only `cspecialrw cd, pcc, cnull` uses `AUIPCC` with zero
offset. Both read the current PCC at the architectural PC. This read
requires no system-register permission. A nonzero source is an illegal
write. For `mtcc`, `mtdc` and `mepcc`, the decoder routes the high twelve
bits to the existing CSR buffer. The ordinary CSR decoder rejects all three
internal selectors. At commit the bank checks the executing PCC's
system-register permission. A refusal identifies the addressed special
register and suppresses both writes. A zero source reads without writing.
The [authority comparison](core-port-contract.md#machine-trap-capabilities)
covers these operations. `cloadtags` and `creclaim` remain pending under
`0x5b`.

For `cmovz` and `cmovn`, the scoreboard tests the forwarded integer view
of the selector at issue. An untaken move records destination zero before
any younger instruction can use that entry for forwarding. The capability
unit copies the whole source for either polarity. For
[`cclear`](../../model/model/extensions/CHERI/cheri_custom.sail) the decoder
expands the split constant into a 32-bit mask with no source or destination
register dependency. The scoreboard blocks younger reads until the clear
retires or is discarded. Only an enabled commit drives the synchronous
clear lines in the flip-flop register file. Each selected register receives
NULL on the same edge, with register zero hardwired to NULL.
The [unit bench](../../tools/cheri-equiv/vos_scalar_units_tb.sv) checks
both halves for every mask and rejects every nonzero reserved source.
The [live comparison](core-port-contract.md#conditional-moves-and-masked-clear)
checks the effects of selection and clearing.

The [model instructions](../../model/model/extensions/CHERI/cheri_insts.sail)
share `narrow_bounds` between the register and immediate forms (R-15-007k).
Both select `SCBNDS`. The length is the low 36 bits of the register's
integer view or an unsigned, unscaled twelve-bit immediate. Form the
requested top at 37 bits. A sealed input or a request outside the source
bounds clears the tag. Inexact rounding alone preserves it. The offset
increment sign-extends its twelve-bit immediate. Keyed seal
and unseal check the key's tag, seal, permission, bounds and object type.
Unsealing with a local key localizes the result. Exact equality compares
the entire decoded record.

`LC` selects `MISC-MEM` function `010` with a nonzero destination.
The zero destination is reserved for cache-block operations. Capability
store selects `STORE` function `100`. The decoder rejects `fence.i`,
capability-width atomics and all integer load-reserved and store-conditional
forms (R-15-024, R-15-025). A second decoder instance in the bench enables
`RVA` to check these reservation exclusions with a live `amoadd.w` control.
The core keeps its atomic extension disabled. Retained atomic operations
still need implementation and validation.

## Scalar bit manipulation

The staged decoder and ALU select the retained Zbkb packing and bit
reversal operations and Zbkx permutations with `RVB` enabled. `ZKN` stays
disabled. The decoder admits `clmul` and `clmulh` under Zbkc and rejects
`clmulr`. The [unit bench](../../tools/cheri-equiv/vos_scalar_units_tb.sv)
checks refusal of `clmulr`, `aes64es` and `sha256sum0` on both decoder
instances. At `8eda1e822`, `rtl scalarcheck` passed 115,261 controls.
The [live scalar comparison](core-port-contract.md#live-scalar-execution)
checks execution through retirement.

Enabling the imported ALU paths exposes width diagnostics on unchanged
expressions. On RV64 the full byte selector for `xperm8` must be below
eight before the selected byte contributes to the result. Its bit offset
then lies between zero and 56 and fits six bits. Every four-bit selector
for `xperm4` fits the sixteen-nibble source. The narrower alternatives in
the packing expressions apply only to RV32. The changed-line width gate
still applies to the staged edits.

## Register and control transfer checkpoint

The [core ports](core-port-contract.md) carry decoded capabilities. At
the canonical four-byte fetch geometry, check the following consumers in
the [guarded transforms](../../tools/rtl-width-transforms.json).

* Read a PC or data base through `cap_addr_bits`. Carry XLEN through the
  displacement addition and bounds check. Extract an integer store through
  the memory form. Keep the decoded register view distinct from raw
  immediates in the scoreboard. Reset MTCC to the code root at zero and
  leave the boot vector to the frontend.
* Run the actual staged branch and capability units in Verilator. A high
  metadata pattern must leave the PC, jump base and link cursor unchanged.
  Check taken and untaken branches, signed offsets, a jump beyond the
  address space, alignment and length fault priority, and refusals for
  untagged, sealed or non-executable targets. Carry whether the destination
  is zero to the branch unit. Only a link-free jump can enter a backward
  sentry. Check the link's seal and the target's unsealed tag separately.
* Check full root length, reserved and ordinary object types, and a high
  integer operand whose low address bits alone would retain authority.
  Require the guarded transformations to apply once per staged file and
  both stock and curated elaborations to pass the structural comparison,
  including the changed-line width gate.

This checkpoint covers selected register consumers at the functional-unit
boundary. Instruction encoding, full CSR behavior, encoded fetch, committed
effects and system ordering retain their own acceptance requirements.

## Acceptance predicate

The exact-source and exact-output guards pass at the selected pin, and tests
refuse changed bytes, missing matches, extra matches and altered expected output.
Curated file-list staging applies every registry row exactly once; the stock
list remains unchanged. Standalone frozen packages lint, a width probe measures
the memory/register/PCC widths, and a store-rotation test covers every lane and
bit. The existing Sail-to-RTL capability vector crosscheck remains green.
Curated elaboration records its actual remaining errors, with the removed
metadata sites absent. A smaller/different diagnostic set is seam progress;
the remaining core need not elaborate, and this acceptance gives no instruction
refinement, functional-unit completion or SoC integration credit.

Seam 4 is accepted when the curated arm elaborates with no line beginning
`%Error`, the elaboration diff reports no unexplained or inert structure, the
staging tests refuse a registry that keeps any excluded operation's decode row
or drops the reset grants, the width check holds the integer view's round trip
and the four reset roots, and the crosscheck stays green. An elaboration without
errors is a statement about names, members and widths the elaborator resolves;
it decides no instruction's semantics and no absence, and the next layer above
is open.

## Acceptance evidence

For the staged sources at `b792c9820`, with `upstream/cva6-cheri` at
`0c7b3adf` and `upstream/mocha` at `61821593`, `rtl elaborate` passed both
arms under Verilator 5.054. The curated inventory had 52 module kinds,
275 cells and 4,608 declared variables against the stock 63, 416 and 5,270.
Eleven structures were removed by parameter. No unexplained or inert
structure or changed-line width failure remained. The imported instruction
and data caches remain.

`rtl scalarcheck` passed 197,181 controls in the
[staged-unit bench](../../tools/cheri-equiv/vos_scalar_units_tb.sv).
It checked all 4,096 CSR addresses for six forms with zero and nonzero
source fields.
Across the four source and destination pairs, the decoder accepted
8,556 of 32,768 function fields under `0x5b` with a zero source and
8,555 with a nonzero source. The bench checks operation,
register selection and immediate transport on admission and the trap
cause and word on refusal. It also tests retired encoding families,
adjacent integer operations, jumps, capability transfers and functional
units. It compares both bounds forms over every twelve-bit length, with
a rounding witness and separate sealed and out-of-bounds cases. The unit
tests share RTL format helpers with the implementation. Independent
execution comparison now covers [selected programs](core-port-contract.md#live-scalar-execution)
from reset through retirement. Encoded fetch, remaining CSR behavior and
production cache replacement remain open. The
[cache-free trial](core-port-contract.md#joined-trial-evidence) checks the
replacement interface in a separate elaboration.
`test --only test_rtl_width` passed twelve staging tests.

**Width inventory.** The curated log contains 197 diagnostics beginning
`%Warning-` (69 `WIDTHEXPAND`, 39 `WIDTHTRUNC`, 79 `SELRANGE`, 7 `UNSIGNED`,
2 `CMPCONST` and 1 `ASCRANGE`). The separate direct-selection review
at `b904b9f25` found no warning of truncation from or expansion to 68
bits. It found four direct variable selections
of bits `[63:0]` or `[63:2]` from a 68-bit record in the elaborated
JSON. Two read floating-point flags, one the third operand and one the
non-CHERI fallback. All are outside the enabled configuration. This
predicate misses slices folded into a wider packed structure and calls
of a helper with the wrong interpretation. Review those separately at
each consumer when changing the configuration or pin.
