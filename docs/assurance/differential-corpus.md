# The Differential Corpus and the Commit-Trace Schema

M0.12 defines the regression programs and the commit records that describe
each instruction's effects. Cite the corpus edition with each result.
The [manifest](../../corpus/manifest.json) records each program's check count,
trace length and digest. The host checker compares membership in both directions.

## Why this document exists

The [emulator and RTL comparison plan](../../PLAN.md#10-emulating-the-hardware-reference-execution-and-rtl-comparison)
uses the same programs and observations for both executors. Sail supplies the
reference traces. The [RTL harness](rtl-cosimulation-harness.md) has core-produced frames
for selected programs. Full corpus comparison remains open.

The frozen profile requires tagged capabilities for memory access. Unmodified
`riscv-tests` programs use integer addresses, so this corpus supplies purecap
programs that also exercise FreeHold's own instructions.

## 1. What the corpus is

The manifest lists purecap programs in the frozen dialect, each running to completion on the curated Sail emulator and reporting through HTIF. Together they exercise the base ISA, the adopted extensions, the transplanted and re-parameterized capability surface (M0.6e, M0.6f), the profile's net-new instructions (M0.6g, M0.6h), the two-class memory plan and sequencer (M0.14, M0.16), the Ztso memory model (M0.7), the `mhartid`-indexed core-class roster (M0.8a), per-element capability-checked vector memory (M0.8b), and the frozen Keccak unit (M0.8d).

| Member | What it exercises |
| --- | --- |
| [`gallina-hello`](../../corpus/gallina-hello.s) | Gallina character function lowered through Rupicola and the accepted purecap compiler; greeting bytes and tagged pointer stores and reloads in dedicated image-data slots; [reproduction recipe](../../tools/bedrock2-lowering/HELLO.md) |
| [`kernel-instance`](../../corpus/kernel-instance.s) | generated snapshot of the actual signed-release scalar kernel: exact handoff capabilities and descriptor, root/window bounds refusals, qualified saved-image revocation, complete context restores and two timer-driven slots; [reproduction recipe](../../kernel/README.md#finite-compiled-target) |
| [`base-integer`](../../corpus/base-integer.s) | RV64I arithmetic, logic, shifts, the W forms, every branch condition, and the zero register |
| [`base-memory`](../../corpus/base-memory.s) | loads and stores at every width through a capability derived from the reset root, byte order, sign and zero extension, and a narrowed authority |
| [`mul-div`](../../corpus/mul-div.s) | the M extension, including division by zero, the signed overflow, and the W forms |
| [`bitmanip`](../../corpus/bitmanip.s) | `Zba` shift-and-add, `Zbb` logic, counting, rotation and extension, `Zbs` single-bit, and the `Zbkb`/`Zbkc`/`Zbkx` crypto forms |
| [`vector-bitcount`](../../corpus/vector-bitcount.s) | generated native vector leading/trailing-zero and population counts against an independent fixed-width integer oracle, including the modulo-width CTZ/popcount identity, legal vector geometry, zero length, masks, undisturbed tails and in-place destinations; [the qualification contract](vector-bitcount.md) owns scope and acceptance |
| [`atomics`](../../corpus/atomics.s) | `Zaamo` at word and doubleword, `Zabha` at byte and halfword, the comparing forms, and the tag an atomic's store half clears |
| [`zicond-csr`](../../corpus/zicond-csr.s) | `Zicond` in both polarities and as an if-conversion, the writable and read-only halves of the CSR bank, and `cspecialrw` over MTDC |
| [`cap-inspect`](../../corpus/cap-inspect.s) | the inspection surface over the split root pair, the trap capabilities, and the null capability |
| [`cap-derive`](../../corpus/cap-derive.s) | the monotone derivations, the untagged result a non-monotone one yields, the permission lattice under `candperm`, and `csealentry` |
| [`cap-memory`](../../corpus/cap-memory.s) | the tag plane under capability and data stores, granule keying, `cloadtags` and `cbo.zero` over one block, and load transitivity |
| [`cap-control`](../../corpus/cap-control.s) | sentry roles at `cjal` and `cjalr`, the backward edge a call mints, the forward edge `csealentry` mints, and the bounds a sentry carries into PCC |
| [`cap-trap`](../../corpus/cap-trap.s) | nine traps through MTCC and back through MEPCC: six capability violations with their `mtval` detail, an alignment exception, an unallocated CSR address, and an unallocated instruction encoding whose two low bits are not `11`, whose `mtval` is the whole 32-bit word |
| [`cap-select`](../../corpus/cap-select.s) | `cmovz`/`cmovn` in both polarities and over data, the untouched destination an untaken arm leaves, and `cclear` over each half of the merged file |
| [`cap-indexed`](../../corpus/cap-indexed.s) | `cld`/`csd` at each scale against the displaced access they replace, and the five faults they raise on the authority rather than on an intermediate |
| [`cap-revoke`](../../corpus/cap-revoke.s) | the revocation bitmap through its window, the tag a revoked load clears, the base the bit is keyed by, and the tags `cloadtags` reports as stored |
| [`cap-reclaim`](../../corpus/cap-reclaim.s) | `creclaim` over a group holding two objects with different bases, the surviving tags it returns, the bits it leaves untouched, its idempotence, its group boundary, and the clear it lands in memory where the load filter's lands in a delivered value |
| [`platform-aia`](../../corpus/platform-aia.s) | `fence.t` disturbing nothing, and the machine-level pending array under sends, reads, clears, and the reserved identity |
| [`platform-scrub`](../../corpus/platform-scrub.s) | `cbo.scrub` preserving data and tags where a store of the same bits clears them, its two permissions and its refusal over IO memory, and `vmclear` clearing the vector register file and the vector CSRs with the extension-context gate off, over a configuration and a file the program dirtied first rather than over the values reset leaves |
| [`platform-memclass`](../../corpus/platform-memclass.s) | the boundary between the two static latency classes: a capability's round trip, the tag a data store clears, `cloadtags`, `cbo.zero`, `cbo.scrub`, an atomic, and a bounds violation all answering the same on the second class as on the first, and the revocation filter keyed by the loaded capability's base rather than by the class of the slot holding it |
| [`platform-memseq`](../../corpus/platform-memseq.s) | the refresh and discharge sequencer refuses scalar and capability accesses, including a load at the end of its window. A load in the unclaimed IO gap above it faults with the requested address in `mtval`. A tagged capability and data word in second-class memory survive an interval of ticks |
| [`memory-model`](../../corpus/memory-model.s) | `fence` collapsed to a drain or a no-op: the draining arm and the minimal one, the no-op arms with `fence.tso` among them, the I and O bits this profile reads where upstream ignores them, a store already visible to the next load, the reserved `fm` that traps where the base ISA would execute it, and the `rs1`/`rd` class that stays legal and ignored |
| [`platform-coreclass`](../../corpus/platform-coreclass.s) | the core class from the only side a program reaches it from: the identity `mhartid` indexes the composed roster with, inert on a read and trapping on a write, and the geometry `vlenb` carries from the class table, both unmoved by the partition switch's eager zeroize and its flush where the vector configuration beside them is scrubbed, and both unmoved by the extension-context gate a partition can turn off for itself |
| [`vector-memory`](../../corpus/vector-memory.s) | the capability semantics of the vector memory surface: the check landing per element on the unit-stride, indexed and runtime-strided forms, the violation naming the base register the access took its authority from rather than the vector destination, the tag a vector store clears on the granule it overwrites, and the masked-off element that raises nothing, writes nothing, and leaves the granule it would have covered standing bit for bit |
| [`vector-geometry`](../../corpus/vector-geometry.s) | the one class-table figure the instruction set carries: `vlenb` against the VLMAX a configuration instruction derives from it, the whole-register pair moving exactly a register's worth whatever `vl` says, and the element that reaches past an authority half a register wide, with every extent derived from `vlenb` rather than written down so that the program runs unchanged at VLEN=256 and at VLEN=4096 |
| [`keccak-perm`](../../corpus/keccak-perm.s) | the frozen Keccak permutation as an instruction stream against the FIPS 202 and NIST ACVP known answers: both round counts over the 2048-bit element group at the C class's LMUL=8, the in-place form and the separate-destination form, one padded SHA-3-256 block whose result fixes the lane order, the unassigned round count that traps, the capability check on the vector load carrying the group, and the extension-context gate this instruction folds in where `vmclear` does not |
| [`platform-rot`](../../corpus/platform-rot.s) | the C-class hart cannot read or burn OTP, draw entropy, or read or write the counters and watchdog. The checks cover capability and narrow loads, the watchdog's last doubleword and a load immediately beyond it in unclaimed IO, which must fault with the requested address in `mtval` |
| [`block-authority`](../../corpus/block-authority.s) | generated block-device authority campaign: valid full-block write/readback, untagged and underbounded loads/stores, missing-load and missing-store permissions; exact trap cause/detail/site, control and staging preservation, and complete medium readback through valid authority |
| [`fec-surface`](../../corpus/fec-surface.s) | the FEC decoders' surface from the only side a program on the C-class emulator reaches it from: both mnemonics refused on a composed hart the roster attaches no decoder to, the opcode and `funct3` the pair shares, the code family as the sub-opcode with nothing else moving with it, each operand in the field the form names, and the descriptor register whose contents reach no field of the encoding, every word read back out of the trap value rather than written down |

Advance `version` when a member is added or removed or its assertions change.
Advance `trace_schema` when the [record format](#4-the-commit-trace-schema-version-1)
gains a record type or widens a field. A changed trace fails the digest check.
For an intentional change, run `model corpus --refresh` and review the new
digest with the model edit.

The separate [reviewed image baseline](../../tools/corpus-image-baseline.json)
binds each member's source and encoded image bytes. `python tools/run.py
corpus-images check` and the composer regression test compare every member without
rewriting evidence. `corpus-images extend` records additions only after every old
source and image remains identical; a changed or removed member requires a separately
reviewed baseline update. The migration record identifies the aggregate image fixture
reproduced before these per-member records were written. Image agreement is an encoder
regression check and supplies no emulator or trace verdict.

The block-authority member is generated by `python tools/run.py block-authority emit`
from the composition and the profile's Sail exception and permission owners.
`block-authority check` and `test --only block_authority` reject stale output.
The existing generated-artifact registry also holds this member to its owners,
so the integration repair regenerates it with the other host-produced artifacts.
The generator bounds its input fixture to 256 bytes as a corpus resource limit;
configuration admission remains the emulator's decision. The campaign verifies
every modeled medium byte, using separate refused-command trials to observe
unchanged medium and preserved staging. Its trap handler rejects unexpected
causes, wrong fault sites and continuations reached without refusal.
`test --only block_authority --slow` in the provisioned guest additionally executes
wrong-byte, missing-refusal and wrong-cause negative controls. The
[M5.3c contract](../implementation/contracts/block-device-prerequisites.md#architectural-authority)
limits this evidence to architectural access refusal and modeled device state;
kernel authority distribution and storage integration remain separate obligations.
The full corpus command additionally runs [the generated persistence
campaign](../../tools/vos/block_persistence.py), outside the single-run manifest:
write/reopen and flush/reopen each use separate emulator processes, compare the
complete medium and retain image identities and input-event receipts. A wrong-byte
reader and a reader reopened from the original fixture must refuse. These device
checks do not establish storage authentication or crash recovery.

## 2. Writing a member

- **Save the data root before calling another function.** Reset puts execute authority in `PCC` and store authority in `c1`, the link register (R-15-007l, R-15-007p). Handwritten programs typically start with `cmove c8, c1`. The generated [gallina-hello harness](../../corpus/gallina-hello.s) uses the ABI-reserved `c4` because compiled code can overwrite `c8`.
- **Avoid register aliases.** Integer and capability names share the same register file. Writing `t0` overwrites `c5`, and writing `s0` overwrites `c8`. Reserve the integer aliases of all live capabilities.
- **Derive authority for each access.** Use `li` for an address and `csetaddr` with the saved data root for access. For code and read-only data, `la` expands to `auipcc` and `cincoffsetimm` and derives a capability from `PCC`. That capability cannot authorize stores (R-15-001c).
- **Report the active check.** Set `gp` to the check number before testing. On failure write `(gp << 1) | 1` to `tohost`. On success write `1`. The emulator stops on the HTIF exit write.

## 3. The assembler

FreeHold supplies the frozen dialect to [CheriAsm](../../tools/README.md#updating-cheriasm).
M1.4′ covers the purecap backend's output and M1.4 pairs the assembler with
LLVM disassembly and object tools. Replacing the assembler or composer requires
a reviewed contract.

- [tools/vos/dialect.py](../../tools/vos/dialect.py) loads [tools/generated/dialect-table.json](../../tools/generated/dialect-table.json), which [tools/vos/dialectgen.py](../../tools/vos/dialectgen.py) generates from the model's `mapping clause encdec` and `assembly` clauses in the Sail bundle (checked by **K-88**). Only `fence` remains hand-written because the emitter leaves its `assembly` clause as unstructured text. Where the curated model differs from the RISC-V manuals—`auipcc`, `cjal`, and `cjalr` reuse the base encodings of `auipc`, `jal`, and `jalr`; `lc` sits at MISC-MEM `funct3` `010` beside `cbo.zero`; and `sc` is the capability store rather than store-conditional—the encoder follows the model.
- [FreeHold's assembler binding](../../tools/vos/asm.py) selects the dialect for [CheriAsm](../../tools/README.md#updating-cheriasm), which parses labels, expressions, data directives, arbitrary-width `li` constants, and PC-relative `la` pairs, iterating layout to a fixed point.
- [FreeHold's ELF binding](../../tools/vos/image.py) uses [CheriAsm](../../tools/README.md#updating-cheriasm) to write the minimal ELF expected by the emulator with physical `PT_LOAD` segments and a `.symtab` containing `tohost`.

**Deliberate omissions:** no relocations or object files (images are position-fixed under R-15-002b and R-15-036l), no linker scripts, and no macro processor.

**Scoped encoder omissions:**
- The dictionary bundle fetch format ([isa-profile.md](../hardware/isa-profile.md) [§1.1](../hardware/isa-profile.md#11-the-instruction-encoding)) is not yet modeled, so images contain canonical 32-bit instructions.
- The matrix instruction surface is deferred to the second-act freeze item R-15-014a (ix), conditioned on R-15-116's dense-GEMM margin, and no instruction enters the profile by inheritance (R-15-007j). By contrast, the FEC mnemonics (`ldpcdec` and `polardec`) are in the frozen profile and generated encoder table (R-15-119b).

**Vector and encoder coverage.** The vector members cover per-element capability checks ([`vector-memory`](../../corpus/vector-memory.s)), geometry ([`vector-geometry`](../../corpus/vector-geometry.s)), bit counts ([`vector-bitcount`](../../corpus/vector-bitcount.s), scoped by [vector-bitcount.md](vector-bitcount.md)), and Keccak ([`keccak-perm`](../../corpus/keccak-perm.s)). The generated encoder table includes additional admitted instructions that no corpus member yet executes; whether the table should carry the full admitted surface or a declared subset remains an open M1.4′ finding.

**Hand-written `.word` directives.** Assembling via a mnemonic checks operand kinds, register classes, and immediate ranges against the dialect table. A raw `.word` bypasses those checks and is permitted only on three grounds:

- **The encoder cannot express it.** The check targets a bitfield held constant by the dialect row (such as nonzero `fm`, `rd`, or `rs1` in `fence` in [`memory-model`](../../corpus/memory-model.s), or an unallocated 32-bit instruction with low bits other than `11` in [`cap-trap`](../../corpus/cap-trap.s)).
- **The encoder refuses it.** The `vkeccak.vi` row rejects round counts other than 12 or 24, so [`keccak-perm`](../../corpus/keccak-perm.s) uses `.word` to verify that an unassigned round count traps (R-15-057a).
- **The word is what the reader must see.** Writing to read-only `mhartid` ([`platform-coreclass`](../../corpus/platform-coreclass.s)) or reading a deleted PMP CSR ([`cap-trap`](../../corpus/cap-trap.s)) is expressible as an instruction, but is written as `.word` so the listing makes the deliberate illegal access explicit.

**"Not yet in the encoder" is never a valid ground.** **K-72** checks the table below against all `.word` directives in the corpus in both directions and verifies each row's ground against the assembler.

| Member | Word | Ground | Reading |
| --- | --- | --- | --- |
| [cap-trap](../../corpus/cap-trap.s) | `0x3B0022F3` | the word is what the reader must see | `csrrs t0, 0x3b0, zero` |
| [cap-trap](../../corpus/cap-trap.s) | `0x00100290` | the encoder cannot express it | `addi t0, zero, 1` |
| [keccak-perm](../../corpus/keccak-perm.s) | `0x0170200B` | the encoder refuses it | `vkeccak.vi v0, v0, 23` |
| [memory-model](../../corpus/memory-model.s) | `0x1330000F` | the encoder cannot express it | `fence rw, rw` |
| [memory-model](../../corpus/memory-model.s) | `0x0332830F` | the encoder cannot express it | `fence rw, rw` |
| [platform-coreclass](../../corpus/platform-coreclass.s) | `0xF1429073` | the word is what the reader must see | `csrrw zero, mhartid, t0` |

**Reading** is the instruction text corresponding to the `.word`. On the first two grounds, assembling **Reading** must *not* produce **Word** (if an encoder change makes it assemble to **Word**, the ground has expired and **K-72** reports it). On the third ground, assembling **Reading** must produce **Word** exactly.

## 4. The commit-trace schema, version 1

The [Sail commit callback](../../model/c_emulator/riscv_callbacks_commit.cpp)
emits one `I` record per traced step, followed by that step's effects. This
includes steps that trap or take an interrupt. While an instruction waits,
the callback buffers its fetched opcode and effects until it completes.
Hexadecimal fields are uppercase and unprefixed. Counts are decimal.

In [the kernel snapshot](../../corpus/kernel-instance.s), each partition's
final `wfi` completes with opcode `10500073` and a write setting the timer
pending bit in `mip` (`C 344 0000000000000080`). The following step takes
the interrupt without a fetch, so its opcode is zero and it reports `T 1 7`.

| Record | Fields | What it says |
| --- | --- | --- |
| `I` | order, pc, insn | the step's sequence number, starting PC and fetched opcode in a 32-bit field. The word is zero when no opcode is fetched. An interrupt-taking step has a `T 1` effect |
| `X` | reg, tag, value | a write to one of the 32 registers of the merged file |
| `S` | scr, tag, value | a write to one of the capability registers outside that file |
| `C` | csr, value | a CSR write |
| `R` | addr, width, tag, value | a data read of `width` bytes |
| `W` | addr, width, tag, value | a data write of `width` bytes |
| `T` | interrupt, cause | a trap taken |

**Capability records.** The 64-bit value and tag together identify the entire
register (R-15-007i). The [capability format](../hardware/isa-profile.md#41-the-capability-format)
encodes permissions, object type, exponent and both bounds mantissas in the
value. The reader compares these bits directly without reimplementing the
base and top calculation.

- Register and memory records use the same encoding. The null-capability transform makes an all-zero granule read back as untagged NULL (R-15-182).
- A memory record reports the access tag. A capability load returns the stored tag. An ordinary data load reports `0` even when the memory granule is tagged.
- Writes to special capability registers use `S` records, including writes by traps and `cspecialrw`.

**Comparison limits**

- Fetches have no separate record. The `I` record carries the PC and instruction. The RTL port does not expose the individual fetch granules.
- The trace omits the rest of PCC. A program can read it with `cspecialrw` to observe the result in an `X` record.
- CSR reads have no effect record.
- The callback numbers steps from zero. Comparison drops `order` because executors may enter the compared code at different points.

## 5. The transport

The RVFI callbacks assemble one packet per instruction. Commit callbacks
emit a sequence of effects under `--trace-commit`. The [packet encoding](#94-a-dialect-of-the-standard-packet-and-not-an-extension-of-it)
preserves the destination tag and the access tag without changing packet size.

A packet holds only one memory access and has no field for special capability
registers. Use the record stream for all effects of `cbo.zero` (a 64-byte
write) and `cloadtags` (eight granule reads).
[Packet limits](#93-where-they-do-not)

## 6. How a run is adjudicated

`python tools/run.py model corpus` assembles each member, runs it once, and checks two verdicts:

* **HTIF exit status:** `1` on pass, or `(gp << 1) | 1` identifying the failing check.
* **Commit-trace digest:** the normalized commit trace must match the digest in `corpus/manifest.json`.

R2 compares the 64+1-bit purecap model with RTL under Verilator. Corpus
programs use [retirement frames](rtl-cosimulation-harness.md#1-the-two-halves-of-one-comparison)
and generated instructions use [RVFI-DII](#9-the-rvfi-dii-rig). The M0.4
oracle implements 128-bit ISAv9 with hybrid mode and a default data
capability, so it cannot execute this corpus as a matching reference.

## 7. What the corpus cannot exercise yet, and why

The table distinguishes missing execution cases from missing model or implementation support. The model already supplies the reset sealing authorities and the vector instructions named below; those omissions require corpus cases. Other rows depend on the stated model, composition or implementation work.

| Absent | Why | Closes at |
| --- | --- | --- |
| `cseal`'s success case | [`ext_reset`](../../model/model/postlude/step_ext.sail) grants separate object-type authorities in `c2` and `c3`. The existing `cap-derive` case instead uses the store-side memory root and exercises refusal; it does not consume the seal root for a successful case. | a member exercising successful sealing from the reset object-type authority |
| An access-system-registers violation | Code that drops this permission from PCC cannot regain it through the available entry points. | A composition with an unprivileged compartment |
| `cbo.scrub` correction or fail-stop on an uncorrectable error | The model has no error syndromes. The corpus exercises refusals only. | An error model that distinguishes correctable and uncorrectable faults |
| Exit discharge and refresh timing | The root of trust drives the sequencer while requesters are in reset. Requester programs can test refusal. Model properties cover the mechanism. | A composed image whose root-of-trust firmware drives the sequencer during measured boot |
| A sweep covering multiple intervals | The current composition has one revocable region. | An initial distribution with multiple covered intervals |
| Matrix operations | The model declares the class and geometry. Admission depends on the measured dense-GEMM margin in R-15-116. | Final profile freeze under R-15-014a (ix) |
| A successful FEC decode | [fec-surface](../../corpus/fec-surface.s) checks the encoding and trap on a C-class hart. Only the radio V pair has decoders. Model properties cover success, both authorities and descriptor refusals. | A composed image running on a hart with a decoder |
| Vector arithmetic beyond the bit-count campaign, and the segment forms of vector memory | The generated bit-count campaign covers its count and supporting arithmetic instructions. The remaining arithmetic and segment forms lack corpus cases; the model and generated encoder already carry them. | members exercising those remaining forms |
| The dictionary bundle format | A fetch container the model does not implement. | the freeze, the profile's [§1.1](../hardware/isa-profile.md#11-the-instruction-encoding) |

## 8. What CI holds

Host checks can detect assembly errors before an emulator build. The table
lists the commands that exercise each property. See the [CI contract](../../tools/ci/README.md#inputs-and-execution)
for the checks in each hosted run.

| Check | Command | Environment |
| --- | --- | --- |
| Assembly, manifest membership and check counts | `run.py check` | Host |
| HTIF success and matching trace digests | `run.py model corpus` | Linux guest |
| [Wire codec](#9-the-rvfi-dii-rig) and RTL frame refusal, projection and comparison | `run.py test` | Host |
| RVFI-DII v2 negotiation and retirement of an injected instruction | `run.py testrig handshake` | Linux guest |
| Packet and commit record agreement for one generated stream | `run.py testrig bridge` | Linux guest |
| Detection of seeded defects and agreement on unmodified runs | `run.py testrig run` | Linux guest |

## 9. The RVFI-DII rig

[TestRIG](../../tools/vos/cli/testrig.py) explores instruction streams beyond
the fixed corpus. The [engine](../../tools/vos/vengine.py) generates streams,
drives the socket and shrinks counterexamples. The [packet codec](../../tools/vos/rvfi.py)
maps effects to [commit records](#4-the-commit-trace-schema-version-1).
[Same-run comparison](../../tools/vos/trace.py#adjudicate_complete) rejects
extra or missing records, including leading and trailing effects.

### 9.1 The wire, and where it is read from

The engine connects to a listening executor over one socket. The pinned
[CTSRD-CHERI TestRIG](../../THIRD-PARTY.md) document `RVFI-DII.md` describes
version 1. The [Sail model](../../model/model/core/rvfi_dii_v2.sail) defines
version 2.

| Structure | Size | What it is |
| --- | --- | --- |
| instruction packet | 8 bytes | `[0-3]` the instruction word, `[4-5]` an injection time, `[6]` a command, `[7]` padding |
| execution packet, v1 | 88 bytes | one fixed structure, the field order that document states |
| execution packet, v2 | 64 bytes and its extensions | a header stating its own total, then a 40-byte integer extension and an 88-byte memory extension where the header announces them |

Command `1` injects an instruction. Command `0` (EndOfTrace) normally resets
registers, memory and the PC to the initial state, with reset vector
`0x80000000`. An EndOfTrace carrying ASCII `VERS` probes the version without
resetting. The v1-shaped reply has halt byte `1` for v1 only or `3` for v2
support. Command `v` selects the version.

[Sail's injected fetch](../../model/model/postlude/fetch_rvfi.sail#rvfi_fetch)
takes the word from the socket and still checks PCC and alignment. To use
the unmodified upstream `runTestRIG.py`, point `--path-to-sail-riscv-dir`
at a directory exposing the emulator as `cheri_riscv_rvfi_RV64`. The curated
C++ emulator selects this mode with `--rvfi-dii <port>`.

### 9.2 Where the packet and §4's record meet, field by field

| [§4](#4-the-commit-trace-schema-version-1) record | The packet's fields | Reading |
| --- | --- | --- |
| `I` | `rvfi_order`, `rvfi_pc_rdata`, `rvfi_insn` | The PC and opcode correspond for the same issued instruction. Sail's packet order uses its architectural retire counter. The commit stream numbers traced steps. |
| `X` | `rvfi_rd_addr`, `rvfi_rd_wdata`, `rvfi_rd_tag` | one for one where `rd` is not `x0`. The tag is M0.12's bit, taken from the Integer extension's padding |
| `R` | `rvfi_mem_addr`, `rvfi_mem_rdata`, `rvfi_mem_rmask` | the mask's low run of ones is the width in bytes and the bit above it is the access's tag |
| `W` | the same three write fields | the same reading |

The mask's two readings are told apart by **the widths being powers of two**: a run of nine ones is an eight-byte tagged access, because nine is not a width. One length is genuinely ambiguous, a run of two being a two-byte untagged access and also a one-byte tagged one, and it is decided the first way because the tag granule is eight bytes (R-15-203): no access narrower than a granule can carry a tag, so the second reading names an access this machine has no form for.

### 9.3 Where they do not

| [§4](#4-the-commit-trace-schema-version-1) record | Why the packet cannot carry it |
| --- | --- |
| `S` | there is no field for the four capability registers outside the merged file. Upstream declares an availability bit for them and implements no structure behind it |
| `C` | the same, for CSR writes |
| `T` | `rvfi_trap` is a boolean where the record carries the cause |
| a second `R` or `W` under one instruction | the packet holds one memory access. A block operation therefore has no form in it at all, and `rvfi_write` and `rvfi_read` raise an internal error above sixteen bytes, which **stops the emulator** rather than reporting something narrower |
| `order`, when comparing | carried by both and compared by neither, for the reason [§4](#4-the-commit-trace-schema-version-1) gives |
| the order of effects under an instruction | a packet is a structure and not a sequence: it has one read group, one write group and one destination group, and no field saying which happened first. A comparison involving a packet therefore puts both sides in one fixed order, `R`, `W`, `X`, which is the model's own for the instruction that has all three |

One field the packet has and this model never fills is the source half of the Integer extension: `rvfi_rs1_addr`, `rvfi_rs2_addr` and their data are declared and never written, the model populating the destination half alone. That is a true statement under the packet's own rule, which requires the data only where the address is non-zero, and it is what a comparison over the full field set would find first.

### 9.4 A dialect of the standard packet, and not an extension of it

In v2, `rvfi_rd_tag` occupies one padding bit in the integer extension. For
an access of *w* bytes, mask bits 0 through *w* − 1 identify the bytes and
bit *w* holds the tag. Both fields fit the existing packet.
[Projection limits](#93-where-they-do-not)

Every session negotiates v2. Version 1 lacks `rd_tag` and truncates masks
to eight bits, losing the tag at bit 8 for a capability access.

### 9.5 What a generated stream may contain

Generated streams use five instruction templates built around purecap execution. Because all registers reset to null except the roots, every stream begins with a preamble that derives memory authority from the store root in `c1` (R-15-001c). Instructions are encoded through [vos/dialect.py](../../tools/vos/dialect.py), keeping generated streams within the frozen dialect.

Two classes of words are excluded from generation:
- **Block operations:** `rvfi_write` aborts the emulator on accesses wider than 16 bytes ([§9.3](#93-where-they-do-not)).
- **Words with low bits other than `11`:** all allocated 32-bit encodings in this profile end in `11`. Unallocated 16-bit-aligned encodings are already tested by [`cap-trap`](../../corpus/cap-trap.s) check 9, and drawing them uniformly would spend three quarters of every stream on illegal-instruction traps.

### 9.6 What the rig adjudicates today, and what it will

- `testrig run` checks that named packet mutations produce a divergence and that the shrinker reduces the counterexample.
- `testrig bridge` compares the [projected effects](#92-where-the-packet-and-4s-record-meet-field-by-field) of packets and commit records from the same emulator session.

The [RTL socket adapter](rtl-cosimulation-harness.md#6-generated-streams-over-rvfi-dii)
must supply reset, injection timing and effects before these comparisons can
exercise the core over RVFI-DII.

### 9.7 Generated workloads that complete capability memory accesses

Das et al. turn TestRIG sequences into executable performance workloads by
adding the setup for valid capability operations and arranging executable
control flow. The scalar ordinary-fetch workload applies that method to the
frozen profile. [Security-Aware Benchmarks for Performance Exploration of
CHERI-Enabled Architectures, DDECS 2026](https://doi.org/10.1109/DDECS69233.2026.11520983) ·
[Upstream benchmark generator](https://github.com/agra-uni-bremen/cheri-early-benchmarks)

The runner first qualifies the measurement against [cap-memory](../../corpus/cap-memory.s)
and [cap-revoke](../../corpus/cap-revoke.s). In the first member, it identifies
the successful aligned capability store/load round trip and the untagged control
under reduced load permissions. In the second, it pairs the load of one bounded
capability before and after bitmap publication. A successful tagged transfer
requires the expected instruction form, complete 8-byte memory effect at the
expected address, and matching value and tag. A load also requires the expected
tagged destination write in the same retirement. Match from the recorded
effects and the [frozen dialect](../../tools/vos/dialect.py). Trap-only attempts,
ordinary data accesses, and successful loads whose delivered capability is
untagged have separate counts. The memory access tag and the delivered register
tag are observed independently under the [trace
schema](#4-the-commit-trace-schema-version-1).

The generated program alternates between two disjoint RAM granules for the
declared number of tagged store/load pairs. It uses an exact-bounded scratch
capability derived from the data root. The control program uses the same
addresses and operation counts and loads through the same read window with
capability-load permission removed. Each image has distinct setup, body and
exit ranges. The result identifies the
composition, generator parameters, exact image and complete commit trace, and
reports tagged transfers, untagged deliveries, attempts and traps within the
body. The corpus exit verdict and digest remain the prerequisites for each
reference member.

Acceptance requires the declared numbers of tagged writes and tagged reads in
the first program and loss of the delivered tag in every matched control load.
Both runs must reach the successful exit. Wrong address, wrong width, altered
bits or tag, missing register effect, unexpected trap and truncated trace each
invalidate the comparison. The positive program ensures the tag datapath did
work before a cycle measurement is interpreted. Timing requires the
ordinary-fetch RTL or hardware path and its own recorded observation scope.
RVFI-DII remains the functional instruction stream instrument.

`model corpus --capability-traffic --workload-pairs N` runs both standing
members, generates the two ELFs and checks the body and successful exit of both
arms. The receipt binds the configured pair count, source, ELF, profile,
executor and normalized traces. [Functional completion](../implementation/completion-log.md#q49g-generate-and-check-paired-ordinary-fetch-capability-workloads)
