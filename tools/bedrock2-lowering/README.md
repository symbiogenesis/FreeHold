# The Bedrock2 lowering loop, on one wire parser

Q2a uses a dedicated Rupicola switch to lower a ring-descriptor header check
from Gallina to Bedrock2. Its functional refinement ends at Bedrock2, whose
printer emits the C. The recorded device-side comparison stops at M1.2's
contained `ccomp` output, using plain RV64 assembly from `-S` and
capability stubs from `-S -dcapasm`. The [staged descriptor trial](#staged-descriptor-trial)
executes an adapted client on scalar Sail. The experiment's checked relation ends
before target timing, resource and hardware refinement claims.
[Ring descriptor](../../proofs/RingContract.v)

The measured frame-kernel pair derives the same value kernel with different
numbers of live buffers. It supplies a proxy measurement for static-memory
research. [Measurements](#measurements) ·
[Static-memory census](../../docs/implementation/static-memory/census.md)

## What is here

| File | What it is |
| --- | --- |
| [DescriptorCheck.v](DescriptorCheck.v) | The component: the descriptor header check in Rupicola's subset, its `spec_of`, its `Derive`, and the `c_module` that prints it. Every layout constant is evaluated from the generated artifact it imports. |
| [IpChecksumBaseline.v](IpChecksumBaseline.v) | The yardstick: the package's own shipped `ip_checksum` derivation, printed through the same `c_module`. |
| [FrameKernelRetained.v](FrameKernelRetained.v) | The census pair's two-live-array half: the frame service's pure value kernel reading one buffer and writing a second, with its `spec_of`, its `Derive` and the `c_module` that prints it. It reads no owner. |
| [FrameKernelInPlace.v](FrameKernelInPlace.v) | The same kernel with one live array: each element is overwritten after it is read and the XOR pass runs over that buffer. The pair exists so that a difference in live arrays can be read off the emitted code. |
| [VerifiedExit.v](VerifiedExit.v) | The verified exit run over this component: `coq-bedrock2-compiler` over `coq-riscv` at the width and set the shipped recipe instantiates, for its instruction census alone. |
| [regenerate.py](regenerate.py) | The driver: stages the sources outside every checkout, compiles them in the switch, cuts the C out, prints the figures, and under `--check` holds the C to its digest. |
| [DIGESTS.md](DIGESTS.md) | The record `--check` compares against: SHA-256, bytes and lines of each emitted file. The C itself is not tracked. |

Like [the Wasm oracle](../wasm-oracle/README.md), this loop is run manually against
released packages rather than through `run.py`. The emitted C is not tracked in Git for
two reasons documented in [THIRD-PARTY.md](../../THIRD-PARTY.md): bedrock2's printer
prepends its own load/store preamble under bedrock2's license terms, and the repository's
license-mark rule (K-53) does not admit generated `.c` files here. Keeping these `.v`
sources outside `proofs/` also keeps `run.py proofs` independent of the Rupicola switch.

## Pinned environment

* **The switch** is `verifiedos-rupicola-9.2.1-ocaml-5.4.1`. Its [snapshot](../opam/rupicola.lock) pairs Rocq 9.2.1 with the `coq` compatibility package that supplies `coqc`. The [lowering driver](regenerate.py#environment) prints the installed prover and library versions at the start of each run. [Tool licenses](../../THIRD-PARTY.md#development-tools-contained-by-use)
* **The owner** is [proofs/RingContract.v](../../proofs/RingContract.v), which `run.py ring emit` writes from [interfaces/ring-reference.json](../../interfaces/ring-reference.json) and rule K-89 holds byte-identical to its generator. It carries no `Require` of its own, so it compiles in this switch as it stands; the driver copies it into the stage beside the component.
* **The reaching exit** is the contained purecap `ccomp` of M1.2's build lane, `/root/build/secomp-m12/ccomp`, reporting *The CompCert C verified compiler, version 3.17*, with the preprocessor line of its `compcert.ini` relaxed as M1.2's cell records. It is not in this tree and never conveyed; the driver runs it only when handed its path, and its terms are the ones [THIRD-PARTY.md](../../THIRD-PARTY.md) decomposes under CompCert and SECOMP.
* **The stage** is a directory under `/root/build/lane-<lane>`, outside every checkout, named on the command line. `run.py model lane` supplies the lane root. Every path the driver takes is absolute: a relative write from the guest lands in the primary checkout.

## The component

`descriptor_check bs len` reads a descriptor from a byte buffer of declared length `len` and answers R-12-093's `status_ok` where the header is well formed under section 4.2 of [the IDL profile](../../docs/languages/idl-profile.md) and `status_invalid` otherwise, both spelled as their case index (WF-7). In wire order it checks that the buffer holds a tag byte; that the tag is below the operation count; that the buffer holds the operation's packed descriptor, no interior padding (WF-6); each buffer reference's direction and content-type discriminants against their two-case enumerations (WF-7 over WF-11); the optional deadline's presence discriminant, `0` with no payload or `1` followed by a class index below the class count (WF-8); and the flag set, every bit above the declared flag count zero (WF-10). **No byte past `len` is read on any path.** Each read follows the length test that admits it, and the derivation discharges that side condition at every one of the nine `ListArray.get` sites the source carries, which the two shared definitions put at five use sites and the printer emits as seventeen `_br2_load` calls; a read placed past its test does not compile, which is the red path below.

What it does not decide is stated so that the claim stays the size of the artifact. The request identifier, the scalars and each reference's session index, offset and length are `validated_at_use` in the owner and pass through untouched; R-12-092's validation against the session table is the server's, after this check. The bytes after a descriptor inside its slot are not a field and are not read. The owner's `descriptor_fills_its_slot_exactly` holds `descriptor_bytes` and the declared `op_fill` to the slot size, and `descriptor_bytes` charges the deadline unconditionally wherever an operation carries one, so the theorem states the fill at the deadline-present encoding; an operation whose deadline is absent, which WF-8 admits and this check accepts at `ext_min`, leaves one byte more than that `op_fill`. A descriptor is checked and never copied.

**Where the constants come from, and what is restated instead.** The file imports the owner and evaluates every width, size and case count from its definitions at compile time (`Eval compute`), so a change to a declared figure reaches the emitted C through one regeneration and no edit here; the maintenance probe below measures exactly that. **Three things the file states rather than reads.** The case indices of `op` and of `status`, which WF-7 fixes as declaration order and Gallina cannot reflect: each is a total match, so a constructor added to or removed from the owner fails this file rather than drifting past it, and the two-case enumerations are held complete by the `In` lemmas beside their lists. And the descriptor's field order, which the owner carries only as the summation order of `descriptor_bytes` and of `buffer_ref_bytes` and as prose in section 4.2 of [the IDL profile](../../docs/languages/idl-profile.md): `refs_off`, `ref_direction_off`, `ref_content_off` and `deadline_off` restate it here. That third one is held by no lemma, and it cannot be, there being no object in the owner an order could be checked against. Its failure case is exact: `enc_direction_bytes` and `enc_content_type_bytes` are both **1**, so a profile that swapped those two fields leaves every numeral, both reflexivity lemmas and the emitted C byte-identical while each read takes the other field's byte. One arm serves both extent operations, and `extent_arm_shared` is the reflexivity lemma that admits the sharing: were the owner to give them different layouts, that lemma fails and the arm splits.

**The transcription, against M1.6's six moves.** The source is authored inside the subset rather than transcribed from a `nat`-and-`list` twin, so most of the moves are avoided rather than paid: the scalar is `word` throughout, the buffer is `ListArray.t byte` with its length an argument, there is no higher-order site (`fun` occurs zero times), no inductive is declared, and the result is a word carrying a case index rather than a `bool`. What is paid is the hand-supplied part: the `spec_of` with its `listarray_value AccessByte` footprint and the two length preconditions (10 lines), three `Hint` commands over nine lines, and an eight-line `Ltac` that turns each `word.ltu` branch hypothesis into the arithmetic the array lemma wants, which with the eight-line `Derive` block is the whole of the glue, 35 lines. The predicate for a glue figure here and in the table below is each command's own lines with a bare attribute line on its own excluded, taken the same way in both columns so that the two are comparable. The four lemmas in the file are about the owner and not about the derivation.

## Build and run

Install the Rupicola switch following the [local switch installation guide](../opam/README.md#local-switch-installation).
Rocq 9.2 reproduces the recorded [C digests](DIGESTS.md) and the verified exit's
257 instructions. From the assigned checkout in the guest, set `lane_root` to
the absolute build directory reported for that checkout by `run.py worktree list --json`.
Use a separate stage for each experiment.

```sh
python3 tools/bedrock2-lowering/regenerate.py --stage "$lane_root/q2-descriptor" --check
```

For long WSL runs, see the [keepalive instructions](../wasm-oracle/README.md#keeping-the-vm-under-a-long-build).
The original Q2a transcript preserves its stage path, switch and timing evidence.

```console
$ python tools/run.py model keepalive
$ python tools/bedrock2-lowering/regenerate.py --stage /root/q2-stage \
    --ccomp /root/build/secomp-m12/ccomp --baseline
== regenerate runs in WSL; re-launching there
=== bedrock2-lowering: regenerate descriptor_check in /root/q2-stage ===
switch rupicola-9.1.1: The Rocq Prover, version 9.1.1
  ...
RingContract.v: coqc exit 0 in 0.66 s wall
DescriptorCheck.v: coqc exit 0 in 50.26 s wall, maximum resident set 834660 KB, compile 34.466 s, Qed 13.504 s
  Print Assumptions: Closed under the global context
descriptor_check.c: 7874 bytes, 202 lines, sha256 3d85721281062243511867fe073235be624717ca6e6db3517f4fb9419a849136
ccomp -S: exit 0
  descriptor_check.s: 309 lines, 254 instructions, 21 distinct mnemonics, 0 capability mnemonics (predicate ^\s+c[a-z]+\s, call excluded)
ccomp -S -dcapasm: exit 0
  descriptor_check.cap_asm: 32905 bytes, 523 lines, 115 TODO tokens over 16 distinct arms
--- baseline: ip_checksum ---
  ...
--- DIGESTS.md rows ---
| `descriptor_check.c` | `3d857212...` | 7874 | 202 |
| `ip_checksum.c` | `11fdf341...` | 2340 | 62 |
$ python tools/bedrock2-lowering/regenerate.py --stage /root/q2-stage --check
  ...
check: descriptor_check.c agrees with DIGESTS.md (3d8572128106..)
```

The Windows entry point launches the script in WSL and translates absolute Windows
paths. For a probe, pass an absolute source path with `--source` or an alternate
interface with `--owner`. `--function` selects the name used in the `Redirect`
file, emitted C and digest row. Set `repo` to the assigned checkout's absolute
guest path and `ccomp` to the contained compiler's absolute guest-native path.
Check the in-place frame kernel in its own stage.

```sh
python3 tools/bedrock2-lowering/regenerate.py --stage "$lane_root/stage-inplace" \
  --source "$repo/tools/bedrock2-lowering/FrameKernelInPlace.v" \
  --function frame_kernel_inplace --ccomp "$ccomp" --check
```

The `ccomp -S` census the driver prints carries a second line beside the mnemonic one, the loads, the stores and the branches under the predicates [DIGESTS.md](DIGESTS.md) states; the transcript above is Q2a's and predates it.

**Run the `--check` from a second checkout, not only from the one that recorded the digest.** A digest taken and re-checked in one working tree tests the driver and not the loop; the reading that decides is a fresh clone at the same commit, run into a stage of its own, and the record below holds under that reading: the same source at the same commit in a different directory emits a byte-identical file, so the digest is a property of the input and not of the tree it is derived in.

Compile the verified exit in the descriptor stage containing `DescriptorCheck.vo`.

```console
$ cd "$lane_root/q2-descriptor"
$ cp "$repo/tools/bedrock2-lowering/VerifiedExit.v" .
$ opam exec --switch=verifiedos-rupicola-9.2.1-ocaml-5.4.1 -- coqc VerifiedExit.v
=== INSTRUCTION COUNT ===
     = 257%nat
```

**The red path.** A green `--check` is worth having only if a red one is reachable, and here two are, each run in a stage of its own. Seed one read past its length test, `ext_dl` computed from `full_bytes` where only `ext_min` bytes are admitted, and the derivation stops: `compile` reports `Compilation incomplete` at exactly one site and `Qed` refuses with *Attempt to save an incomplete proof*, exit 1, so nothing is emitted to check. The buffer bound is discharged by the derivation and not by the printer, which is the whole reason this red path is reachable at all. Seed one owner constant instead, a third flag with its spare bit taken away, and the derivation closes untouched while `--check` exits `1` reporting that `descriptor_check.c` drifted: same 7,874 bytes and 202 lines, digest `eb59673c` against the recorded `3d857212`, the six flag tests in the C having moved from `< 4` to `< 8` and nothing else on the file's 202 lines.

## The boundary from Bedrock2's memory to capability-bearing code

The [Q2 memory audit](../../PLAN.md#q2-wire-parser) examines the emitted C.
The last column distinguishes printer changes from proof obligations.

| Property | What the emitted C says | What a printer edit would and would not fix |
| --- | --- | --- |
| Pointer representation | The buffer arrives as `uintptr_t bs`; every read is `_br2_load((uintptr_t)(((char*)(bs))+(((uintptr_t)1ULL)*((uintptr_t)23ULL))), 1)`, an integer cast to `char*`, advanced, cast back, and dereferenced through `memcpy` inside the preamble's switch on the access size. bedrock2's memory is a map from words to bytes and its `expr.load` takes a word, so the integer is the representation and not an accident of printing. | A printer could spell `bs` as a capability-typed parameter and the arithmetic as an offset from it, but the theorem it prints from is stated over the integer-addressed memory and says nothing about a capability's bounds or tag: the relation ends at the bedrock2 function. |
| Provenance | Every address is computed by integer arithmetic on `bs`. On this machine an integer write yields an untagged capability (R-05-136, M0.6e's e3), so under purecap each of the seventeen `_br2_load` call sites would fault or would need a capability to carry the provenance the arithmetic strips. | A printer could emit `cincoffset` instead of `+` and keep the tag; what it could not emit is the proof that the offset stays inside the capability's bounds, which bedrock2 never states because it has no such object. |
| Bounds | There is no runtime bound in the C: the one bound is the `spec_of` precondition `len = word.of_Z (Z.of_nat (length bs))`, discharged at each read by the derivation, so a caller that lies about `len` gets undefined behaviour at the C level and is refused only by its own proof. | Nothing in the printer decides this. The bound lives in the relation, and a capability target would enforce it at the hardware bounds check, which the relation does not mention. |
| Calling convention | `uintptr_t descriptor_check(uintptr_t bs, uintptr_t len)` returns `uintptr_t`; the emitted entry spills `x11` and `x10` and reads them back as integers, the ini naming `arch=riscV`, `model=64` and `-mabi=lp64d` for the assembler. Of the 21 `call` instructions in the `.s`, seventeen are `call _br2_load` and four are `call memcpy`, the always-inline preamble not being inlined by `ccomp -S` at this setting. | A printer could name a purecap ABI in its prototypes; the frame layout, spill discipline and argument capabilities are M1.2d's, and no edit here reaches them. |
| External calls | bedrock2's `cmd.call` names its callee by a string literal and this function makes none; the `memcpy` in the `.s` is the preamble's, not the program's. Rupicola's `c_module` prints the preamble once per module: here 1,110 bytes over 28 lines, everything before the line declaring the function. | The preamble is where a printer edit would go, `_br2_load` taking a capability rather than an integer, and it is exactly the code no theorem covers: `Rupicola/Lib/ToCString.v` at 217 lines and `bedrock2/ToCString.v` at 324 hold zero `Theorem`, `Lemma`, `Proof` and `Qed` tokens between them, which is the figure M1.6 records for the same switch. |
| Stores | The descriptor check writes nothing; the two frame kernels do, and every store reads `_br2_store((uintptr_t)(((char*)(out))+(((uintptr_t)1ULL)*(_gs_from0))), v, 1)`, the same integer arithmetic as a load and the same `memcpy` inside the preamble's switch on the access size. Nothing in the C says the two buffers do not overlap: the separating conjunction that says it lives in the `spec_of` and stops at the bedrock2 function, and the in-place kernel's legality rests on the caller owning its input, which no emitted text states. | A printer could spell the destination as a capability and the offset as `cincoffset`, and the store would then carry a tag. What it could not emit is the store's bounds proof or the non-aliasing its caller assumes, neither of which is an object bedrock2 has at this level. |
| Failure behaviour | The only failure is the Gallina one: `status_invalid`, a word `2`, assigned at the twenty-one refusing sites the printer emits from the source's sixteen, none of which reads past the admitted length. bedrock2 has no trap, no exception and no undefined value at this level; a malformed input is answered, never faulted on. | A capability target adds a second failure kind, the bounds or tag fault, which the C cannot express and the printer cannot invent; what a purecap backend does with a fault on this code is M1.2's semantics and not a printing choice. |

The integer-addressed Bedrock2 relation stops at the generated function.
Changing the printer alone leaves capability derivation, bounds and tags
unproved.

## The two device arms

[Q2b](../../PLAN.md#q2-wire-parser) selects the contained purecap route for
the device comparison. Both measurements below concern the read-only check.

**Arm A, capability-aware lowering through M1.2's backend.** The recorded contained `ccomp` invocation exits successfully. `-S` reaches the stock `riscV/` backend and emits 309 lines of lp64d RV64 over 21 mnemonics with no capability instruction, and `-S -dcapasm` emits a 523-line term carrying **115 `TODO` tokens over 16 distinct arms**, every one of which this program needs: `Pcvtw2l` 32 times and `Psltiul` 23 for the byte-to-word widenings and the comparisons, `Pbnel` 18 and `Pbeql` 15 for the branches, `Pseql` 6, `Psubl` and `Pluil` 4 each, `Psllil` and `Psrlil` 3, `Pbgeul` once, and the six capability loads and stores `PCUlbu`, `PCUlhu`, `PCUlw`, `PCUsb`, `PCUsh`, `PCUsw` once each. That printer is struck at M1.2 and stays struck; the census is the size of this component's gap against the backend M1.2b through M1.2f author, not a proposal to fill the arms. M1.2f is where generated C through `ccomp` to `asm.py`, `image.py` and the golden emulator closes, and it is the arm whose remaining work is already priced and sequenced on the plan.

**Arm B, a justified adaptation of the verified backend.** [VerifiedExit.v](VerifiedExit.v) runs `coq-bedrock2-compiler` over this component at the shipped instantiation, `Words32Naive` and `RV32I`, and emits **257 instructions over 11 mnemonics**: `Addi` 70, `Sltiu` 32, `Jal` 29, `Beq` 29, `Add` 20, `Sw` 18, `Lw` 18, `Mul` 17, `Lbu` 17, `Sub` 6, `Jalr` 1. Two things the census settles. The target is the plain RISC-V R-18-002 forbids at either width, the stack pointer an integer register and no capability instruction anywhere, `riscv-coq`'s `InstructionSet` enumerating sixteen constructors with no arm a capability set could be added at without editing the type. And the alphabet is not even RV32I: `compile_op_register` in `FlatToRiscvDef.v` takes no instruction-set argument and maps `bopname.mul` to `Mul`, `mulhuu` to `Mulhu` and `divu` and `remu` to their own, so the seventeen `1 *` index scalings the array access emits, one per load site in the C, come out as seventeen RV32M instructions under an instance declared `RV32I`. Adapting this arm means a fork of the verified backend, `riscv-coq`'s closed instruction type, the compiler's `FlatToRiscv` and its correctness proof, against a machine with no integer-addressed access at all (R-15-001c). M1.6 measured that fork's start as editing a sixteen-constructor type carrying zero capability tokens; nothing here narrows it.

**Why Arm A.** It targets the required CHERI backend and consumes the C
this loop already emits. Arm B would require a verified compiler fork.
The [HoldFast proof reuse plan](../../PLAN.md#q2-wire-parser) starts with
the destination writes in the copy-once extension. Those laws still need
a concrete memory instance and a checked connection to the emitted code.

**What stays a register act.** R-05-043's criterion counts the synthesis as proof transport rather than an anchor, and R-05-021 admits a verified compilation step with no clause about where the transport stops; both assume a single path carrying both properties, and this loop is the exit with the C and without the theorem. The Clight intermediate R-05-043 names is emitted by neither exit: the reaching one emits C source text and the verified one encoded words. Both are M1.6's findings met again on a second program and are reported, not closed.

## Measurements

These are the host measurements for [Q2](../../PLAN.md#q2-wire-parser). Every figure below is taken with the switch and `ccomp` above, over the sources as they stand at `287625b`. **The timings decide nothing and are labelled so.** One unchanged input's `Time compile.` reads 34.5 s in one run and 90.7 s in another an hour apart, on a host on AC beside a `-j4` proof build: a factor of two and a half over the identical file, which is a property of the machine and not of the derivation. What is load-bearing is the counts, the sizes and the digests, and those reproduce exactly, the emitted C being byte-identical across the two runs. The C figures are the bytes between the quotes of the `Redirect` output, as [DIGESTS.md](DIGESTS.md) states.

| Figure | `descriptor_check` | `ip_checksum` (shipped) | hand-written C of the same check | `frame_kernel_retained` | `frame_kernel_inplace` |
| --- | --- | --- | --- | --- | --- |
| Gallina source | 313 lines, 56 definitional commands by `^\s*` before any of `Definition`, `Fixpoint`, `Lemma`, `Instance`, `Inductive`, the leading-whitespace class being load-bearing because every command sits inside `Module Descriptor` (51 `Definition`, 4 `Lemma`, 1 `Instance`, 0 `Fixpoint`, 0 `Inductive`), 0 `fun` | 39 + 183 + 104 lines in the package | n/a | 167 lines, 8 definitional commands by the same predicate (6 `Definition`, 1 `Lemma`, 1 `Instance`), 3 `Example`, 4 `fun`: the list reference's, the two loop bodies' and the side lemma's proof term | 156 lines, 8 definitional commands by the same predicate (6 `Definition`, 1 `Lemma`, 1 `Instance`), 3 `Example`, 4 `fun`, the same four sites |
| Hand-authored glue | 35 lines: `spec_of` 10, three `Hint` commands over 9, `Ltac` 8, `Derive` block 8 | 26 lines: `spec_of` 10, four `Hint` commands over 5, one side lemma of 3, `Derive` block 8 | 45 lines of C, every constant typed by hand | 31 lines: `spec_of` 13, three `Hint` commands over 5, one side lemma of 5, `Derive` block 8 | 28 lines: `spec_of` 10, three `Hint` commands over 5, one side lemma of 5, `Derive` block 8 |
| `Derive` | closes at `Qed`, `Closed under the global context` | closes at `Qed`, `Closed under the global context` | no proof | closes at `Qed`, `Closed under the global context` | closes at `Qed`, `Closed under the global context` |
| `compile` / `Qed`, one-shot, on AC beside a `-j4` build | 34.5 s / 13.5 s | 7.1 s / 0.2 s, the shipped file re-derived in the stage | n/a | 3.8 s / 0.2 s, its own run | 3.5 s / 0.2 s, its own run |
| `coqc` wall, peak resident, same run | 50.3 s, 834,660 KB | 7.9 s, 508,464 KB | n/a | 5.7 s, 527,452 KB | 5.4 s, 526,884 KB |
| Emitted C | 7,874 bytes, 202 lines | 2,340 bytes, 62 lines | 1,335 bytes, 45 lines | 2,033 bytes, 53 lines | 2,014 bytes, 53 lines |
| `ccomp -S` | 309 lines, 254 instructions, 21 mnemonics, 0 capability | 148 lines, 120 instructions, 26 mnemonics, 0 capability | 141 lines, 106 instructions, 14 mnemonics, 0 capability | 158 lines, 124 instructions, 23 mnemonics, 0 capability | 157 lines, 123 instructions, 23 mnemonics, 0 capability |
| `ccomp -S` loads / stores / branches, by [DIGESTS.md](DIGESTS.md)'s predicates | 30 / 10 / 34 | 20 / 17 / 7 | n/a, the file is not in the tree | 23 / 20 / 7 | 23 / 19 / 7 |
| `ccomp -S -dcapasm` | 115 `TODO` over 16 arms | 53 `TODO` over 20 arms | 46 `TODO` over 10 arms | 46 `TODO` over 18 arms | 46 `TODO` over 18 arms |
| Verified exit | 257 instructions, 11 mnemonics, 17 of them `Mul` | n/a, not run | n/a | n/a, not run | n/a, not run |
| Target cycles | `M1.2f` | `M1.2f` | `M1.2f` | `M1.2f` | `M1.2f` |
| Peak storage on target | `M1.2f` | `M1.2f` | `M1.2f` | `M1.2f` | `M1.2f` |

The generated C is 5.9 times the hand-written C by bytes and its assembly 2.4 times by instruction, which is where the route's cost sits at this size: the relational compiler re-materializes a bound boolean rather than copying it, `ok = d < 2` standing six times over three buffer references against `ok = c < 2` three times; every refusing path carries its own `st = 2`, twenty-one of them for the source's sixteen; and the preamble is 1,110 bytes of the 7,874. What the hand-written C does not have is the relation: its proof side is not taken here, no CompCert-C/VST refinement of this check existing in the tree, so the comparison is size and alphabet alone and says nothing about proof cost on the manual route.

**The frame-kernel pair, and the one thing its census settles.** The last two columns are one program written twice, and the two sources differ only in where the first loop's store goes: [FrameKernelRetained.v](FrameKernelRetained.v) reads `bs` and writes `out`, [FrameKernelInPlace.v](FrameKernelInPlace.v) reads and writes `bs`. The emitted C differs at four of its 53 lines, the prototype and three address expressions, and every loop body is otherwise the same text. Taken as opcode sequences under the driver's own mnemonic predicate the two assemblies differ by exactly one inserted `sd`, in the prologue, where the third parameter is spilled; the frame is 16 bytes larger and the register allocation differs throughout, and no other instruction is added or removed, so neither loop body gains or loses one. The two `-dcapasm` terms carry the same stubbed arms. So the live-array difference that [the transformation experiment](../../docs/implementation/static-memory/transformations.md) models as a reservation difference is, on this route and at this size, not a work difference at all: writing back into the buffer that was just read saves no instruction in the loop, because the address is recomputed at the store either way and the printer knows nothing about the aliasing. What it would save is the second buffer, and nothing in this loop charges a buffer. The row of loads, stores and branches was added to the driver for this pair and its first two columns were taken in a later run on this machine, the same run that re-checked both recorded C digests and reproduced them.

**The maintenance probe, and it is asymmetric.** Two source changes, each regenerated in a stage of its own, and they price the two directions the maintenance cost runs in. **A constant the owner moves is free.** The owner gains a flag, `flag_count` 2 to 3 with `enc_flag_spare_bits` 6 to 5 so that its own well-formedness theorem still holds: two owner lines, **zero lines of the component**, no new hint and no new lemma, the derivation closing at `Qed` with `Closed under the global context`, and the C moving at exactly its six flag tests and nowhere else, `< 4` becoming `< 8`, at the same 7,874 bytes and 202 lines under a different digest, which is the drift `--check` reports. **A hypothesis the specification moves is a proof-engineering act.** The component's own precondition tightened to one slot, `Z.of_nat (length bs) < 2 ^ 64` to `<= Z.of_nat ring_descriptor_size_bytes`, is one component line and no owner line, and the derivation stops: `compile` reports `Compilation incomplete` at **seventeen** sites and `Qed` refuses with *Attempt to save an incomplete proof*, exit 1. Nothing is emitted, so there is no C to compare; closing it again is work on the side-condition tactic and not a regeneration. That asymmetry, and not the code size, is what this route costs to maintain, and it is the answer to the bullet's *expose the maintenance cost* that a single probe would have missed.

## Staged descriptor trial

The [native comparison](../vos/descriptor_trial.py#run) joins the generated
[staging function](../holdfast/Stage.hf) to the generated header check.
It checks the staging receipt, source and lowered C against the same
[bindings](../vos/holdfast_stage.py#checked_lowering) as the development
client. The header must match the [recorded emission](DIGESTS.md).
Both generated sources stay in the guest. The native C17 build uses
address and undefined-behavior sanitizers.

The [wire oracle](../vos/descriptor_trial.py#Profile) derives offsets,
discriminant bounds and operation shapes from the
[reference world](../../interfaces/ring-reference.json). It counts the
optional deadline class only when present. It generates both address
orders, every header truncation, each unknown tag and boundary cases for
directions, content types, flags, deadline fields, source and destination
lengths. Invalid lengths clear the destination without reading the source.
An admitted length transfers the prefix once, including when the header
subsequently fails. The observer compares the result and entire backing
store on the plain build. An instrumented build also exposes the order
of fill, source reads, destination writes and private header loads.

The [target adapter](../vos/descriptor_target.py#_adapt) selects the
staging body, span structure and byte reader. It replaces the header's
integer address argument and constant byte loads with pointer indexing.
The [target campaign](../vos/descriptor_target.py#run) uses the retained
Q39 compiler and a focused Sail build. Each case gets a fresh arena and
returns zero on length refusal or one plus the header status otherwise.
The ordinary boot observer checks issued words, trace order and HTIF.
The [effect reader](../vos/descriptor_target.py#_observe) compares every
non-stack read and write with the oracle, including address, width, tag,
value and the result store. An omitted fill, changed copy byte, repeated
source read, external header read or capacity substituted for the admitted
length must compile, execute, exhibit its predicted effect and differ from
the clean run. Failure to build or complete a case stops the comparison.

### Reproduction

Set `repo` and `lane_root` as in [build and run](#build-and-run), and
`holdfast` to a checkout at the [reviewed pin](../holdfast-pin.json).
Generate the header into `$lane_root/header` with `regenerate.py --check`.
Run these commands in the guest, starting in the FreeHold worktree.
Supply the absolute paths of the qualified compiler, simulator and its
focused build receipt. For a shared build, append `--build-source` with
the producing worktree's absolute guest path.

```sh
(
  cd "$holdfast" || exit 1
  HOLDFAST_TARGET="$repo/tools/holdfast-target.json" python3 tools/run.py holdfast-parser lower-sync \
    "$repo/tools/holdfast/Stage.hf" --output "$lane_root/stage.c" > "$lane_root/stage.json"
)
set -- --descriptor "$lane_root/header/descriptor_check.c" \
  --stage "$lane_root/stage.c" --receipt "$lane_root/stage.json"
python3 tools/run.py descriptor-trial "$@"
python3 tools/run.py descriptor-trial "$@" --target "$ccomp" "$simulator" "$build_receipt"
```

The two clients share the oracle and generated input identities. The
target subset covers all operations in both address orders, deadline
forms and selected refusals. A shared layout error could affect both
comparisons. The target gives the harness a writable arena containing
both spans. The trace checks how this implementation uses it on these
inputs. Independent capability grants, ownership restoration, stack
semantics, session validation and the proof of the adapter remain open.
The mutation controls exercise software behavior. Hardware faults require
the [separate fault model](../../docs/hardware/protected-sequence-fault-model.md).

## Not taken, and what each waits on

* [Q2b](../../PLAN.md#q2-wire-parser) owns the verified connection and
  paired target measurements against the manual refinement.
* The checked relation must extend beyond `Derive` to the actual Clight
  term, including the printer's preamble, and through the purecap compiler
  and final image to Sail. The recorded RV64 output provides no such proof.
* The manual comparison still needs a VST refinement of the same operation.
