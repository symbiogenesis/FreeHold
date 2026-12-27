# Post-CompCert encoding validation

[U-26-i](../../PLAN.md#u-26) proposes a record that connects a source
operation to the **instruction the machine fetches**. Its checked part
starts with the installed bytes. A producer may suggest an expansion,
symbol resolution, decode and execution tree. The CIC kernel must check
the refinement in the same Iris-over-Sail logic used by the binary fast
path. [Compilation guarantees](../requirements-register.md#55-compilation-guarantees)

CompCertELF shows how to separate the object and link proofs. The verified
assembler isolates instruction encoding. FreeHold still needs its own
instruction rules. The [dated license review](../../THIRD-PARTY.md#post-compcert-validation-references)
identifies the exact sources and declines incorporation. The comparison
below reads the sources without building them or certifying their assumptions.
U-26-ii owns the instrument decision, Gallina type and checked instance.

## What transfers

**CompCertELF** separates symbol and relocation generation, encoding
and the semantics of the resulting object. In the
[OOPSLA artifact's compiler](https://github.com/CertiKOS/compcert/blob/d537ac441ff2fb25afbab3c423499b71da868e22/driver/Compiler.v),
`separate_transf_c_program_correct_bytes` takes successful per-unit compilation
and a successful source link. It obtains a linked ELF result and a backward
simulation. The [target semantics](https://github.com/CertiKOS/compcert/blob/d537ac441ff2fb25afbab3c423499b71da868e22/elf/ElfBytesSemantics.v)
decodes with an accompanying program and symbol environment. Decode failure
leaves no initial state. Require successful decoding and inhabited entry
states explicitly here. The [x86 relocation passes](https://github.com/CertiKOS/compcert/blob/d537ac441ff2fb25afbab3c423499b71da868e22/CompCertELF_Overview.txt)
stop at relocatable objects. Their link relation gives no correspondence
for the physical loads, initial tags or authority graph installed by FreeHold.
The [size assumptions](https://github.com/CertiKOS/compcert/blob/d537ac441ff2fb25afbab3c423499b71da868e22/x86/SizeBoundAxioms.v)
include an unrestricted unsigned pointer round trip. A negative integer
already contradicts that equality. Each concrete placement needs its own
range and non-wrapping evidence.

**The [verified assembler](https://zenodo.org/records/8363543)** separates
architecture-independent passes from the operand translation and a
declarative encoder/decoder. In `riscV/TranslateInstr.v`, the RV64
`Paddil` case translates the registers and immediate into the `addi`
constructor specified in `csled/riscv/riscv.csled`. This pattern makes
split fields and range checks explicit. A mutually consistent pair can
still encode a different instruction from the one Sail executes. The same
file's `jalr` format shares opcode `0x67` with FreeHold's `cjalr`, yet the
bits alone cannot establish a sentry's tag or role.

The [paper's printer boundary](https://doi.org/10.1007/978-981-99-8311-7_10)
is visible in `driver/Compiler.v` as the axiom
`targetprinter_semantic_preservation`. The archive's README examples also
select CSLED option `O2`, which admits generated consistency proofs.
Restoring those proofs would still leave the printer, linking and
installation joins. Neither an assumed expansion nor a successful
round trip can serve as the refinement premise.

## Proposed record interface

Treat the following as dependent fields. Each proof refers to the same
subject and to the preceding values. Derive the expected subject from the
consumer's request independently of the supplied record. A fresh hash on
a changed package cannot select a new proposition for an old proof.
U-26-ii can check one site with the subject, fetch and decode, and step
fields. Its conclusion ranges over states satisfying the stated entry
predicate at that site. The complete record must justify each site's
premises and cover the whole executable population, including untaken
branches.

| Field | Value and obligation |
| --- | --- |
| Subject | Exact source closure, compiler output, fixed artifact and contract, installed objects and generation, composition and hart, canonical emitted Sail definitions, profile, decoder and dictionary. Bind actual contents and their versions. Retain producer revisions, flags and hashes for replay. |
| Assembly | Bind each source operation to its expansion and ordered output extents, including alignment instructions and literals. Establish the expansion's refinement from the compiler endpoint. For R-05-023b primitives use the very same profile instruction and Sail clause as the backend, with no extra site axiom. |
| Link | Give the qualified definition for every reference, address calculation, bounds, displacement and resolved word. Prove no overflow or accidental capture and cover any relaxation or inserted sequence. Recompute each target at its concrete placement and check legal entry and import authority. |
| Installation | Map the linked extents to complete physical bytes, permissions, entry points, initializer and capability wiring. Establish non-overlap, exact coverage and initial tag, bound, permission and seal values from the loader's authority derivations. A copied payload alone cannot establish a tag. |
| Fetch and decode | Index a site by artifact, region, byte offset and final PC or bundle and slot. Prove the fetched bytes yield the claimed canonical word and the pinned decoder yields the constructor with **all operands** and guards. Prove legal entry, length and successor. Account for padding, escape boundaries, dictionary lookups and malformed forms in the selected format. |
| Step | Supply the entry predicate, a witness and framed code, merged-register, memory and tag resources. For every allowed entry state relate the complete constrained branch tree to canonical `try_step` in both directions, including traps, returned authority and U-08's leakage and cost projection. Check the transported unary rule and its postcondition. Producer failure supplies no branch evidence. |
| Composition | Chain the assembly, link and installation proofs with the site rules and discharge package premises at this layout. The entry theorem states that every final behavior refines behavior allowed by the committed source. Bind the proposition, proof term, environment, exact transitive assumptions, hypothesis witnesses and checking bounds. |

The [production handoff](../implementation/contracts/production-admission.md#concrete-producer-and-consumer-handoff)
specifies what the proof consumer receives. A [fixed package](../implementation/contracts/production-admission.md#fixed-artifacts-and-authenticated-checking-reuse)
can abstract over a common base translation within proved bounds. Each
generation must instantiate it at the actual base and recheck wiring and
linkage. R-07-050 reuses the binary rules directly over the machine and
capability invariants. Its fast-path proof cannot depend on CompCert memory.

## Local checks and first instance

At FreeHold `3fe55add`, the [assembler](../../tools/vos/asm.py) expands
pseudos before recording site words. The [boot recipe](../../tools/vos/boot.py)
resolves imports to member addresses before assembly. The
[measurement composer](../../tools/vos/compose.py) computes placements
while retaining the input image. Its [dictionary metadata](../implementation/contracts/dictionary-word-repair.md)
cannot witness an installed [bundle fetch](../hardware/isa-profile.md#11-the-instruction-encoding).
The [fixed composer](../../tools/composer/README.md#fixed-native-packages)
checks physical ELF loads and symbols. M7.1a/d still owe the mapping to
R-13-003's capability image, including the initializer and wired authority.

The proposed shared case with Q35k is the first `addi x14, x0, 8` in
`vos_slot_disjoint` from the
[Q35d entry probe](../implementation/retained-evidence/q35d-stage0-entry-d52b107-20261206/manifest.json),
SHA-256 `907afbae1c23c4ed60ea0f75ff755814e49868cbc48a568cd40aafce729b24de`.
The [host test](../../tools/tests/test_q35d.py#shared_encoding) reassembles the
[kernel](../../corpus/kernel-instance.s) and reads the function from the
executable ELF load against the retained binding.
At PC `0x800018e0`, little-endian `13 07 80 00` gives
`(8 << 20) | (14 << 7) | 0x13`. The [generated row](../../tools/generated/dialect-table.json)
and the [Sail ITYPE clause](../../model/model/extensions/I/base_insts.sail)
agree on the operand fields.

Run `python tools/run.py test --only q35d` to replay the
[changed immediate](../../tools/tests/test_q35d.py#rehashed_immediate).
Changing the assembly operand to 9 gives third byte `0x90`. The reassembled
image passes the refreshed source, ELF and function digests. The
[site reader](../../tools/vos/encoding_sites.py#inspect_text) still refuses
the original operand request. It requires a unique dialect row per word,
recovers operands and checks that encoding them at that PC reproduces the word.

The same test scans the unpadded body of the
[copy-service load](../implementation/retained-evidence/m71a-copy-cleanup-20261213/manifest.json)
against its [compiler output](../implementation/retained-evidence/m71d-qualified-copy-20261204/manifest.json).
At service offset `0x9f0` the same `addi` feeds `cincoffset c11, c11, x14`.
The kernel uses `c12` for both capability operands. Reuse the instruction
rule with fresh register bindings and prove the entry resources at each site.
Require a tagged initial destination in the
rule's allowed domain to expose the [integer write](../../model/model/core/reg_type.sail)
that [clears its tag](../../model/model/core/cap_common.sail).

The [CHERI clauses](../../model/model/extensions/CHERI/cheri_insts.sail)
give a further discriminator. `csealentry` creates a forward sentry from a
valid unsealed capability. A linking `cjalr` on a sealed target requires a
forward sentry and creates a backward link. The assembled return uses
`cjalr cnull, cra, 0`. A no-link jump admits either sentry class, so the
return proof must establish the caller's specific backward capability and
continuation. A changed tag, nonzero displacement on a sentry or omitted
seal fault must invalidate the claimed successful path.

These are source and byte checks. U-26-ii must rebind the site to Q35b-ii's
qualified term and [Q35k's first unary rule](machine-logic-breakdown.md#4-per-theory-work-and-the-first-checkable-increments),
prove the decode and lift, reject the changed byte and obtain the locked
kernel's exact assumption verdict. Return any incompatible rule or missing
μSail or trace agreement to the [machine-logic owner](machine-logic-breakdown.md#3-retained-katamaran-route-and-one-iris-instance)
for scope and pricing. Q2c retains the producer and complete installed
records. The [first admission case](../implementation/contracts/production-admission.md#first-executable-case-and-acceptance)
requires an entire eligible member.

## Standard RV64 controls

The [register and immediate tests](../../tools/tests/test_bmc_udb.py) use
the [ACT4 test plan](https://riscv.github.io/riscv-arch-test/ctp.html)'s
register equality and operand boundary cases. Run
`python tools/run.py test --only test_bmc_udb` on the host. The tests
exercise the [site reader](../../tools/vos/encoding_sites.py#inspect_text)
on zero, aliased and distinct registers in M and Zicond instructions and
the signed limits of the `addi` immediate. Valid instructions with changed
source order, signedness, condition or immediate must fail the original
request.

For an independent check, download the [selected UnifiedDB wheel](../../THIRD-PARTY.md#rv64-encoding-data)
outside the checkout and run `python tools/run.py testrig bmc --udb-wheel PATH`.
The [reader](../../tools/vos/bmc_udb.py#check_wheel) verifies the digest
before opening the archive. It compares fixed bits, assembly order, field
locations and sign extension against the Sail-derived table. The selected
wheel agrees for the tested RV64 forms. The host tests need no download.
These checks cover encoding only. Sail determines execution, including
capability effects, and the [first instance](#local-checks-and-first-instance)
still needs its checked lift.
