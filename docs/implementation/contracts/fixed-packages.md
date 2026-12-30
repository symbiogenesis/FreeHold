# Fixed native packages

Fixed packages are the default construction boundary of R-13-028. A native
generation maps already constructed package objects, then checks its concrete
layout and authority graph. It does not lower unchanged packages again. The
[production admission handoff](production-admission.md) still owns the actual
TAL/CIC checkers and installed-object correspondence; this contract supplies no
replacement proof checker or trusted compiler.

## Artifact identity and construction

A fixed artifact binds the exact source closure, capability/interface and
resource contract, target/specification/model/descriptor versions, immutable
code/rodata, writable initializer, derivation template, correspondence theorem
and required hyperproperty objects. Its identity hashes a canonical manifest
containing the digests of the actual output objects. A hash of producer inputs
alone is a build lookup key, never the content identity of a nondeterministic
output. Transport paths do not establish either identity or admission.

An explicit producer-image import may bind an existing one-package ELF to the
request at a supplied base before publishing its objects. Both image and base
are required together. The import checks every physical load byte and permission,
the selected entry, and each declared export's defined symbol and loaded region;
it does not infer missing objects, run a producer or accept a proof. Its report
binds the exact producer image bytes and base without adding transport paths to
the artifact identity. Request, transported object and producer-image drift
before publication refuse, as do a missing or substituted export, extra loadable
bytes and output paths overlapping the producer image. Refusal publishes no new
artifact root and preserves useful existing store contents. The import makes no
atomic filesystem snapshot or qualified-compiler claim.

Construction performs dead elimination against the package's declared exports,
interrupt and scheduled roots, and package-local optimization. A changed source,
contract, context, initializer or proof is a different artifact. A cross-package
optimization may construct an explicitly named replacement artifact with fresh
evidence; ordinary installation never rewrites a reused artifact to perform it.
The base-image and checker reproducibility obligations retain R-13-026's scope.
Transparency names commit to source and the interface/resource contract;
publishers may additionally commit the realized artifact hash.

The host artifact schema is separate from the existing source-inventory schema.
It carries data, not an admission-success flag. Readers verify every object
digest and declared byte length, strict field shapes, bounded integer ranges,
region alignment, permissions, relative extents and exported entry offsets.
Code cannot be writable. Initializers contain untagged bytes, never stored
authority. Proof objects remain in the store and outside executable memory.
Missing, malformed, substituted or corrupt objects refuse reuse; the store does
not repair a corrupt object silently under its existing identity.

### Retained boot firmware and installed authority

The [complete M-mode export](production-admission.md#complete-retained-m-mode-export-checkpoint)
is a measured-boot byte inventory. R-05-091 places the boot substrate and M-mode
firmware outside the admitted set; their ordinary Tier-0 proofs retain their
obligations. Exporting this stage does not make it the first TAL-admitted fixed
package. That case needs an eligible post-bootstrap member under
[the production admission handoff](production-admission.md#first-executable-case-and-acceptance).

The current stage cannot acquire installed immutability through a report or ELF
permission change alone. These distinct source boundaries decide that finding:

| Boundary | Current mechanism | Consequence |
| --- | --- | --- |
| Loaded bytes | [The main-die composition](../../../tools/vos/chain_mmode.py#compose_main) loads the complete released M-mode window as writable and executable. | The byte export retains this actual harness observation; its reconstructed text and initializer extents are not the loaded window's permissions. |
| ELF loading | [The emulator's ELF reader](../../../model/c_emulator/elf_loader.cpp) copies physical `PT_LOAD` bytes and zero-fills their memory tails without applying the segment permission flags. | Splitting the window into read-only text and writable data segments changes producer metadata, not the target's store authority. |
| Physical memory | [The selected configuration](../../../model/config/verifiedos.json) marks the stage's MainMemory writable and executable; [the memory access check](../../../model/model/sys/mem.sail) consumes those configured PMAs. | A read-only ELF segment does not override the configured physical permissions. |
| Bootstrap grants | [Reset](../../../model/model/postlude/step_ext.sail) gives `c1` the full-address-space [store-side root](../../../model/model/core/cap_common.sail); [the retained entry](../../../firmware/chain/mmode_entry.s) copies it to reserved `c4` before deriving the body's bounded arguments. | The live broad store root can derive writable authority over the firmware text even though it carries no execute permission itself. Narrowing the derived stack or mailbox capability does not narrow `c4`. |
| Kernel handoff | [The same entry](../../../firmware/chain/mmode_entry.s) derives the declared kernel roots and clears the broad copies before entering through the kernel sentry, under [the boot handoff](boot-handoff.md#6-the-kernel-entry-and-initial-capability-handoff). | The post-bootstrap distribution is a separate acceptance boundary. This source reading supplies no new target execution or proof verdict. |

Broad construction authority during bootstrap is not an admitted-package grant.
The existing boot contract owns its use and discharge. M3.5 retains the actual
firmware and root-distribution proof; M7.1a/d retains the real image and handoff
join. This finding creates no requirement to repackage M-mode firmware or to
change its frozen bytes before admitting an ordinary member.

For that member, the existing installed-object acceptance still needs exact
code/rodata and initializer bytes, the actual entry and wiring, and the concrete
final image. Target authority evidence must distinguish the bootstrap
construction phase from the installed distribution and show that surviving
writable capabilities cannot reach installed code. Changing ELF flags or an
export's mapping label supplies none of those observations. A changed firmware
distribution requires its own producer-owned contract and new stage evidence;
the retained export remains historical with its original payload and permissions.

### Standalone copy-service source recipe

M7.1d's next copy-service handoff prepares one complete translation unit and its
runtime assembly, independently of the shared scalar comparison image. The unit
defines `VOS_COPY_TARGET`, includes the existing core and the target layout checks,
and excludes the row-comparison implementation. The atomic adapter and notification
adapter are both retained in full with constants generated by their existing
declaration readers. Layout checks have one shared source used by this recipe and
the existing comparison unit. The core's ordinary finite-state helpers remain
part of the unit; this preparation performs no dead elimination or symbol slicing.

`copy-service prepare-package --output DIRECTORY` prepares an exact source snapshot,
generated configuration header, both generated adapters and a deterministic build
record. That record binds every copied source, declaration, model layout input and
local Python helper read by generation, and every prepared output byte. The
translation unit and include search path name only that snapshot. Compiler-provided
standard headers, producer executable/configuration and complete qualification must
be bound by the later target build. This record is a build-input identity, with
native output and production admission explicitly absent.

Before publication, all destinations must be contained in the output directory and
disjoint from consumed inputs and each other, including existing hardlinks. Source
or helper drift while generating, unexpected local C includes, missing required
adapters, malformed declarations and aliases refuse without replacing a useful
prior record. The bounded C recipe scans includes after escaped-line splicing and
comment replacement that preserves newlines and string/character literals. It
normalizes a leading UTF-8 BOM and CRLF/CR line endings; embedded BOM/NUL and the
whitespace-before-splice extension refuse. Dynamic/malformed includes, alternate
include directives, unsupported directives and trigraph or digraph preprocessing
spellings refuse. A recheck of prepared files refuses changed, missing or added files;
unchanged preparation is byte-identical. Each file is atomically replaced and the
record is published last; there is no atomic filesystem snapshot or multi-file
transaction. A later consumer must replay the whole record before using it.

Focused acceptance checks the real source closure, exclusion of comparison code,
shared layout-check ownership, complete assembly adapters, generated constants,
repeat preparation, input/helper/output drift and publication aliases. A native
host compiler may check the standalone C unit's syntax with strict warnings; that
control neither lowers the target assembly nor supplies a target verdict.

Q39's qualified compiler identity remains required before target emission. The
complete emitted C stream and both adapters must then be retained under one
declared recipe; producer-side dead elimination is permitted only with its roots
and resulting complete population recorded. The package still needs an installed
activation/entry set, resource contract, actual code/rodata and initializer extents,
initial capabilities and final-image mapping, correspondence and TAL/CIC evidence.
The faulting partition experiment and comparison wrapper supply none of these
missing installation decisions. Preparation alone cannot create a fixed artifact
identity, admit the member or complete M7.1a/c/d.

### Protected HoldFast packet call layout

`run.py holdfast-pin packet-package` binds the exact [call layout declaration](../../../interfaces/holdfast-packet-call.json)
to the fixed package's `context.descriptor` digest. The exporter checks the
entry, scalar field layouts, alignment, and each argument's register, object
extent and rights against the protected packet ABI. The descriptor fields occupy
the first 36 bytes of each 40-byte descriptor, and the result's returned view
uses that same field layout. The checked guard validates capabilities before the
body can read the fields.

For the three development ELFs, the [caller trace reader](../../../tools/vos/holdfast_packet_caller.py)
checks the packed stack bounds, the stack-relative derivation and exact
rights of each IDL argument, and the forward and backward sentry bits.
It requires four disjoint objects and fresh stores to every descriptor field
and represented backing byte. The [guard program](../../../tools/vos/composition_packet.py#guard_program)
determines each expected instruction word. The reader checks the scalar
register effects and branch decisions against the observed capabilities.

The caller bounds the truncated packet descriptor to 32 bytes. The guard
refuses it before a metadata load. The short and overlap cases reach the body
with 40-byte packet descriptors. On both paths the reader checks descriptor
loads against fresh caller stores, excludes arena accesses and checks each
result store. The caller receives `FramingShort`, zero copied bytes and
a view with the destination extent, tag cleared and no read or write rights.
The reader checks return through the original link with restored stack
authority and observes the caller reading both status fields.

The [native receipt verifier](../../../tools/vos/composition_packet_receipt.py#verify_active)
matches each retired component instruction at its offset in the package RX
bytes. It reconstructs the complete composed ELF from the checked placement
and rejects a symbol alias to the internal entry even when all loaded bytes
match and the image digest has been recomputed. The receipt binds the digest
of each case's ordered offsets and words, the development ELFs, composed
image, RX and call layout. The
[retained verifier](../../../tools/vos/composition_packet_receipt.py#verify_retained)
reconstructs these observations from the report-bound traces and checks
agreement at shared offsets. The historical `d52b107` package predates
the offset digest. Only native verification reads the complete ELFs and CAS.

For each protected exit the [placement replay](../../../tools/vos/holdfast_packet_placement.py#projection)
removes the original packet code, loads the same package bytes at each
checked base and adjusts the caller's PC-relative entry derivation.
The caller and writable segment stay in place. The simulator and profile
must match the history report. Every retirement and normalized effect
must agree after translating the entry capability, component PCs and
internal return sentries, including their stack stores and reloads.
The external return sentry and data addresses stay fixed. Offline checks
reconstruct the expected trace digests from the retained original logs.

The fixture caller seals the checked entry in `c14` under a shared privileged
PCC. Its observed calls establish no exclusion of other callers. The
[installed protocol](purecap-abi.md#4-calls-and-returns) requires a
composition-bound switcher sentry in `c5`, a measured switcher and caller,
raw-entry exclusion and exact-image admission. [Packet sequencing](../../../PLAN.md#sequencing)

The [current packet package](../../../PLAN.md#holdfast-and-canonical-machine-evidence)
matches all 3,248 executable bytes in each of the three development ELFs
and at three FirstClass placements. The independent reader reconstructed
the five CAS object references, rechecked the report-bound protected-entry
traces and verified the loaded ELF against the composition recipe. These
observations apply to the development fixtures.

## Composition without rewriting

The first executable placement path translates one package-relative region
geometry by one base. Code-to-data displacement therefore stays fixed. Every
region moves by that same translation, with no relocation, reassembly or producer
invocation. The package contract fixes its span, alignment, region permissions,
memory classes and entry/export offsets. Composition rejects overlapping spans,
address overflow, incompatible class placement and entry points outside code.
An independently movable region needs the stronger capability-relative ABI and
correspondence premise; a claim in metadata does not establish it.

The host composer emits ordinary producer-side ELF as interchange and checks the
actual loadable bytes and permissions against each placed package. This does not
put an ELF reader in the target TCB or turn a host image into production admission.
Package bytes must be unchanged at two valid translated layouts. The existing
assembly-based harness remains a bring-up producer rather than the native
installation policy. Before image replacement, the composer rechecks the
recipe and consumed store bytes, refuses a destination aliasing those inputs,
and compares the staged ELF byte for byte with the checked image. These checks
preserve an existing output on a short write, substitution or observed drift.

An existing image can be checked against the same recipe, stored objects,
placement, selected entry and physical load permissions without invoking a
producer or publishing a replacement. The read-only check returns the exact
recipe, image and package identities for the boot observer. Recipe, stored-object
or image changes during that check refuse; its result supplies no production
admission or qualified-compiler verdict.

For golden-emulator observation, one package may export `tohost` at an aligned
eight-byte writable initializer window. Composition emits that exact export as
the ELF `tohost` symbol. Read-only checking binds the actual symbol to the same
package window and refuses absent, extra, ambiguous or redirected symbols. A
host-only image without that export may still compose; the boot consumer requires
it before execution. No separate HTIF memory or bytes are added by the composer.

Each generation still obtains a new concrete TAL binding, monotonic capability
wiring, fresh modular linkage/instantiation connecting reused correspondence to
the exact installed image and wired capabilities, handler graph,
placement/memory-initialization check, schedule and global resource checks,
signed generation root and A/B transaction. Removing a package
does not execute its code. Activation remains the next boot under R-13-001a.

## Reusing checked proofs across generations

Reusable evidence is the current admitted generation's authenticated checked
set. The trusted admission adapter supplies that root from admitted state; an
artifact, fetched cache file, untrusted composer or candidate-generation signature
cannot supply its own trust anchor. Restoration verifies the complete checked-set
bytes against that root. An unauthenticated or mismatched prior set refuses.

The host reference producer emits the checked-set snapshot in canonical order.
The host reader checks the exact count and byte extent and compares each pair
of adjacent 64-byte records in strictly increasing byte order. The record is
the concatenation of the two 32-byte identities (artifact and context); their
fixed-width lowercase hexadecimal encodings preserve this ordering. Equality
or reversed order refuses, even with a matching supplied root. Restoration
therefore needs neither sorting nor reconstructing the snapshot; the reader
still builds the exact membership set and checks the original bytes against
the trusted root. This is a concrete ordered-input example for the
[resident producer passes](../../performance/toolchain-residency.md#research-leads-for-bounded-resident-passes).
It supplies no native reader, target timing or resource qualification.

A trusted current-generation checker/policy adapter supplies the expected
checking context; an untrusted request cannot select an older policy merely to
hit a prior entry. A reuse key binds the exact artifact and all package-local
proof objects to the contract, source closure, spec/model/profile/decoder versions, checker identity,
CIC environment, assumptions, tier, policy and resource context. Equality is
exact; changing any member requires the actual package proof checker. A matching
authenticated entry avoids only the package-local correspondence/hyperproperty
check. Concrete-layout TAL and all generation-level checks always run again.
The adapter rehashes the package objects and checks their binding before reusing
an entry. No proof search is part of ordinary install.

New successful package checks are staged privately. A failed proof, layout,
wiring, global check or interrupted generation publishes no successor checked
state. Only a completely checked generation supplies the successor root, which
the existing authenticated generation transaction commits with its other roots.
The coordinator's returned candidate state is not independently admitted state.
The existing anti-rollback and recovery rules also apply to this root. Missing
checker or trusted prior-root interfaces refuse; Boolean success metadata cannot
stand in for either.

## Implementation and acceptance

The executable increment contains a strict artifact reader/store, byte-preserving
placement and image join, a package-local proof reuse coordinator, and a public
host composition command. The coordinator uses explicit trusted checker/current
state interfaces; fixture adapters are declared fixtures, and the existing
production checker-unavailable refusal stays until its actual consumers land.

Independent controls must demonstrate:

- Build a native PC-relative fixture once, store it, and compose the same actual
  bytes at two translated layouts without invoking its producer again.
- Change one package in a multi-package roster: unchanged artifact bytes and
  authenticated package-local proof verdicts are reused across a simulated
  reboot; only the changed package invokes the package checker.
- Changes to source, contract, code, initializer, proof or any checked context
  invalidate reuse. Corrupt store bytes, forged or unanchored checked state,
  missing objects, invalid shapes, overlap, overflow and permission substitution
  refuse.
- Fresh TAL/wiring/global checks run for every generation. Failure or interruption
  preserves the old state and emits no admitted successor. Missing actual
  checker interfaces never become production acceptance.
- The emitted image contains the declared package bytes at the declared physical
  load addresses and permissions. Producer-side source/proof metadata supplies
  no executable or capability authority.
- Read-only checking accepts an unchanged composed image without assembly or
  writes. Changed image bytes, selected entry, permissions, recipe or stored
  objects refuse, including substitutions during checking; refusal preserves
  every existing output.
- A declared `tohost` export yields exactly its initializer window's ELF symbol;
  duplicate exports, invalid windows and substituted symbols refuse. Images
  without the export report it absent and gain no emulator-execution evidence.
- Producer-image import accepts independently emitted native bytes and declared
  exports at the supplied base, then reuses the same artifact at two translated
  layouts without rerunning the producer. Changed load bytes, permissions, entry,
  exports, request or object inputs and producer-image drift refuse before a new
  artifact root is published; existing store and image bytes stay unchanged.

Focused host tests and Python checks supply local feedback. Host CI on Windows
and Ubuntu and all Guest lanes are user-managed under the
[validation handoff](../../../AGENTS.md#tool-execution-and-validation). Native
checker/producer qualification and end-to-end resident execution retain their
existing owners. Q31 measures capacity, timing and install costs against optional
roster-wide optimization; its open measurements no longer commission mandatory
re-lowering of unchanged packages.
