# Roster and boot-recipe contract

This contract fixes M7.1's executable roster, each member's entry and handoff, the
image recipe the composition follows, the boot record that binds it, and how the
console and event digests are defined and computed. The
[checklist](../../../PLAN.md) owns M7.1's acceptance; this document owns
the rules [the boot harness](../../../tools/vos/boot.py) applies, and the harness reads
the roster from the table in section 2 rather than from a copy of it. `python tools/run.py
boot` is the command.

The harness composes, boots and digests whatever the recipe names. It establishes that
an image was composed from the bound inputs and that a run of it on the golden emulator
produced the stated digests. It does not establish that a member is the real producer:
a fixture is not, and a compiled Gallina statement is not an executable member. The image
composition here is placement and linking of assembled units; it is not M6.3a's package
composer, which remains a roster member of its own. The RoT's measurement and release of
the main die is M3.5's harness, not this one.

## 1. Order and scope

The chain is RoT, then verified M-mode firmware, then the per-core kernels, then the static
image (R-09-002). M4.4's ruling in the checklist makes M8a single-instance bring-up on the
emulator's one hart, so this roster carries one `kernel`. In the measured sequence
(R-09-006), the ROM verifies and enters the RoT runtime. The runtime selects,
verifies and places the M-mode image, then releases the boot core into it.
The kernel's first partition is the supervision tree, which starts the services
in manifest order. [Target boot chain](boot-handoff.md#9-the-target-chain)

The `rot` member runs on the RoT's own composition. The `image` members are
ranked by first entry on the main die.

The M8a roster is narrower than the component list [AdmissionPath.v](../../../proofs/AdmissionPath.v)
names as `golden_roster`. That list carries the object system and its update transactor,
which M5.4 defers past the M8a gate. The M8a boot path uses M5.3's system-integrity
instance for runtime read and verification (R-10-001). It also includes M6.5's
copy-based service, which `golden_roster` omits. The separate `crypto_core` package
remains an image member. Executable admission uses the M8a roster in section 2.

The plan's init-system section has the supervisor read its configuration generation from
the object system, which M5.4 defers past the M8a gate. Production composition emits
the supervisor's [immutable typed C manifest](../../../tools/composer/generated/manifest.c).
The bounded host consumer regenerates its expected C and JSON projections, checks their
published bytes and source bindings, and compiles the checked C snapshot. Its native
controls check the declared service order and current-epoch start/restart grants.
The default scalar target uses the [handwritten comparison manifest](../../../components/supervisor/test/context_join.c).
[The generated target mode](../../../components/supervisor/README.md#generated-manifest-target) prepares the exact
checked production manifest for the bounded contained consumer; its native object
layout and compiled mutation checks pass. The generated manifest also passes the
bounded [Q39-qualified scalar campaign](../../../components/supervisor/README.md#shared-boot-observations-for-the-scalar-join).
Binding the manifest to the admitted image and observing the complete roster's
authenticated start and fault order remain open.

The final shared M7.1 target capture and re-staged producer manifests consume
Q39's qualified locked compiler identity. Q43 demonstrates genuine unchanged
reuse before repeated final builds. Component authoring and focused development
runs may continue with their recorded producer identities, but interrupted audit
prefixes cannot authorize final acceptance. The accepted capture binds the
actual compiler receipt and all source/model inputs; a changed producer refreshes
the evidence that depends on it.

## 2. The roster

| Member | Kind | Rank | Status | Executable owner | Reference | Entry and handoff |
| --- | --- | --- | --- | --- | --- | --- |
| `rot-firmware` | `rot` | n/a | `partial` | M3.5 for the firmware; M7.1f for the boot verifier's executable crypto | [RotFirmware.v](../../../proofs/RotFirmware.v), [RomVerifier.v](../../../proofs/RomVerifier.v), [Keccak.v](../../../proofs/Keccak.v) | RoT reset on [the RoT composition](../../../model/config/verifiedos-rot.json). ROM verifies and measures the RoT runtime, which verifies and measures `mmode-firmware` before releasing the main die. Both verifiers use scalar SLH-DSA over SHAKE256 in M3.5's chain (R-09-005a, R-15-059) |
| `mmode-firmware` | `image` | 1 | `partial` | M3.5 | [MModeFirmware.v](../../../proofs/MModeFirmware.v) | the image entry, reached with the reset root pair; enters `kernel` through [the selected scalar handoff](purecap-abi.md#7-the-kernel-entry-interface) |
| `kernel` | `image` | 2 | `partial` | M4.4 | [KernelInstance.v](../../../proofs/KernelInstance.v), [PartitionContext.v](../../../proofs/PartitionContext.v), [CyclicExecutive.v](../../../proofs/CyclicExecutive.v) | entered from `mmode-firmware` by the handoff's no-link sentry jump; dispatches `supervisor` as its first partition by `mret` |
| `supervisor` | `image` | 3 | `partial` | M7.1 | [SupervisionTree.v](../../../proofs/SupervisionTree.v) | the kernel's first partition; starts `crypto-core`, `storage` and `copy-service` in its manifest's start order |
| `crypto-core` | `image` | 4 | `partial` | M5.3d for the seal/open and keyed-digest operations storage invokes | [Keccak.v](../../../proofs/Keccak.v), [Sha256.v](../../../proofs/Sha256.v), [AesGcm.v](../../../proofs/AesGcm.v), [MlDsa.v](../../../proofs/MlDsa.v) | started by `supervisor` before `storage`; holds the volume keys and serves storage's seal/open and keyed-digest calls through its entry, no key material crossing to the caller (R-10-022, R-10-012, R-10-023) |
| `storage` | `image` | 5 | `partial` | M5.3d | [ExecutableIndex.v](../../../proofs/ExecutableIndex.v), [JournalIndex.v](../../../proofs/JournalIndex.v), [StorageRecovery.v](../../../proofs/StorageRecovery.v) | started by `supervisor`; one index body at the system-integrity and user-data instantiations over the modeled block device, calling `crypto-core` for seal/open over ciphertext extents and tags |
| `copy-service` | `image` | 6 | `partial` | M7.1 | [CopyRingService.v](../../../proofs/CopyRingService.v), [RingContract.v](../../../proofs/RingContract.v) | started by `supervisor`; serves one ring of the reference world in [the ring declaration](../../../interfaces/ring-reference.json) |
| `composer` | `offline` | n/a | `partial` | M7.1 | [HandlerGraph.v](../../../proofs/HandlerGraph.v) | runs at composition over the roster; emits the typed handler graph the image carries |
| `admission` | `offline` | n/a | `partial` | M7.1 | [AdmissionPath.v](../../../proofs/AdmissionPath.v) | runs at composition over the composed roster; emits the admission record bound to the image digest |

**The columns are closed vocabularies**, and the harness refuses a row it cannot read
whole. *Kind* is `rot` for a member running on the RoT's own composition, `image` for a
member composed into the main-die image and entered, and `offline` for an act at
composition that emits a record rather than code. No kind exists for code linked into the
members that call it: a service its consumers call is one shared compartment rather than a
library linked into each (R-13-010b). *Rank* is the order of first entry and is carried by
`image` members only. *Status* is `executable` where an executable product exists that a
recipe can compose, `partial` where part of one exists, `statement-only` where the member
exists only as a Gallina statement, and `fixture` in a fixture roster alone. A `partial` or
`statement-only` member blocks acceptance, and a recipe that names one is refused with its
owner.

**The complete roster remains blocked.** The [compiled boot chain](boot-handoff.md#9-the-target-chain)
and [finite kernel composition](../../../kernel/README.md#finite-compiled-target)
have target execution evidence. The [scalar integration checkpoint](#2a-scalar-integration-and-producer-joins)
joins the supervisor, kernel lifecycle consumer and copy service with normal
restart and two refusal controls. These bounded products do not yet supply the
complete roster recipe, authenticated handoff and all producer joins required
below, so their rows remain `partial`. The [copy-service entry](../../../tools/composer/README.md#copy-service-roster-entry)
has a physical placement and protected execution with a fixture switcher.
The [typed receipt replay](../../../components/storage/resident-reads.md#typed-receipt-replay-on-purecap)
executes the crypto core and resident storage code in separate target programs.
The installed storage instances, protected calls and recovery path remain
open at M5.3d. The offline composer and admission checker also remain
`partial`. The modeled block device and RoT peripherals are executable
Sail devices used by members, not roster members themselves. A status moves to
`executable` in the same edit that adds the member's product to a recipe, on the
owner's landed evidence.

**The crypto core is a compartment of the image, never code linked into its callers.**
R-10-022's acceptance has the filesystem compartment invoke seal/open over ciphertext
extents and tags and never hold raw key material; R-10-012 and R-12-014 keep keys resident
only in the crypto core; R-10-023 names the interface to it; and AdmissionPath.v admits
`crypto_core` as a package of its own. Linking it into `storage` would put the volume keys
in the storage compartment. At M8a it serves storage alone, and M5.3d, which owns storage's
executable crypto, owns its product; the sealing and attestation service of R-12-014 is not
on this roster. Whether a later composition gives it hardware of its own, which the
specification's prose beside R-15-013 names as a disjoint failure domain, is not decided
here.

**M7.1f owns the executable boot verifiers and their comparisons.** R-05-058c
assigns SLH-DSA to immutable ROM and ML-DSA to the high-volume replaceable
paths. In M3.5's measured boot chain, ROM and the RoT runtime use scalar
SLH-DSA over SHAKE256, and M-mode uses ML-DSA-87 to verify the kernel stage.
M3.5 owns the firmware bindings and the target execution that exercises them.
[Boot signature bindings](boot-handoff.md#5-measurement-and-the-operations-the-boot-image-calls)

**M7.1 owns the executable products** for M6.1a's supervisor, M6.2a's
composition-time admission, M6.3a's package composer and M6.5a's copy-based
service. M7.1 excludes M6.2b's deferred on-device CIC checker from this
roster. R-06-014 makes the checkers the admitters no admission certificate covers.

### 2a. Scalar integration and producer joins

The scalar roster's kernel input is the accepted M4.4a composition plus M4.4b-i's
restart and service-effect bindings. M4.4b-ii's group/elastic duties and M4.4b-iii's
V/M context duties keep their own acceptance and do not gate this declared scalar
composition. This split does not accept a callback stub or change a roster status.

[M4.4b-i's landing evidence](../completion-log.md#m44b-i-bind-scalar-restart-and-service-effects)
records a passing bounded join of the non-ASR supervisor, lifecycle consumer and
copy service: normal restart, stale-grant refusal and incomplete-completion
refusal. Its holder set has no external loans and zero joined protected-call
depth. Authenticated boot through the complete roster, including storage and
its crypto-core compartment, remains open.

The checkpoint exercises one payload-bearing service call and its notification,
then a fault and restart with semantic completion and a current-epoch re-grant.
M7.1a reuses this accepted checkpoint when integrating the complete roster.
M4.4b-i supplies the trusted effects, M7.1b the supervisor and M7.1e the
copy-service implementation. Those owners retain their entry, notification,
completion and restart interfaces under the scalar ABI. M7.1a owns the
authenticated handoff and storage/crypto join for the complete roster.

The [signed stage-2 fixture layout](../../../firmware/chain/vos_chain.h) reserves
one eight-byte root-table entry and a header-only initialization descriptor.
The [compiled two-slot kernel consumer](../../../tools/vos/kernel_target.py#consumer_source)
requires a 48-byte root table and compares the full initialization descriptor.
The fixture's signed layout cannot enter that consumer with the required timer,
partition and revocation authority. The integrated producer must sign the real
kernel bytes and bind the exact layout, initialization and root slots to the
composition. The target run must observe firmware establishing those authorities
before the no-link jump and the kernel consuming them before its first dispatch.
The RoT's item-6 response still needs independent origin authentication, and item 7
must bind the static image. [Target chain boundary](boot-handoff.md#915-what-the-predicate-does-not-decide-and-findings) · [Kernel entry interface](purecap-abi.md#7-the-kernel-entry-interface)

The [supervisor context-slot contract](supervisor-context.md) owns the contained
lifecycle transport. M7.1b supplies the nonblocking reaction adapter.
The scalar join executes the supervisor without ASR, publishes through bounded
request slots and consumes the kernel's read-only acknowledgment in a later
reaction. Synchronous effect callbacks are a kernel-internal comparison
interface.

For the [read-only supervisor checks](../../assurance/proof-reuse/hardware.md#read-only-supervisor-grants-across-restart),
run `python tools/run.py boot probe-supervisor-grants --build DIR` with a
validated simulator build. The diagnostic enters the retained kernel directly.
Each unsigned image changes one instruction after the supervisor entry checks
and uses its executable padding. Compare each published acknowledgment with
the retained sequence, epoch and restart phase. The absolute timer origin
changes on direct entry. Distinguish the two retirement visits by comparing
the live clock with the deadline.

At each publication, check the restored manifest and acknowledgment grants,
read both objects, then try a store through one grant per run. Require the
store-permission fault at that instruction with the matching register and
no change to either object. The supervisor puts the reserved sequence value
in its writable request slot so the kernel's invalidation must change every
byte. Require the fault handler to clear the sequence before the kernel reports
failure. These checks cover the development simulator only. Signed boot and
complete machine snapshots have separate acceptance criteria.

M6.1b-i's bounded Vélus compatibility trial decides the supervisor producer before
more interim C target integration. M7.1b consumes the selected route through the
same manifest, effects ABI and fixtures. Its C host implementation remains a
comparison oracle; neither a route decision nor a small-node success makes the
supervisor executable in this roster. The copy service retains its C bring-up
producer and the later safe-Rust obligation without pulling the deferred Rust
toolchain onto the scalar path.

M7.1f's boot-signature producer and M5.3d's storage-crypto compartment proceed as
independent products against their reviewed interfaces. Their common primitive
source and fixture work has one owner where its exact configuration qualifies
for reuse. The boot producer joins M3.5; the storage producer joins M5.3d and keeps
volume keys inside the separate crypto-core compartment. M7.1a's complete roster
consumes both, with no intermediate product presented as the other's acceptance.

## 3. Entry and handoff

The emulator enters the image at its ELF entry with the reset state: PCC is the
execute-side root and `c1` the store-side root. This harness loads the image
directly. The measured boot chain supplies the separate RoT-runtime placement,
measurement, signature verification and release steps.
[Target boot chain](boot-handoff.md#9-the-target-chain)

**An image member's entry is `_start` at the first byte of its text**, and a member reaches
a neighbour only at that neighbour's entry, through a name the recipe resolves. That is the
address the event log reads (section 6). The real transfers are the owners' contracts and
none is realized by a fixture:

- `mmode-firmware` to `kernel` is [the selected scalar handoff](purecap-abi.md#7-the-kernel-entry-interface):
  the kernel's entry text capability by the no-link sentry jump, `csp`, the root-set table,
  the boot descriptor, the initialization descriptor, MTCC and MTDC, with every other
  register null. M3.5 owns the producer and its installation evidence.
- `kernel` to `supervisor` is the kernel's first partition dispatch by `mret`, over the
  contexts and schedule the initialization descriptor names ([the single-instance
  contract](service-authoring.md#2-single-kernel-instance)). M4.4 owns it.
- `supervisor` to the services is the start order the composition's manifest fixes, stated
  as a precedence over the manifest's edges in SupervisionTree.v. The ranks of
  `crypto-core`, `storage` and `copy-service` in section 2 are that start order for this
  roster, the crypto core first because storage calls it; a composition whose manifest
  starts them otherwise changes the ranks in the same edit.
- `storage` to `crypto-core` is a call through the crypto core's entry for seal/open and the
  keyed digest, over ciphertext extents and tags, with no key material crossing it
  (R-10-022, R-10-023). M5.3d owns both sides.

## 4. The image recipe

A version 1 recipe is a JSON object with exactly these fields:

| Field | Meaning |
| --- | --- |
| `schema_version` | `1` |
| `name` | the composition's name, which names its output directory |
| `roster` | the roster the recipe composes against: this contract, or a fixture roster in JSON whose every member is `fixture` |
| `configuration` | the emulator configuration, whose `MainMemory` regions bound every extent |
| `inst_limit` | the emulator's instruction limit for the run |
| `tohost` | the HTIF doubleword's address, which the recipe owns and places |
| `members` | one object per image member in rank order: `id`, `producer`, `source`, `text_base`, `data_base` and `imports`, a map from an imported name to the member whose entry it names |
| `admission` | `null`: schema 1 defines no admission record |
| `expected` | `null`, or the reference run's digests (section 6) |

Composition refuses, with the cause named:

- a member composed twice, a member the roster does not declare, a member whose kind is
  not `image`, a `partial` or `statement-only` member, a declared image member the recipe
  leaves out, and an order contradicting the ranks;
- a text or data extent outside every `MainMemory` region, text in a region the
  configuration does not make executable, data or the tohost doubleword in one it does not
  make writable, a misaligned tohost, and any two overlapping extents;
- an import from a member the recipe does not compose or from the member itself, an import
  of `tohost`, a unit defining a name it imports, and an entry that is not `_start` at the
  text base.

**The producer is `asm`, [the FreeHold binding to CheriAsm](../../../tools/vos/asm.py) at the recipe's
placement.** A member built by the accepted backend enters as the assembly that backend
emits, which is the target loop's route through M1.4′'s assembler. Binding the compile
step's own identity in the record is a schema change and joins at M1.2f. The link map
lists member extents only; the image's symbol table carries every member's labels
qualified by its id, so a reading over a member's functions, such as M5.3's one index
body at two instantiations (R-10-003), has the image's own symbols to read.

**Admission joins as a schema change.** The executable admission package defines the record
it emits; the schema that binds it holds the record's image digest equal to the composed
image's. Until then every record carries `accepted: false`.

### Reference composition attachments (version 2)

Version 2 retains the version 1 fields and adds `composer`, an object with exactly
`source` (the package descriptor document) and `address` (a hexadecimal placement).
Its `admission` field names the offline reference checker's request document. Both
attachments are required together. This version exercises the executable composition
boundary; its discharge metadata does not supply real member derivations, so the boot
record still carries `accepted: false` and names the outstanding production admission.

The composer reads the descriptor document against the recipe's exact roster, emits
canonical typed graph bytes and places them in a read-only, non-executable `.handler_graph`
ELF section. The section must fit wholly inside a declared `MainMemory` region and overlap
neither a member extent nor the HTIF doubleword. Its digest, placement and composer
implementation hash enter the
composition digest and boot record. The reference admission checker consumes that graph
and the final image bytes; each image member's certified artifact must be that member's
recipe source, bound by both path and digest. A refused runtime member refuses the whole
composition.

Before a run, the harness rechecks the descriptor and request bindings, regenerates the
graph, and revalidates the admission record against the actual image and roster. A changed
image digest, substituted graph, stale reference input or altered decision is a refusal.
The acceptance checks include those substitutions, graph extent violations, a refused
member and a successful fixture composition. Fixture success establishes binding and
reference-decision behavior only. Real descriptors, checked derivations and the accepted
target roster remain M7.1's joins; neither offline program certifies itself.

### Production composition input and projections

M7.1d owns one typed composition input for the real package descriptors and
composition choices. Its schema binds package and producer identities, source
references, symbolic artifact slots, entry points, placements, admission tiers
and derivation references.
Startup dependencies, typed handler edges and image imports remain separate
relations with their own checks. This contract's roster table continues to decide
required membership, ranks and executable status; the input cannot promote a
member or omit a required one.

Before expanding the real roster adapters, M7.1d fixes that schema and emits the
supervisor's immutable manifest, the graph-composer input, the recipe's member
projection and the admission request skeleton from it. M7.1b owns manifest
validation and target execution, M7.1a owns placement and image construction, and
M7.1c owns the actual derivation checks and final admission record. Generated
derivation references supply no proof evidence. These projections extend the
existing composer and harness. The bounded host supervisor consumes the checked
production manifest. The [generated-manifest target adapters](../../../components/supervisor/README.md#generated-manifest-target)
prepare and validate the same projections, with qualified-compiler execution and
authenticated full-roster handoff still pending. Ordinary scalar mode retains
its handwritten manifest, and the fixture graph/admission schemas retain their
separate comparison scope.

Construction proceeds from descriptors and choices to the checked graph and
manifest, then to built member bytes and the final image, and finally to the
image-bound admission record. Resolve symbolic artifact slots to actual byte
digests in a separate build record after producing the members; no member embeds
its own final digest in the input that generates it. Bind each projection to
the same input and producer identities and the build record to those projections. A
changed member, relation, placement, artifact or producer invalidates every
dependent output; no earlier admission result survives different image bytes.
Projection publication checks every destination before creating directories or
writing files. Destinations must name distinct files inside the permitted output tree and
must not alias the composition, roster, configuration, projection producers or
declared member, producer, descriptor and derivation sources. Containment and
alias refusals preserve all existing projection and input bytes; a later forbidden destination cannot
leave earlier projections partially replaced. These checks supply a host
publication boundary, not an atomic filesystem snapshot.
Build-record construction rechecks each produced runtime artifact and the final
image after constructing the declared-source binding, before returning the record.
Focused controls substitute each runtime slot and the image after the initial
byte checks and require a named stale-source refusal from construction and
validation. Unchanged, distinct artifact paths remain accepted, including files
whose bytes match. These checks establish the host publication boundary, not an
atomic filesystem snapshot or target admission.
M6.10 consumes this same input and production operations for its host/device
comparison rather than independently reconstructing the roster.

The first checkpoint uses the real roster and independently stated expected
membership, start order and storage-to-crypto dependency. Regeneration must
agree with the checked-in generated outputs. Missing or duplicate members,
swapped package identities, a conflicting startup order, a misplaced extent,
stale graph or image bindings, and substituted derivation references each refuse
at their owning boundary. Agreement among generated projections alone supplies
neither a valid composition nor a target execution result. Full-roster boot,
fault/restart order, independent admission and the existing substitution
controls remain required at the M7.1 join. Implementation and correspondence
are open. [The production schema, input and projections](../../../tools/composer/README.md)
now implement the first host checkpoint, with unresolved target slots explicit
and production promotion refused. The generated outputs reproduce from their
checked declarations and source/producer bindings under K-88. Real member
descriptors, target manifest validation, final image construction and independent
derivation checks remain their consumers' joins; this checkpoint claims no
savings or target acceptance.

#### Retained firmware product selection

The historical boot-chain candidate may export a stage-aware product catalog.
Its closed record contains `schema_version`, `kind`, `binding`, `producer`,
`compiler_provenance_status`, `products`, `production_admission` and
`final_target_acceptance`. Each product names its roster `member`, symbolic
`artifact_slot` and ordered `units`; each unit names its `unit` and exact
`source` path/digest reference. The RoT product has `rom` and `runtime` units;
the M-mode product has `mmode`. These are retained comparison stages, not one
final artifact per runtime slot, and both acceptance fields remain false.

Catalog export and selection replay the actual staged-chain validator, the
candidate's exact historical producer and member mappings, and its transitive
source bindings. Selection names a declared slot and unit and compares the
consumer's actual file with that unit's bytes. An altered catalog, wrong slot or
unit, substituted file or source drift refuses. A positive case consumes the
real retained M-mode unit through the catalog and ordinary production
projections. This selection neither fills other runtime slots nor bypasses
build-record membership, distinct-file, graph, image or admission checks.

## 5. The boot record and staleness

`boot compose` removes any previous record first, then writes the image, a link map of
member extents and entries, and `record.json` last. The record carries the recipe's
declaration digest, the SHA-256 of the roster, the configuration, every member's source
and the image, the canonical digest of the composition (configuration digest, tohost and
the placed members), the revision, and whether any input differs from that revision's
bytes. The comparison covers the [assembly inputs](../../../tools/vos/assembly_sources.py#INPUTS)
including CheriAsm, its pin, the FreeHold bindings and the generated instruction table.
It also covers the harness because a locally modified producer can compose a different
image from the same recipe. The record lists the joins that keep the composition unaccepted.

The declaration digest is taken over the recipe with its `expected` block removed, in
canonical JSON, because refreshing a measurement changes nothing the composition reads.

`boot run` reads the whole record first and refuses one lacking a field it reads. It then
re-reads every binding before anything runs. A source, recipe declaration, roster,
configuration or image whose bytes no longer match is refused as a stale input, by name.

## 6. The run, the event log and the digests

The emulator runs as `--config <configuration> --trace-commit --terminal-log <console>
--inst-limit <inst_limit> image.elf`, its standard output read as a stream.

The emulator receives private staged copies of the configuration and ELF whose
bytes match the boot record. The harness checks both staged files before launch
and after execution, then rechecks the declared inputs and the exact recipe,
record and simulator identities. The run reports the record, configuration,
image and simulator digests taken before launch. Drift refuses a clean verdict,
withholds the roster identity and preserves the reviewed expectations.

**The console digest is the SHA-256 of the console log's bytes.** The trace carries the same
bytes as the low byte of every eight-byte HTIF write with device 1 and command 1; the two
channels must agree.

**The event log is one ASCII line per event, each ending in LF, and the event digest is the
SHA-256 of the log's bytes.** It is a projection of [the commit trace](../../assurance/differential-corpus.md#4-the-commit-trace-schema-version-1):

| Event | Taken from |
| --- | --- |
| `ENTER <member>` | an `I` record whose `pc` is a member's entry, except the zero-word record of a step that takes an interrupt |
| `TRAP` | every `T` record, without its cause |
| `HTIF <offset> <width> <value>` | every `W` record inside the tohost doubleword, with the value as the trace prints it and the tag omitted |
| `EXIT <code>` or `EXIT none` | always the last line: the payload shifted right by one of the last eight-byte tohost write with device 0 and payload bit 0 set |

Every field the log reads is one the RVFI packet also carries: the retired `pc`, a trap
taken, and a memory write's address, width and data. The cause is left out because the
packet carries a trap as a boolean ([where the two do not
meet](../../assurance/differential-corpus.md#93-where-they-do-not)). A four-byte write to
tohost is logged and not decoded; members write the doubleword whole.

**An RTL run computes the same log only under a stated trap convention.** The step that
takes an interrupt is traced as an `I` record with a zero word at the saved PC, followed by
its trap's records with `T 1` among them; nothing is issued there, so that record enters no
member. This model's RVFI emitter sets `rvfi_trap` for an interrupt as for an exception
([the RVFI callbacks](../../../model/c_emulator/riscv_callbacks_rvfi.cpp)) and no model path
sets `rvfi_intr`. The standard packet sets `rvfi_trap` for a synchronous trap only and
marks the first instruction of every trap handler with `rvfi_intr`
([rvfi_dii.sail](../../../model/model/core/rvfi_dii.sail)), so counting `rvfi_trap` drops
every interrupt. Under that convention `TRAP` is one event per packet carrying `rvfi_intr`,
logged before that packet's own `ENTER`, which gives this log wherever every trap enters a
handler that issues an instruction. R2's adapter owns which convention the RTL's port
follows and the reading that goes with it. The fixture takes no interrupt, so no run yet
shows the two logs equal across one, and R3's comparison is claimed for synchronous traps
until one does.

**The commit-trace fingerprint is the corpus's**: [trace.py](../../../tools/vos/trace.py)'s
digest over the normalized records, with the number of `I` records beside it as `retired`.
That count is one per traced step, including a step that traps and the step that takes an
interrupt, so it is not the architectural retire count. The fingerprint checks that the
golden emulator reproduces its own run; it is not a cross-executor comparison.

Before accepting the projection, `boot run` checks that the staged ELF entry
names the first member and that every member entry and issued instruction has
an aligned word in a physical executable load. Each issued instruction must
match the word from those staged bytes before contributing to an `ENTER` event.
The harness also checks the raw stream against the
[commit callback](../../../model/c_emulator/riscv_callbacks_commit.cpp). The first
instruction order is zero and each subsequent order advances by one. Effects require
a preceding instruction, and commit records end before the unique emulator verdict.
A malformed commit record or an invalid sequence refuses the run and prevents an
expected-digest refresh. The fingerprint retains the corpus normalization, which
strips instruction order. Effect records carry no sequence numbers, so replay against
the reviewed fingerprint detects changes to those records.

A run is refused for a timeout, an emulator process that exits nonzero or is killed by a
signal whatever its output said, a missing or nonzero HTIF exit, an emulator verdict line
disagreeing with the HTIF exit the trace carries, console channels that disagree, an image
member never entered, and first entries out of rank order.

**The expected digests are the golden emulator's over the accepted image.** The recipe's
`expected` block holds `image_sha256`, `console_sha256`, `event_sha256`, `events`,
`trace_digest` and `retired`. `boot run --refresh` writes it after a clean run and a
matching final input check. A reviewed refresh records the reference executor's
output as the value the rerun and R3 reproduce. The block names the measured
image. A changed image calls for a reviewed refresh. A changed emulator's
observations are compared against the recorded digests.

**Boot duration is reported and not decided here.** Each run records its `I` record count
and wall time. M7.1 reads the composed boot's figures against
[S4's projected budget](../completion-log.md#s4-measure-sail-emulator-throughput-against-the-m2-gate),
which is the measurement that could reopen M2.

`run.json` carries the run's figures and `roster_identity`, whose `roster_revision`,
`image_sha256` and `composition_sha256` are the identity [the roster measurement
contract](roster-measurement.md#shared-capture-boundary) requires of a capture. The identity
is carried only where the record's revision is a full Git object ID and no input or
producing module differs from that revision's bytes. Otherwise `roster_identity` is null
and `roster_identity_withheld` says why; withholding it refuses no boot, because the
digests are the bound bytes' either way.

### Fixed-package image observation

`boot run-fixed RECIPE` observes an already composed fixed-package ELF without
assembling or invoking a package producer. Its closed observation recipe carries
`schema_version: 1`, `name`, the checkout-relative `composition`, `store`, `image`
and `configuration` paths, positive `inst_limit`, hexadecimal `tohost`, and the
same `expected` block above (or `null` before a reviewed capture). The composition
and store follow the [fixed-package contract](fixed-packages.md).

Before launching the emulator, the adapter independently replays the fixed
composition's artifact/context/placement checks, rehashes every retained object,
and checks the actual ELF's complete physical load bytes, permissions and selected
entry. Every traced instruction address must name an aligned word in a placed
executable region, and the word must equal the validated image bytes there.
This includes synchronous trapping instructions. A zero-word interrupt record
represents an unissued step and contributes no instruction or entry observation.
First-entry order and the selected entry follow the composition recipe's package
order. Loaded regions and
the aligned HTIF doubleword must fit the selected emulator configuration. The
HTIF word is an aligned, complete writable initializer export named `tohost`.
The actual ELF symbol must match it. Missing, duplicate or substituted exports
refuse before launch. This word may occupy its owning initializer and cannot
overlap code.
The adapter reuses the streaming observer, process/timeout, console, HTIF,
first-entry and expected-digest checks above. Input drift discovered at the final
binding check refuses a clean verdict or expected-value refresh.

The emulator opens privately staged copies of the exact configuration and ELF
bytes bound before launch. The staging population is compared with those bytes
before and after execution, and the declared inputs still undergo the final
binding check. A launch control replaces and restores both declared files across
the process invocation and checks that the process receives the validated bytes.
A staged-byte substitution refuses without changing reviewed expectations.

The result binds observation-recipe, fixed-composition, configuration and image
bytes, the package entries and object identities, simulator identity and measured
digests. `--refresh` writes expected values only after a clean run and unchanged
bindings; ordinary replay compares every recorded digest. Output files cannot
replace a consumed input. Scripted observer controls must distinguish matching
replay, stale image or selected entry, wrong entry order, missing entry, process
failure, timeout and digest mismatch, and demonstrate no producer invocation.
Changed entry and interior words, unaligned addresses and execution in data or
outside the packages refuse without refreshing expected values. A zero-word
interrupt before a valid entry and a matching synchronous trap remain observable.

This path reports `production_admission: false`, `final_target_acceptance: false`
and no accepted roster identity. Package order is this recipe's observation
boundary; real roster membership, qualified compiler provenance, authenticated
handoff, TAL/CIC and full-roster target acceptance retain their existing owners.
Scripted process controls supply host harness evidence only. No reviewed golden
emulator capture or production acceptance follows from them.

`boot prepare-fixed-fixture` constructs two declared fixture packages once and
publishes two translated composition and observation recipes under `out/`.
The controller calls the worker through a fixture-only capability convention;
both use PC-relative references to their own initializer bytes. The generated
record binds the actual assembly sources, producer images and stored artifact
identities. Proof objects and checking contexts are explicitly fixture data.
Neither construction nor observation supplies a real roster export, checked
proof, compiler qualification or production admission.

The focused executable check captures and replays both layouts on one explicitly
identified emulator, with assembly disabled after construction. Both packages
must be entered in order and the worker's initialized value must reach the
controller before HTIF success. A controller that omits the worker must refuse
even if its HTIF status is success. Retained-emulator execution binds only that
binary. This bounded fixture may instead consume the
[focused simulator dependency](../contained-compiler-port-decisions.md#focused-simulator-dependency-for-compiler-replay),
validating its successful receipt before and after execution. Bind its exact
current model/profile, tools, logs and simulator, then require both translated
captures/replays and the missing-worker and wrong-initializer refusals with
assembly disabled after construction. The focused receipt records bundled model
tests as unrun. These observations supply no complete model qualification,
qualified compiler, real-roster admission or final target acceptance; other
target commands retain their complete model-build receipt contracts.

The current-source checkpoint passes capture and replay at both translated
layouts on emulator SHA-256
`bb7b378486e54f865e78523dccb685c74ce55f9adaa40390d9e5e52304d44195`.
The focused receipt is revalidated before and after the observations. With
assembly disabled after construction, a coherently rebuilt controller that skips
the worker refuses despite HTIF success, and a changed worker initializer causes
target failure; neither control replaces reviewed expectations. Native summary
SHA-256 `69f70e1cc2689206105ef70c0e3c725383b17b1e8674dda3d584e4685425d351`
and exported receipt/source identities remain with the local fan-out handoff.
Bundled model tests and complete model qualification remain pending.

The retained copy-service development product also passes capture and replay in
two translated fixed-package images. A separate caller runs the existing ring
payload and interrupt-file notification checks against the same stored service
artifact at both placements. An independent trace reader checks all 6,873
retired service instructions in each replay against the retained RX bytes and
matches the public call sequence and the internal initialization transfer.
Assembly is disabled during capture and replay. A caller that omits the service
refuses despite HTIF exit 0, preserving unset expectations. A coherent store
and recipe containing a changed service byte refuses the retained-byte check.
The caller uses development reset authority and the archived simulator. The
qualified producer, installed capability wiring, authenticated handoff and
full-roster acceptance remain open.
[Retained copy-service fixed-package replay](../retained-evidence/m71a-retained-copy-fixed-replay-20261129/manifest.json), SHA256 `8f6db668771db2f8bbcb99e2124b2bf46f3f1d9a8a04ac242639c5b7d1900afe`.

A separate fixed-package fixture derives bounded data grants and forward sentries
for the retained copy-service ABI. It clears the bootstrap store and object-type
roots and enters a bounded caller before invoking initialization, submit and take.
Both placements transfer the initialized byte and replay the same commit
observations. The trace reader checks the caller and service instruction bytes,
the observed stack, ring, payload, destination and sentry bounds and permissions,
and every write against the fixture's granted extents. A retained store root
stops activation before service entry. A read-only destination reaches the
retained byte store and raises a store-permission violation through `c13`
without writing the destination. Both refusals preserve unset expectations.
This fixture uses the archived development product and emulator. The real
roster's authenticated handoff, installed capability distribution and qualified
producer remain required.
[Bounded copy-service capability handoff](../retained-evidence/m71a-copy-activation-20261129/manifest.json), SHA256 `5666bab07b6341904aed65cf9682699ff4b250cb6ffbfb27a3bf32bf8fe5ccc0`.

### Executable bounds in the standalone copy handoff

The [activation observer](../../../tools/composer/README.md#qualified-copy-activation-observations)
checks both placements of the retained compiler output. The old controller
gave the service authority over 2,756 bytes beyond its executable load and
the caller authority over 2,872 extra bytes. At the take call the signal
capability from submit was still tagged in `c17`.

The [bounded Sail trial](../retained-evidence/m71a-tight-copy-20261212/manifest.json),
SHA256 `fdd3a05acc9381687024e2736679faedaf4b470e85162ac759beef9a8751eeff`,
reassembled the retained 5,436-byte service and checked all public offsets
and the original text digest. The new development package ends with a
four-byte `ebreak` so its loaded text fills the exact representable bound.
The caller clears `c17` before take. Its own code and trap entry use the
same bounded caller load, with trap words up to its representable end.
The driver derives both lengths using the
[memory planner](../../../tools/vos/memplan.py#representable_granule).

At both placements, capture and replay returned HTIF 0 and agreed on every
normalized instruction and effect. The independent reader at `2c5d69cd4`
matched the sentries, sealed return links, argument grants and result stores
to the physical loads. No observed tagged register beyond the call's
arguments, stack, link and sentry remained at service entry. Restoring the
old first sentry length stopped the caller before entry. Redirecting that
entry to the guard word produced a breakpoint trap at the first byte after
the original code. Both refusals left the expected digests unset.

The tight-bounds controller still exposed the caller's HTIF grant on its
shared stack. The [private-frame controller](../../../tools/vos/copy_activation.py#controller)
keeps the same guarded service code and places that grant in a separate frame.

### Private caller frame in the standalone copy handoff

At `335d7d269`, the controller gives the service its own local stack, disjoint
from the ring, caller frame and argument objects. MTDC holds the caller's
frame capability. Each call transfers its declared scalar arguments and
local data grants. The service can spill capabilities only on its stack.
The controller clears unused registers and calls through `c1`, replacing the
service sentry with a local, sealed continuation. On normal return it
recovers its frame from MTDC and reloads the cleanup bound from there.
The [activation observer](../../../tools/composer/README.md#private-frame-activation)
checks a full stack clear before and after each of the three calls.

[Isolated copy-service Sail replay](../retained-evidence/m71a-isolated-copy-20261212/manifest.json),
SHA256 `187b5e23900257a67df2634d653243a4a7d1653cc5d279fe91dedf9cc8297fd7`.
Capture and replay at both placements returned HTIF 0 and matched on every
normalized instruction and effect. At each placement 6,753 service instructions
retired. The controller cleared 24,576 bytes across the six stack passes.
Three lower-placement controls replace the first service instruction. A
capability load and a store to the caller's HTIF slot through the service
stack both raised a bounds violation. Reading MTDC raised a system-register
permission violation. All three trapped before the attempted effect, returned
HTIF 156 and left expected digests unset.

### Terminal copy-service cleanup

At `8ff35275e`, the standalone caller clears the service stack on a synchronous
service fault. The handler clears all merged registers, recovers the private
frame from MTDC, invalidates MEPCC and reloads the stack grant from the frame.
It clears every stack word and tag, regardless of the incoming stack pointer.
On both success and fault the caller keeps only the status and HTIF grant
after clearing MTDC, every private frame slot and its frame register.

[Terminal copy-service cleanup on Sail](../retained-evidence/m71a-copy-cleanup-20261213/manifest.json),
SHA256 `64980a4d2df1fb4c23862839d22381f99f304f95442db995b6cf135944eb7d3b`.
Both placements replayed successfully with the original service, returning
HTIF 0. At each of the three public call sites in turn, a
[control](../../../tools/vos/copy_activation.py#fault_control) spills the tagged
backward sentry, discards the stack pointer and attempts to read MTDC.
At both placements the read trapped without returning a value. The handler
executed 2,080 instructions from trap entry through the HTIF store, clearing
the 4,096-byte stack and 128-byte frame before reporting HTIF 156. The boot
observer refused to refresh expected digests. Each repeat matched the first
run on every normalized instruction and effect.

The retained compiler stream from `fbe1e9f23` and simulator from `a33576f3`
establish a development result. The simulator receipt matches that archived model. The
Sail, configuration and emulator sources agreed at the campaign revision,
while other inputs including SoftFloat and build files differed. The report
lists the differences. The handler terminates without reuse or restart.
The measured [kernel switcher](purecap-abi.md#4-calls-and-returns), descriptor
and phase checks, timer and nested aborts, cleanup of all affected objects
before reuse, current producer qualification and authenticated roster
execution remain open. Admission must cover every executable word including
padding.

### Protected copy calls

M7.1a-vi uses the [fixed-package observer](#fixed-package-image-observation)
and its focused simulator for a single client, one protected frame and the
unchanged copy service. At each of the two M7.1a-v placements, give the client
its own nonprivileged executable extent, local stack and only the declared
arguments and sealed kernel imports. Keep device reporting and service
exports private to the kernel. Specialize the [scalar protocol](purecap-abi.md#4-calls-and-returns)
to initialization, submit and take. Each stub selects its own edge and
checks the context, depth, phase, continuation and stack before push.
Validate the active frame before restoring any caller field.

Capture and replay both layouts on Sail. Check the complete register transfers
including local return links, service effects and result, protected phase
sequence, zeroed stack and popped frame, and the final RAM tags. Require the
same service artifact at both bases. Vary the incoming selector, inject an
unauthorized context and exhausted depth, enter without a link, substitute
the caller stack and corrupt the running phase before return. Require the
declared kernel failure before the prohibited transfer or restore, terminal
cleanup and refusal to refresh the failing cases. Keep synchronous faults
distinct from integrity refusals.

For M7.1d-ii-e, reconstruct the three packages from the retained lowering
and compare the entire physical image, executable words and initializers at
both placements. Recheck each control from its original raw trace. Export
the actual client import slots and their sealed kernel targets separately
from the kernel's service grants. Check the return rights and stack bounds
of the normal runs against the complete service bytes. Exercise substitutions
of the imports, protected state, executable words and cleanup, including
changes below an outer digest check. Bind the report to the retained evidence
and recheck it on publication.

This bounded fixture supplies its own reset wiring. M7.1a-ii still requires
the authenticated firmware and kernel table, installed resource bounds and
roster replay. General signatures, nested activations, timer cuts and restart
keep the full [target acceptance](purecap-abi.md#4-calls-and-returns).

## 7. Exit codes

`0` is a composition or run that met every check. `1` is a refusal this contract names.
`2` is an input the harness cannot read (a roster, recipe, member source or boot record
that is missing, not UTF-8 or malformed), an output it cannot write, or an emulator it
cannot find or start. `boot roster` answers `0` whenever the roster reads and states the
members that block acceptance on its verdict line.

`boot roster` answers on either lane. `compose` and `run` run in the guest, and `run.py`
re-launches them there from the host, so the record `compose` writes under the lane's guest
output and the emulator `run` boots it on are in one place.

## 8. The fixture recipe

[The fixture recipe](../../../tools/boot/fixture-recipe.json) composes three assembly units
against [a fixture roster](../../../tools/boot/fixture-roster.json): a firmware stand-in
that prints through HTIF and enters the next member, a kernel stand-in that takes one trap
and enters the last, and a service stand-in that ends the run. They carry the store-side
root in `c8`, which is their own convention and not the scalar handoff. They exercise
composition, placement, imports, the event log, both console channels and the expected
digests on the golden emulator; they are not roster members and establish nothing about
any real member's behaviour.

## 9. What stays open

The complete roster still needs installed executable products, capability wiring
and a signed boot through the real kernel and services. Version 2 recipes bind
reference admission metadata. The installed image needs [production derivations
and generation acceptance](production-admission.md#first-executable-case-and-acceptance).
The accepted image supplies the final boot digests and the timing observation
against [S4's projected budget](../completion-log.md#s4-measure-sail-emulator-throughput-against-the-m2-gate),
and must reproduce its digests on rerun. M7.2 and M7.3 need installed-workload
captures from that image. R2 owns the RVFI trap convention, and R3 consumes the
accepted image and its console and event digests under section 6.

The source-matched golden emulator reproduced the three-member fixture's recorded
digests with HTIF exit 0. In the separate signed-chain `entropy-halt` case, the
ROM recorded the entropy refusal and stopped before the runtime or main die ran.
[Current-model entropy refusal and boot fixture replay](../retained-evidence/m71a-current-model-entropy-20261204/manifest.json), SHA256 `adfe85382f355d769242796b5ff59d32b3daa91d7d90390fa5068051de033c12`.

The same emulator passed `cold-boot` and `recovery-latched` through the signed
kernel-entry fixture. Both releases used a 30% CPU quota and the 160 ms watchdog
clock period, with one accepted pet and three skips each. The main die reused the
checked cold-boot capture for the `kernel-digest-mismatch` control and refused
the changed payload with exit 76. These receipts cover the staged fixture chain.
[Current-model signed-chain replays](../retained-evidence/m71a-current-model-signed-chain-20261204/manifest.json), SHA256 `e7cc76ba26c5c7cf994d9a2c0a4c542213535b61ec84c863aea67cde665f05d3`.
