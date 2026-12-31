# Offline package and typed graph composer

## Memory island declarations

Run `python tools/run.py composer island-binding INPUT --standalone` to check a
[composition memory map](../../interfaces/island-binding.schema.json) and write a
complete DTS to standard output. Omit `--standalone` to emit the
`memory-island-binding` node for insertion at the DT root.

Each bank binds to one island and one macro and declares its physical byte
ranges. The macro declares its tier and memory class. The tree carries these
identities and ranges in name and address order. The macro and tier owners
follow from their banks, and a high-assurance island must own every bank in each
macro it uses. Multiple mid- or low-sensitivity islands may share a macro at
bank granularity. Optional domain extents check that each touched eight-byte
granule lies entirely inside the domain's declared island and belongs to one
domain. Domain extents leave the tree's memory island node byte-identical.
[Memory isolation and placement](../../docs/spec.md#r-15-228)

Physical assignments await the design-space exploration. The model devicetree
emitter and the future static memory plan still need to consume the same
declaration. At that join, apply the SoC map checker pattern to compare the
validator's accepted declaration, the model's binding and the emitted node
through the [generated artifact checker](../vos/checks/generated.py). Run
`test --only test_island_binding` for the schema, projection and refusal controls.

## Fixed native packages

The [fixed-package contract](../../docs/implementation/contracts/fixed-packages.md)
separates package construction from generation composition. Build a package once;
the host composer copies its stored code and initializer bytes unchanged into
each successor image. A common base translation preserves the package's internal
region geometry. Changing one package does not invoke its neighbors' producers.

```text
python tools/run.py composer package-store out/package-request.json
python tools/run.py composer compose-fixed out/layout.json --output out/generation.elf
```

Both commands accept `--store out/native-packages`, their default content-addressed
store. Store and image outputs stay under `out/`. The first command reads the
[fixed artifact schema](fixed-package.schema.json): a `manifest` and an `objects`
array whose entries bind checkout-relative transport paths to exact byte lengths
and SHA-256 hashes. The manifest binds the package identity, source closure,
contract, target/specification/model/descriptor/profile/decoder/dictionary context,
relative region geometry, entry and exports, and proof objects. The artifact root
hashes the canonical manifest, including actual output object hashes; moving a
transport file preserves that root. The store rehashes existing objects before
reuse and refuses missing or corrupt content.

An existing one-package producer ELF can be checked before its objects enter
the store:

```text
python tools/run.py composer package-store out/package-request.json --producer-image out/package.elf --producer-base 0x80000000
```

The image and base options are required together. Import checks complete physical
load bytes and permissions, the entry, and every declared export's defined ELF
symbol and actual loaded section. Producer section names may differ from the
package's composed section names. Export names must match the ELF symbols byte
for byte, including underscores in C ABI names such as `vos_copy_submit`. The
returned `producer_image` binds exact image bytes and base. The artifact identity
is independent of transport paths.
Exact request, transport and image snapshots are rechecked after acquiring the
store lock and immediately before publishing a new artifact root or returning a
retained hit. Refusal leaves existing store bytes intact; unreferenced new objects
may remain when drift is discovered after object publication. Import does not
run a producer, validate proof objects, prove arbitrary position independence or
qualify the compiler. The package's real correspondence and admission checks
remain required.

The [composition recipe schema](fixed-composition.schema.json) takes
`schema_version: 1`, the selected artifact `context`, `packages` containing
`artifact` roots and `base` addresses, a physical `memory` map, and an `entry`
artifact root. Each memory region declares its base, size, memory class and
writable/executable permissions. Composition checks context agreement, alignment,
address bounds, nonoverlapping package spans and compatible memory placement.
The emitted ELF's complete loadable contents, physical addresses and permissions
are checked against the artifacts before atomic publication. Its entry must equal
the placed entry of the recipe's selected artifact; another package's valid entry
is refused. The transport request and composition recipe run no package scripts.

[The admission coordinator](../vos/package_admission.py) separately supports
package-local proof reuse. Its prior checked set must authenticate to the trusted
current generation's root; requests cannot choose their own checking policy.
Exact artifact and proof-context matches skip only package-local checks. Fresh
concrete TAL, modular linkage and generation checks still run for every image.
Only a completely checked candidate can supply a successor checked-set root to
the authenticated generation transaction. The host commands report
`production_admission: false`: actual TAL/CIC consumers, the native transaction
join and resident qualification retain their existing implementation owners.

Focused controls are `test --only test_package_artifacts`,
`test --only test_package_admission`, and `test --only test_fixed_composition`.
They include two layouts from one assembled fixture, a two-package update across
simulated reboot, selection of either package's entry, peer-entry substitution
without replacing an existing image, stale-context invalidation and
corrupt-state/image refusals.

`composer check-fixed out/layout.json --image out/generation.elf` checks an
existing image against the same recipe, store, complete load bytes, placement,
permissions and selected entry. It accepts `--store` with the same default and
returns the exact recipe, image and package identities without rebuilding or
writing. The boot observer can consume this checked image while actual compiler,
roster and admission qualification retain their existing owners. Substituted
images and changes during validation refuse. These controls run in
`test --only test_fixed_composition`.

If one package exports `tohost`, its export must cover an aligned eight-byte
writable initializer window. Composition emits the ELF symbol at that address;
checking verifies the actual symbol, and both commands report `tohost`. Ambiguous
exports or symbol substitutions refuse. A host image without the export reports
`null`; the golden-emulator observer requires the export before execution.

## Typed graph reference

`python tools/run.py composer compose INPUT --output out/graph.json` executes the
descriptor-only filter in [HandlerGraph.v](../../proofs/HandlerGraph.v). It emits
the finite graph in declaration order and reports how many declared edges it
filtered. Filtering a malformed edge follows `spec_compose`; it does not admit a
generation. Package-supplied scripts are absent from the input and never execute.
An install or uninstall recomposes the entire successor roster.

Schema 1 takes exactly `schema_version: 1`, `descriptors`, `roster`, `type_count`,
`intent_count`, `world_count`, `inventory`, `verified_parsers`, and
`ring_depth_ceiling`. Each descriptor has `package_id`, `desc_manifest`, and
`desc_edges`. Every edge has the ten natural-number fields of `HandlerGraph.Edge`,
using their `edge_` names. `roster` is an ordered list of unique descriptor indices;
`inventory` and `verified_parsers` are sets encoded as unique natural-number arrays.
The parser refuses unknown fields, negative numbers, booleans where naturals are
required, duplicate keys and duplicate package names. The descriptor schema is the
projection read by `spec_compose`; node admission and media-template binding are
separate obligations.

The graph contains `schema_version`, `descriptors_sha256`, `package_ids`, and
`graph`, whose fields are `graph_nodes` and `graph_edges`. Canonical bytes are UTF-8
JSON with sorted object keys, compact separators, literal Unicode and one final
LF. The descriptor digest uses the same encoding over the parsed document, with
the two finite sets sorted. The graph digest is SHA-256 over its exact bytes.
`validate_graph` regenerates and compares the graph and can require an exact,
ordered package-ID roster. Boot binding must also retain the descriptor source
identity and producer identity. A caller-supplied digest alone is insufficient.

`composer fixture --output out/composer-input.json` generates the reference's
synthetic descriptor projection. `composer compare` compares Python predicates
with a limited, fail-closed reader of the source's predicates and witness values.
`composer prove` compiles generated equalities between the executable results and
the actual Gallina reference, covering accepted output, every spoiled-edge and
dropped-conjunct case, and successor roster prefixes. It uses the locked Rocq
switch in the checkout's native guest lane, then kernel-checks the comparison;
logs remain under that lane's log directory. This finite comparison is not a
universal implementation proof. `test --only test_composer --slow` includes it in
a provisioned guest; ordinary host tests exercise the source comparison.

Real package descriptors, authenticated parser evidence, the real image roster,
generation admission and signatures remain joins. Input parser flags declare the
reference's predicates. The reference filter alone establishes no parser
proof, selection policy or runtime binding.

### Review and compare routes

Use the [review policy](../../docs/implementation/contracts/service-authoring.md#reviewing-typed-routes)
after filtering. Inspect the checked package composition on either host.

```console
python tools/run.py composer routes tools/composer/m8a-composition.json --production
python tools/run.py composer routes out/next.json --previous out/current.json --graph out/next-graph.json
python tools/run.py composer routes out/next.json --resolve 0 convert-to 1 0 16 1 --json
```

By default the inputs are descriptor documents. With `--production`, both
inputs are complete composition sources. The last example requests input
type 0, conversion to type 1 in world 0 with resource limit 16 and authority
bound 1. These are the graph model's numeric bounds. Actual capabilities
also require a session and permission checks. An absent or over-budget
route fails. A comparison reports changes in alternatives and selected
handlers. Use `--graph` to check the current graph bytes before display.
Review reports the graph digest. It cannot authenticate a signature.

For a single read-only conversion, replace `--json` with `--member-version 9`
to emit a C initializer for the [member view](../../components/router/README.md#read-one-member)
at package version 9. The host fixture supplies the version explicitly.
The installed loader must derive it from authenticated package metadata.
The [native test](../tests/test_router_c.py#_member_route) passes the
generated initializer to the C compiler and reads both members through it.

Declare `route_defaults` as an optional array in the descriptor document
or in the composition's `graph` context. The diagnostic for an unresolved
choice lists every candidate and its ID. Choose one ID for each competing
group. Each ID is the SHA-256 of the canonical key and handler record
constructed by [the composer](../vos/composer.py#Handler.identity).
It covers every edge field with owner and target named by package ID.
Changing a bound invalidates that choice. Both the descriptor digest and
the emitted graph bind the sorted choices. Empty choices leave the existing
encoding unchanged. Only review and production apply this policy to graphs
without choices. The descriptor-only reference still supports its ordered
filtering experiments.

## Production composition checkpoint

The [production input schema](composition.schema.json) and
[M8a input](m8a-composition.json) implement the first checkpoint of
[M7.1d's production composition contract](../../docs/implementation/contracts/boot-roster.md#production-composition-input-and-projections).
The real roster table owns membership, ranks and executable status. The input
maps each roster member to its package identity, existing source references and
producer manifest, and declares separate startup dependencies, supervisor
authority edges, typed handler descriptors and image imports. Sources and
producer manifests bind exact checkout-relative paths and SHA-256 digests.
The checked schema rejects additional fields, repeated JSON keys and floating
substitutes for the schema version or integer fields, including nested arrays.
Unresolved target slots remain null. The production graph boundary refuses a
malformed declared edge instead of silently dropping it through the fixture filter.

`python tools/run.py composer project tools/composer/m8a-composition.json --output tools/composer/generated`
generates the immutable typed C supervisor manifest and four JSON projections:
the manifest, typed graph input, recipe members and admission request skeleton.
Each projection binds the same input bytes, roster, configuration and projection
producer sources. The C manifest binds that identity in its generated comment;
the JSON manifest carries its full source bindings. Numeric policy fields have
the existing C manifest's meanings and capacity bounds. The bounded supervisor
host implementation revalidates and compiles this generated manifest. The
[generated-manifest target and joined scalar consumer](../../components/supervisor/README.md#generated-manifest-target)
also prepare and validate these projections. Ordinary scalar comparison mode
retains its handwritten manifest. Qualified-compiler target execution,
authenticated handoff and full-roster admission remain open.

`composer project` preflights every projection destination before creating or
writing outputs. Resolved leaves must remain inside the selected output directory,
and no output may alias another output or a consumed composition input, roster,
configuration, projection producer, or declared member, producer, descriptor or
derivation source. The checks include hardlinked files. A forbidden later output
preserves the earlier projection files and all consumed bytes; this host preflight
does not establish an atomic filesystem snapshot. Normal regeneration remains
supported under `out/` and the documented checked-in projection directory.
The focused `test --only test_composition_publication` covers permitted regeneration,
input and transitive source collisions, file aliases and named CLI refusals;
the Linux lane also exercises real escaped leaf symlinks.

The input digest names the exact byte snapshot parsed and validated for those
projections, including its JSON formatting. A valid substitution between parsing
and binding receives a `stale source binding` refusal, rather than binding one
composition's manifest or relations to another composition's bytes. Build-record
generation and validation use the same checked snapshot for their projections
and final input binding, and refuse subsequent drift. Declared member, producer,
descriptor and derivation sources are also rechecked before projection or build
bindings publish. Projection binding follows descriptor expansion, so a source
substitution during that work cannot retain an earlier source identity.

Roster membership, ranks and executable status use one exact contract-byte
snapshot throughout validation, projections and build records. Publication
rechecks that snapshot's digest rather than hashing a new roster read. A rank or
status substitution after validation receives a `stale source binding` refusal;
unchanged roster semantics with different formatting remain accepted and bind
their own exact bytes.

`python tools/run.py composer check-project` regenerates and compares every
checked-in projection byte. A changed member, source, producer, relation,
placement or derivation reference invalidates the projections. The focused
`test --only test_composition` independently expects the six main-die members,
the `crypto-core`, `storage`, `copy-service` startup order and storage's
crypto-core dependency. It also exercises missing and duplicate members,
swapped package identities, conflicting order, invalid extents, stale bindings
and substituted derivation references. Fixture descriptor and recipe schemas
remain unchanged.

The M8a input leaves target producers, placements, entry products, admission
tiers and derivation sources unresolved where the products are absent. Its
source list identifies existing statements and the supervisor's comparison
manifest. The two existing offline reference tools have source-bound producer
identities and are excluded from admission certificates. Missing descriptors
yield a null graph document. Present descriptors are checked
even if another member is unresolved. Each descriptor is parsed from the exact
byte snapshot checked against its source digest; a substitution after an earlier
binding read receives a `stale source binding` refusal. A declared graph context
checks every present edge against its owner's manifest, the full roster indices and the
declared type, intent, world, format, parser and ring limits before withholding
an incomplete graph. Absent graph choices remain unresolved. Once complete,
their document uses the existing composer schema; every descriptor source must
name its own package.

### Source-owned package inventories

[The package inventory schema](package.schema.json) describes existing component
sources and named interface owners separately from `HandlerGraph.Descriptor`.
The [production input](m8a-composition.json) names every real roster member's
[source-owned inventory](packages/); those files own the component and interface
source lists, except the composer and admission `sources` fields, which derive from
the entry points and non-Python inputs in
[source_bindings.py](../vos/source_bindings.py).
[The shared dependency reader](../vos/python_dependencies.py) follows local Python
imports transitively, including package initializers and function-local imports,
without executing inspected sources. Every selected checkout supplies its own
closure; adding an import changes the next identity without updating a helper list.
The same declaration derives production-input source sets, projection producers
and admission receipt inventories, including the dependency reader and declaration
itself. Data inputs such as schemas and the generated instruction table remain
explicit. `run.py composer bind-sources` regenerates those package and production-input
fields; then `run.py composer project tools/composer/m8a-composition.json --output
tools/composer/generated` regenerates the projections. K-88 checks the derived
fields while preserving authored interfaces, handlers and composition choices.
The inventory writer checks every resolved destination before publishing, refusing
escapes, aliases and malformed inputs without replacing earlier outputs. Each file
is published atomically; the output set is not a filesystem transaction.
Their source digests identify the actual checkout bytes. The storage and
crypto-core inventories bind their bounded `components/storage/` C compartment sources and
Gallina statements without borrowing the boot verifier's C.
None of these inventories carries a target product, producer qualification,
refinement, derivation or admission verdict.

Each inventory has a closed versioned shape, its roster package identity, source
bindings, uniquely named interface bindings and a `handler_graph` slot. The RoT
firmware runs on the independent RoT composition. The composer and admission
checker run offline. Their source-bound descriptors declare zero manifest
budget and zero edges for main-die handler routing. They retain their package
identities and indices in the graph's roster. Production checks refuse edges
owned by or routed to these non-image members, including while other descriptors
or the graph context remain unresolved. [Roster contract](../../docs/implementation/contracts/boot-roster.md#2-the-roster)

The main-die M-mode firmware also declares zero handler budget and zero edges.
Its boot entry authenticates and places the kernel, then transfers to the kernel
sentry. R-05-091 places that bootstrap stage outside the admitted set. The
composer refuses handler edges owned by or routed to M-mode firmware and
refuses targets outside the roster, even before the graph context is known.
[Main-die handoff](../../docs/implementation/contracts/boot-roster.md#3-entry-and-handoff) · [Boot substrate requirement](../../docs/spec.md#r-05-091)

The scalar M8a roster has no object-intent handlers or format translators.
The kernel and supervisor use lifecycle slots for partition control. The
storage interfaces separate calls to the crypto core from block-device I/O.
The copy service uses its dedicated ring. These interfaces supply lifecycle
and service operations without object-intent registration. Each inventory
declares zero handler budget and zero edges. The composition supplies a closed
graph context with no intents, content types, parser entries or handler rings.
The graph contains every roster identity in declaration order. Separate
composition relations supply the installed service authorities and ring limits.
[Lifecycle context slots](../../docs/implementation/contracts/supervisor-context.md) ·
[Storage and crypto](../../components/storage/README.md#storage-calls-to-the-crypto-core) ·
[Copy service boundary](../../components/copy-service/README.md#executable-boundary)

[Route review](#review-and-compare-routes) therefore returns an empty set.
A null slot in another composition remains unresolved even when every
inventory and the graph context are present. A resolved slot supplies
`desc_manifest` and `desc_edges`, checked against the owner, roster and twelve
conjuncts. Direct reference descriptors retain their comparison format.

`graph-input.json` projects the normalized package inventories beside their
descriptor source bindings, preserving package identity while withholding an
incomplete numeric graph. Every projection's common binding includes the inventory
sources and interface owners. Construction and publication recheck those exact
declared digests, and projection/build-record output preflights protect their files
against path aliases and hardlinks. A changed component or interface owner refuses
until its inventory is deliberately rebound and all projections are regenerated.
The focused `test --only test_composition_packages` covers the real identities,
the scalar graph, unresolved slots, wrapped/direct descriptor agreement, stale
transitive sources and publication refusals. It independently checks each roster
member's source and interface owners and refuses source drift in every
inventory. Target products, graph placement in the signed image and admission
remain joins for M7.1d.

### Retained boot-producer adapter

`python tools/run.py composer bind-staged-boot-chain tools/composer/m8a-composition.json --output out/composer/historical-input.json`
inspects the actual tracked boot-chain and signature manifests with their existing
historical validator. It checks staged assembly and image bytes, current source
and include-directory identities, recorded signature verdicts and the shared
compiler/configuration freeze. It binds those manifests, products, sources and
inspection helpers into a candidate using the existing composition schema.
`composer project out/composer/historical-input.json --output out/composer/historical-projections`
then emits the ordinary source-bound projections from that candidate.

Only `rot-firmware` and `mmode-firmware` acquire the explicitly named
`historical-boot-chain` producer, with their normal staged units bound into each
member's source inputs. The command reports the staged manifest's compiler
provenance status and sets `final_target_acceptance: false`. The candidate
preserves the declared scalar handler graph, the roster's partial status and
the unresolved placement, derivation and storage slots. The separate storage
crypto compartment and final target capture require their own products.
Original source and staging records remain unchanged. Missing, stale or
cross-manifest substituted identities, publication-time drift and input/output
aliases refuse before the candidate replaces a useful prior output. The
focused `test --only test_composition_staged` consumes the actual checked-in
population for its positive and refusal cases; it supplies host composition
evidence, with final compiler, image and admission joins still open.

`composer export-staged-boot-products out/composer/historical-input.json --output out/composer/boot-products.json`
replays that candidate against the actual retained population and exports its
normal stages by member and symbolic artifact slot. The RoT slot has separate
`rom` and `runtime` units; the M-mode slot has `mmode`. This stage-aware catalog
does not represent the two RoT stages as one final runtime artifact.

`composer check-staged-boot-product out/composer/historical-input.json --products out/composer/boot-products.json --slot mmode-firmware-artifact --unit mmode --artifact firmware/chain/target/mmode.s`
replays the catalog and producer inspection, then binds the consumer's file to
the selected unit's actual bytes. A separately named file with those same bytes
is supported. A catalog substitution, wrong slot/unit, changed file or stale
source refuses. Export also preserves an earlier catalog on an input/output alias
or inspection refusal. The focused `test --only test_composition_products` runs
the actual retained M-mode product through selection and ordinary production
projections, with wrong-stage and substituted-file controls. Both acceptance
fields remain false; unresolved runtime slots still prevent a build record.

### Complete retained M-mode bytes

After the historical candidate and product catalog above are published, run:

```console
python tools/run.py composer export-staged-mmode out/composer/historical-input.json --products out/composer/boot-products.json --output out/composer/mmode-bytes.json
```

The [complete-stage contract](../../docs/implementation/contracts/production-admission.md#complete-retained-m-mode-export-checkpoint)
exports the actual normal M-mode entry and complete compiled body, embedded root,
initializer, zero gap and slot tag. Joining the exported raw regions exactly
reproduces the retained signed payload. The report separately inventories the
external stack and records the main-die harness's actual writable/executable
window as `unresolved-rwx-window`. It supplies real source-bound bytes for the
first-member prerequisite while leaving R-13-003's installed-object mapping,
qualified compiler, tier, TAL derivation and correspondence checks open.

The command replays the inspected catalog and refuses substitutions, different
reconstructed bytes or loaded permissions, binding drift and output/input aliases.
Publication is atomic for the one report and preserves an earlier report on
refusal. The focused `test --only test_composition_mmode` exercises the exact
retained stage, text/gap/initializer/tag/truncation controls, actual harness
permissions, stale sources/catalog, publication-time helper drift and hardlinks.
Neither export nor fixture mutation checks supplies target or production-admission
acceptance.

### Retained copy-service development bytes

`python tools/run.py composer export-staged-copy ARCHIVE` reads the native Q25bb
archive directory containing `prepared/`, `standalone-1/` and `standalone-2/`.
It binds the prepared outputs, compiler stream, generated adapters and both
retained ELF replicas to the
[standalone assembly evidence](../../docs/implementation/retained-evidence/holdfast-q25bb-standalone-assembly-20261125/manifest.json),
SHA256 `566158ee04d4b70fbd5a54928357a98d1f0945c16da5ffa1f3ba94b5b294d34b`.
The [retained runtime receipt](../../docs/implementation/retained-evidence/holdfast-q25bb-standalone-runtime-20261125/report.json.archive.gz)
records the native location of the replicas.

The command assembles the complete compiler stream and adapters at the recorded
comparison base with the caller and harness omitted. It requires the complete
resulting RX bytes and named copy-service symbols to match the retained member
extents, confirms the absence of an initializer in this standalone population,
and rechecks the inputs before returning canonical JSON on standard output.
The export includes the code bytes, relative member extents and public ABI
offsets. Use the same archive to publish or check the raw code object for a
future package transport request.

```text
python tools/run.py composer export-staged-copy ARCHIVE --code-object out/copy-service.bin
python tools/run.py composer export-staged-copy ARCHIVE --check-code-object out/copy-service.bin
```

Both commands report the same path, byte count and digest alongside the retained
entry offsets. Publication checks the staged output and rechecks every consumed
input before replacement. Read-only replay checks the complete bytes against the
authenticated archive. An output alias, changed archive input or substituted
code object refuses. The raw object carries no initializer or installed entry.
A qualified producer, installed activation and capability wiring, final image,
correspondence and production admission remain open.

Pass repeatable `--check-placement BASE` options to replay the exact retained
streams at explicit candidate code bases. Each base must differ from the
comparison base, align to a 32-bit instruction boundary, and fit the entire RX
extent within the fixed-package physical address limit. The report includes
`checked_code_bases` after the complete RX bytes, empty data and all assembler
symbol offsets agree at each named base. This establishes byte preservation at
those bases. The eventual package still needs its installed region and
activation contract, initial capability wiring and final image checks.

Given a development fixed-package image containing the retained copy-service
code, pass `--check-composed RECIPE STORE ELF` to bind it to the standalone
export. For a translated placement, also pass the member's exact code address
to `--check-placement`. This read-only check replays the complete recipe,
stored objects, and actual ELF load map. It requires one named `copy-service`
package whose sole load region contains the complete retained RX bytes. All
declared exports must equal the retained public ABI at the translated addresses,
and the package entry must select one of those exports. The report binds the
recipe, ELF, artifact, code extent, absolute ABI addresses and declared entry.
Runtime activation, capability wiring, qualified compiler provenance and
production admission remain open.

Add `--configuration CONFIG` to this composed-image check to validate every
placed package against the target's MainMemory classes and permissions. The
report binds the exact configuration bytes and identifies the copy service's
verified code memory class and package reservation. Configuration changes during
the check refuse. The reservation reports the package's base and size. The class
applies to its loaded RX extent.

The same check reports `static_storage` for the entire checked image. It totals
loaded code, read-only data and initializer bytes by memory class, and records
each package's artifact and reserved span. Loaded totals exclude reservation
gaps. Run-time peak storage and per-case cycles require separate observations.

`holdfast-pin readiness` independently binds the active Q25bb comparison to the
[retained fixed-placement join](../../docs/implementation/retained-evidence/holdfast-q25bb-pin-74753bf-20261130/manifest.json).
It checks the historical manifest and member digests, the candidate ELF identity,
contiguous service extent, RX digest and public ABI offsets against the retained
target envelope and operation entry PCs. This is a join of retained records,
not a fresh ELF or CAS replay, an authenticated installation, or a trial verdict.

### Qualified copy-service bytes

`composer export-qualified-copy PREPARED TARGET` takes the retained
`copy-package-input` and `copy-package-target` directories from the current
qualified activation run. The sealed compiler rebuilt the package with the
supervisor's physical-manifest reader in its source closure. Both fixed ELF
images and every normalized retirement and effect matched the previous
activation at the same placements.
[Copy activation with the physical manifest producer](../../docs/implementation/retained-evidence/m71a-manifest-copy-activation-20261204/manifest.json), SHA256 `83e23394eed0b3b9fd2a894d52eb7f93f934e8557dc3f54487e367c3b1420f9d`.

The [earlier qualification](../../docs/implementation/retained-evidence/m71a-qualified-copy-activation-20261204/manifest.json),
SHA256 `a5c3798cc9ce8574e675077013b9047e0893bee880cdb2a3b2553ab04ed504de`,
binds the two reference traces for this replay.

The exporter checks the exact source closure and adapter bytes, joins the compiler
provenance to the [Q39 qualification](../../docs/implementation/retained-evidence/q39/validator-repair-qualification-20261203/manifest.json),
then reassembles the complete target stream. The RX bytes, empty initializer,
instruction count and public ABI must agree with the lowering receipt. Both
recorded activation bases must preserve the code bytes and symbol offsets.

Use `--code-object PATH` to publish the verified bytes under `out/` or
`--check-code-object PATH` to verify them on replay. Use
`--check-composed RECIPE STORE ELF` to bind the copy load and its exports to a
fixed-package image at one of the two observed bases. Optional
`--configuration CONFIG` checks the actual memory classes as in the retained
development export. Source drift, mismatched evidence, or changed layout or
code refuse. This handoff supplies qualified producer bytes and concrete ABI
offsets. The final roster still needs authenticated activation, installed
authority, and the artifact-local admission evidence.

Use `--check-production SOURCE RECORD GRAPH ELF` to replay a production build
record and match the entire qualified code object at one observed placement in
the physical copy-service text load. The check binds the composition's `_start`
and all eight qualified ABI symbols to that load. The report records the image,
member artifact, loaded text extent and memory class. It identifies the qualified
code range separately within the member. Installed authority, target cycles, runtime
storage peaks and exact-image admission remain open.

### Qualified copy activation observations

Run `python tools/run.py composer inspect-copy-activation ELF TRACE` with the
matching fixed ELF and raw Sail replay log for either placement in the
[qualified activation](../../docs/implementation/retained-evidence/m71a-manifest-copy-activation-20261204/manifest.json),
SHA256 `83e23394eed0b3b9fd2a894d52eb7f93f934e8557dc3f54487e367c3b1420f9d`.
Use guest paths on Windows. The reader requires both original file digests.
It matches the service load to the retained target record, checks the caller's
initializer and exports the service bytes, physical load identities and public
entry addresses. The original source-record digest identifies the historical
producer. Rebuilding from current sources requires the separate
[qualified export](#qualified-copy-service-bytes).

The [observer](../vos/composition_copy_activation.py#observe) checks ordered
retirement against the executable loads, tagged grants written into the caller
frame and the stack and argument capabilities at each crossing. It checks the
forward sentry, backward link, return instruction and resumed address for
initialization, submit and take. The trace must show the expected result stores
and end with a successful HTIF write and emulator verdict. The register inventory
covers observed writes. It supplies no census of unobserved machine state.

Add `--require-contained-code` to refuse any executable grant extending past
the corresponding loaded text. Both retained placements fail this check.
The service sentries and caller links cover bytes beyond their respective
loads. The observer reports the uncovered lengths separately and assumes
nothing about those bytes. The shared stack exposes the caller's `tohost`
grant. At the take entry, `c17` still holds submit's tagged signal pointer
in both replays. Neither placement establishes isolated installed authority,
authenticated activation or production admission.

### Private-frame activation

The [development controller](../vos/copy_activation.py#controller) builds a
separate caller around the historical service body and a breakpoint guard.
The [observer](../vos/composition_copy_activation.py#observe_isolated) takes the
physical ELF loads, public offsets, original service body, generation and
Sail trace. It reconstructs the executable and initializer loads and checks
the controller path, MTDC binding, private capability slots, all merged
registers at each transfer, sentry replacement, normal return and result
stores. It checks service reads and writes against the active argument and
stack extents and requires each stack word to be cleared with a zero tag
before and after each call.

Pass the selected entry as `fault` to check a
[terminal service fault](../../docs/implementation/contracts/boot-roster.md#terminal-copy-service-cleanup)
against the original service body. The observer reconstructs the changed
load and checks the tagged return spill, stack pointer loss, trap and every
handler instruction and effect through the failed HTIF store. The default
successful path also checks private frame destruction. Only the older
[private-frame replay](../../docs/implementation/contracts/boot-roster.md#private-caller-frame-in-the-standalone-copy-handoff)
uses `archived=True`. That caller lacks the cleanup handler and cannot supply
fault evidence.

`python tools/run.py test --only test_composition_copy_activation` rechecks
the retained lower-placement images and traces offline against the historical
target record. Refusal controls include a surviving frame register, a global
return link, a private slot read, a stale argument grant, a missing scrub,
a surviving tag, a changed trap and a false success. The retained cleanup
driver exercises every selected call at both placements with the original
compiler stream and simulator.

### Current copy handoff

Run `python tools/run.py composer export-copy-handoff --ccomp PATH --output out/copy-handoff`
with the qualified Q39 compiler's guest path and a fresh output directory.
The [exporter](../vos/composition_copy_handoff.py#export) prepares and lowers
the current standalone copy source closure. It checks the compiler, lock,
receipts, preprocessor and headers before lowering and again before publishing
the report. The complete compiler and adapter stream, executable bytes, empty
service initializer and public ABI offsets must match the qualified product.
The new record retains its own source and preprocessing identities.

The output contains `package.s`, `lower.elf`, `upper.elf` and `handoff.json`.
Use only a directory with the final report. A failed run can leave intermediate
files. The report records the complete service instruction sequence by opcode,
including the breakpoint guard, and both layouts' physical loads, public entry
addresses, private frames and expected grants. This inventory comes from the
assembler. The independent TAL decoder and derivation remain open.

The rebuilt images match the [terminal cleanup campaign](../../docs/implementation/contracts/boot-roster.md#terminal-copy-service-cleanup)
at both placements on normal completion and with a fault at each selected entry.
The lower placement's original success and initialization-fault traces support
raw replay. The reader checks transfers against the reconstructed loads,
replays every RAM read against the initializer and preceding stores, and
requires no live RAM tag after cleanup. The other cases have image digest
comparisons only in that export. The recorded execution used the historical
Sail model.

[Fresh copy lowering and retained caller replay](../../docs/implementation/retained-evidence/m71a-copy-handoff-20261220/manifest.json), SHA256 `7e1c2e41bf09a38c621589fd1dd6847e62c407561b1410f516e658dba09b4ee9`.

To run the complete fixed fixture on current Sail, first require the
retained lowering's entire source closure. A changed Python helper also
blocks a fresh run. Refresh the qualified lowering and its retained binding
before rerunning on changed inputs. Use a fresh absolute directory in the
native lane for `BUILD` and the same toolchain environment
for both commands. The [focused simulator](../README.md#one-entry-point-and-the-commands-under-it)
checks its native inputs again before and after execution.

```console
python tools/run.py model simulator --out BUILD
python tools/run.py boot replay-copy --build BUILD --out out/copy-replay
```

The [runner](../vos/copy_replay.py#run) checks the retained lowering against
the current source digests, recovers the service from the retained ELF and
reconstructs each layout from fixed objects. The caller, initializer, exports
and complete image must match their handoff identities. The service artifact
stays fixed across placements for each case. Its proof slots explicitly lack
derivations. Capture and replay compare every normalized effect and replay
the data bytes and tags through cleanup. A terminal fault must refuse refresh.
Only use a fresh output directory and require the final `report.json`.
The [current executions](../../docs/implementation/completion-log.md#m71a-v-replay-the-qualified-copy-fixture-on-current-sail)
leave the installed switcher, authenticated wiring and roster admission open.

### Standalone copy installation

Use the [retained Sail replay](../../docs/implementation/retained-evidence/m71a-current-copy-replay-20261221/manifest.json),
SHA256 `d5df645d4b46e46fa01f1cdad76bb6fc5d5c2a6bc32b5f61e2f04c32ec88138e`,
to inspect the complete qualified service in its private caller. Omit both
options for a read-only summary.

```console
python tools/run.py composer export-copy-install --output out/copy-install.json
python tools/run.py composer export-copy-install --check out/copy-install.json
```

The [exporter](../vos/composition_copy_install.py#candidate) rebuilds the
fixed packages in a temporary store. It checks their roots, placement
recipes, full ELF identities and physical loads against the execution
record. The report carries all service code bytes including the breakpoint
guard, every public offset and address, the empty service initializer and
the original source and target records. The caller owns the writable
initializer, stack, frame and ring. Current preparation must reproduce
the original C, headers, declarations and generated adapters. The report
separates Python helper changes, [dependency changes](../vos/composition_copy_install.py#_python_changes)
and [model input changes](../vos/composition_copy_install.py#_model_changes).
For a changed Python environment, the exporter requires the exact reviewed
transition of both the manifest and lockfile and reports both sets of hashes.
The original lowering and simulator identities stay fixed. The reviewed
transition binds the Sail bundle, assembler table, device declaration and
schema, platform dispatch and both new UART sources together. The assembler changes
affect BF16 syntax and vector source locations. Every row used by the service
is unchanged. Reassembly still requires the same section contents, instruction
count and public entry offsets. Neither command runs the compiler or
emulator. Checking requires exact canonical bytes after reconstruction.

Both placements use the same service artifact. The observer checks the
bootstrap register clear, bounded activation and trap entries, private
frame slots and call grants. For each call it follows the live registers,
tagged spills and reloads, public effects and return link. It replays the
terminal controls at each entry, checking preceding successful calls and
the final trap and cleanup against the corresponding modified artifact.

The [stack calculation](../vos/copy_stack.py#inspect) re-encodes every
service word with its recorded assembler row. It follows both branch arms,
checks the compiled and adapter save and restore pairs and accumulates
nested stack displacement on direct calls to earlier routines. Each public
entry must fit the stack grant. Each returned call must stay within its
entry bound. The [return-rights analysis](../vos/copy_returns.py#analyze)
tracks the live link in a register or a frame slot and requires identical
contexts at control-flow joins. Both analyses must agree on every public
entry bound. Both normal traces must show tagged saves and matching reloads
without intervening accesses to protected cells. The static check assumes
intact saved pointers and links. General alias safety, termination and the
independent TAL decoder remain open.

The observations cover these standalone executions. The
[first admission case](../../docs/implementation/contracts/production-admission.md#first-executable-case-and-acceptance)
still needs the installed switcher and authenticated roster wiring, full
resource contract, actual proof objects and checker verdicts. The fixture
provides no whole-machine authority snapshot or production admission.

### Protected copy installation

To exercise the [protected calls](../../docs/implementation/contracts/boot-roster.md#protected-copy-calls)
with a current simulator and a qualified compiler, use a fresh output directory.

```text
python tools/run.py boot replay-copy --build BUILD --out out/protected-replay --switcher-ccomp PATH
```

This mode repeats the lowering and checks that the service bytes still match
the earlier qualification. It captures and replays a separate client, a
depth-one switcher and the same service at each placement, including seven
refusal paths. To reconstruct the
[retained executions](../../docs/implementation/completion-log.md#m71a-vi-exercise-protected-copy-calls-from-an-unprivileged-client)
offline, run

```text
python tools/run.py composer export-copy-install --switched --output out/protected.json
python tools/run.py composer export-copy-install --switched --check out/protected.json
```

The exporter checks every retired instruction against the corresponding
executable load, verifies package entry order and distinguishes the client's
sealed imports from the private service grants. It checks the protected
transfers and cleanup on each path and applies the same stack and return
analyses to the service. The [transfer observer](../vos/copy_switch_trace.py#observe)
also checks each client and switcher branch against the preceding register
values. It checks every load and store against the installed word, tagged
base, permitted object, extent and register transfer. A read of a different
slot fails even when both slots hold the same value. The
[RAM replay](../vos/composition_copy_handoff.py#_memory) independently
checks the bytes and tags against the last write. The report binds these
observations to the fixture.
Authenticated installation, nested switches, asynchronous preemption and
the complete roster remain open.

### Copy-service roster entry

Use the [protected copy handoff](#protected-copy-installation) to supply one
real member to the [placed assembly writer](#placement-and-build-bindings).
Start with the typed roster declaration, including its source-owned
copy-service inventory. Select `lower` or `upper` and a fresh directory.

```console
python tools/run.py composer export-copy-member tools/composer/m8a-composition.json --placement lower --output out/copy-member
python tools/run.py composer project out/copy-member/composition.json --output out/copy-projections
```

The [producer](../vos/composition_copy_member.py#export) reconstructs the
protected campaign and reads each instruction back through the assembler
rows. It emits `copy-service.s` with one assembler site per word. The
candidate `composition.json` selects this producer, binds its inputs and
reserves the member's text and an unused doubleword for the empty data
section. Use the assembly file for the reported artifact slot. The command
leaves other members' declarations intact. Complete their placements and
products, the manifest, graph and HTIF reservations before projecting for
the full writer. Use a directory only after the declaration publishes.

The [roster entry](../../docs/implementation/contracts/boot-roster.md#3-entry-and-handoff)
must name the first text byte. The retained service begins with private
code. The producer places a no-link jump to `vos_copy_init_generation`
immediately before the service, filling the rest of the additional bounds
granule with breakpoints. The original public addresses, compiler and
adapter bytes and trailing guard remain unchanged. Initialization requires
the kernel to supply the ring in `c10`, the generation in `x11`, an isolated
stack and a sealed continuation under the [scalar calling convention](../../docs/implementation/contracts/purecap-abi.md#4-calls-and-returns).
Only the kernel may import the new entry. The reported forward sentry
describes the required exact executable extent. The original protected
fixture entered the initializer directly.

The [entry probe](../vos/composition_copy_probe.py#run) exercises this
jump on the focused Sail simulator. Pass the directory that contains
`simulator-build.json` and `build/`. A shared build also takes
`--build-source PATH` naming its original checkout. The reader validates
the build there and independently checks the model inputs and profile
against the member checkout before and after execution.

```console
python tools/run.py composer probe-copy-member --build BUILD --output out/copy-probe
```

At both placements the depth-one switcher uses the member's exact
executable bounds and enters through the new sentry. The observer requires
one no-link jump with no register or memory effects and checks the
initializer, submit and take calls through restoration of the client.
A control redirects the jump into the leading breakpoint fill. It must
reach the switcher trap handler, scrub tagged memory and report failure
through HTIF. Each case runs twice with strict instruction checks and
matching normalized commit traces. The output includes the ELF and
compressed replay log per case. Read `report.json` after publication.
The probe uses a fixture switcher and client and carries no full-boot
or full-model verdict.

[Copy-service roster-entry probe](../../docs/implementation/retained-evidence/m71a-copy-roster-entry-20261224/manifest.json), SHA256 `b660f70e4b5c41841fe2c12e694ca5b8ce30e13a7a402e20070fc424c5781ba2`.

Use `check-build-record --installed-copy` with the resulting declaration,
projections, graph, build record and image. The
[reader](../vos/composition_copy_roster.py#inspect) extends
`--installed-assembly` with the current producer and source population,
protected placement, canonical assembly artifact, whole executable load
and each public ABI symbol. It reconstructs the selected probe ELF from
the installed product, checks the retained trace against the physical
instructions and replays the sentries, calls, continuations and tagged
memory through cleanup. This establishes the entry transfer in the
fixture. The [focused comparison](../tests/test_composition_copy_member.py)
uses the scalar graph and comparison products for the remaining slots. It
checks both placements and refusals after rebuilding the outer digests.
The installed switcher, authenticated handoff, full-roster execution and
admission of every word including the new entry remain open.

### Placement and build bindings

Image entries may be unresolved; a declared entry follows the boot contract's
`_start` rule. Planned text/data extents must fit executable/writable MainMemory,
with no overlap with each other, the graph, supervisor manifest or aligned HTIF word.
Placement checks parse the exact configuration byte snapshot whose digest matches
the declared source binding. A valid memory-map substitution after an earlier
digest read receives a `stale source binding` refusal; configuration drift is also
rechecked before projections and build records publish their bindings. Unchanged
and differently formatted bound JSONC configurations remain accepted.
They reserve space rather than proving the size or identity of a built image.

`vos.composition.build_record` resolves runtime artifact slots to actual file
paths and digests after producing member bytes. It binds the input and all
projection digests, regenerates the graph and binds the final image bytes.
The image must be a position-fixed ELF64 RISC-V executable whose allocated
`.handler_graph` section contains that exact graph at the declared reservation.
The reader checks the actual physical `PT_LOAD` bytes: one complete read-only,
non-executable segment must load the graph, and no other segment may overwrite
it, including through a zero-filled memory tail. A containing segment may carry
other read-only bytes. A section header, matching independent file digests or an
unresolved placement cannot supply this graph/image join. Malformed file extents
and physical address wraparound refuse before publication. The image reader is
included in each projection's producer identity.
`validate_build_record` first refuses malformed root containers and missing or
extra root fields, then rechecks those inputs and bytes; it trusts no reported
admission boolean. It compares canonical JSON bytes with the regenerated record,
refusing boolean/integer/float type substitutions and malformed JSON content.
Artifact maps and runtime/image references also receive closed-shape and string-field
validation before their filesystem binding. Malformed containers, missing or extra
reference fields and non-string paths or digests return named composition refusals.
Each runtime slot must name a distinct file. Relative path aliases and hardlinks
cannot substitute one member's file for another.
File identity is rechecked after the final declared-source binding, even when a
substitution preserves every byte digest. Distinct files may carry identical bytes.
The skeleton contains no final image digest or certificate,
and generated derivation references supply no proof evidence. Neither the byte
binding API nor the generated files perform the M7.1c derivation checks.

Use `composer compose-assembly` to build the candidate ELF from the same
projections and artifact map used by the record commands. Supply a fully
placed composition with `manifest_base` set to a slot-aligned physical address.
The checked-in roster leaves that address unresolved. Partial development
records can omit the reservation.

```console
python tools/run.py composer compose-assembly INPUT --projections PROJECTION_DIRECTORY --artifacts ARTIFACT_PATHS --graph GRAPH --image out/roster.elf
```

Each image member supplies UTF-8 assembly. The writer resolves imports at
the declared entries, qualifies member symbols and places the graph, cleared
HTIF word and [scalar supervisor policy](../../components/supervisor/README.md#read-only-manifest-in-the-target-image).
The kernel and supervisor can refer to `supervisor_manifest` at the declared
address. The [scalar layout](../vos/supervisor_manifest.py#manifest_bytes)
fixes the supported service order, authority edges and restart set. The
read-only `.supervisor_manifest` load holds the policy and zero padding.
For any declared slot, even ordinary build records check those physical bytes
and permissions. Installed layout inspection also binds the symbol and requires
the whole slot in its own load.

The command validates the ELF layout and rechecks staged bytes and inputs before replacing
the candidate under `out/`. Run the record command with that image and
`check-build-record --installed-assembly` to replay the member comparisons.
The [fixture controls](../tests/test_composition_assembly_image.py) exercise
both placements, imports, substitutions and interrupted publication. The
physical address supplies no runtime capability. Authenticated handoff,
actual member products and generation admission remain open.

`composer build-record INPUT --projections PROJECTION_DIRECTORY --artifacts ARTIFACT_PATHS --graph GRAPH --image IMAGE --output out/build-record.json`
publishes the build binding as canonical JSON after consuming the actual projection
files and produced bytes. `ARTIFACT_PATHS` is a JSON object mapping every runtime
artifact slot to its checkout-relative file path, for example
`"storage-artifact": "out/products/storage.elf"`. The command computes each file's
digest; the path map does not supply digests or admission claims. All input paths
stay inside the checkout. Output belongs under `out/` and cannot replace a consumed
input, product or transitively bound source through a path alias or hardlink.
The command stages one record beside its destination and verifies the pending
bytes, published projection snapshots, graph, artifact path map and full build
binding before replacement. Detected drift, output aliases and partial writes
preserve the previous record. The focused
`test --only test_composition_artifacts` covers runtime and output hardlinks,
publication-time runtime aliases, and independent files with equal bytes.
The checked-in projection directory
is the default when `--projections` is omitted.

`composer check-build-record INPUT --projections PROJECTION_DIRECTORY --record RECORD --graph GRAPH --image IMAGE`
revalidates a saved record against those published projections, the current runtime
artifacts, graph and final image, including the embedded graph and its physical load
binding. It writes no files. Changed projections, produced
bytes or source bindings refuse; an unresolved graph also prevents record generation.
Both operations retain `production_admission: false`. The focused
`test --only test_composition_build_cli` covers the canonical round trip, publication
and byte substitutions, malformed path maps, output aliases and unresolved inputs.
The focused `test --only test_composition_image` uses emitted ELF fixtures to check
embedded and loaded byte substitutions, graph placement and permissions, overlapping
load and zero-fill extents, physical wraparound, and a valid containing load segment.
These fixtures establish the byte join and retain `production_admission: false`;
they supply no real member descriptor, target-product or derivation verdict.

Add `--installed-layout` to `check-build-record` for an observation of the
fully placed in-tree boot writer's physical load layout. This requires resolved
text and data reservations and entry declarations for all six image members,
the graph reservation and the tohost doubleword. It reads disjoint, initialized
physical ELF loads; each nonempty load must start at its reservation, fit within
it and carry the reservation's permissions. Every text, graph and tohost load
must appear, the tohost load must cover the full doubleword, and the actual ELF
entry must name the first member's text base. Data reservations may be empty.
Each member's qualified entry symbol must be defined exactly once at its text
base in the corresponding executable `.text.<member>` section. The loader's
`tohost` symbol must likewise name the declared doubleword in `.htif`. These
sections must match their physical load address, extent, permissions and bytes;
matching symbol values alone do not establish that relation. The symbol naming
follows the [boot writer's recipe contract](../../docs/implementation/contracts/boot-roster.md#4-the-image-recipe).
The report binds the checked record and image and lists each member's independent
artifact identity, declared entry and observed entry symbol. It records the tohost
address, reserved and actually loaded bytes, and each load's digest, including
graph and tohost. It is a read-only
layout observation, not an equality between each artifact and the corresponding
installed bytes; actual producer correspondence,
initializer/authority wiring, authenticated boot and admission remain open.
The ordinary `check-build-record` still supports incomplete development
bindings. The focused `test --only test_composition_layout` exercises complete
fixture inventory, unresolved placements, incompatible load layouts, missing,
duplicate, undefined or substituted entry and HTIF symbols, and section headers
that disagree with the physical loads.

Use `--installed-assembly` for the stricter observation on the boot recipe's
in-tree assembly route. It first checks the same full installed layout, then
reads each image member's artifact from its exact bound byte snapshot as UTF-8
assembly. The declared text/data placements and imported target entries (and the
recipe-owned `tohost` address) supply its assembler environment. `_start` must
name the first text byte in the assembled product; the assembled text and data
bytes must equal their respective physical loads, including the absence of a
load for an empty initializer. The read-only report includes the assembly
artifact and entry, resolved imports, and exact text and initializer extents and
digests, and rechecks the build binding after consuming the products. The
focused `test --only test_composition_assembly` checks independent fixture bytes,
changed assembly or loads, initializer presence and contents, import target,
entry, and late input drift. This uses the existing assembler, not an independent
instruction encoder; it does not establish higher-language source correspondence,
production producer qualification, installed authority, authenticated boot,
or admission. Both acceptance flags remain false. Non-assembly or partially
placed build records continue to use the previous checks, not this mode.

`composer promote INPUT` refuses the roster's incomplete members and the absent
production admission implementation. M7.1a placement/image construction, M7.1b
manifest admission and target execution, real producer/descriptor adapters,
full-roster boot and fault/restart observations remain joins.

## Integrated roster image and measurement checkpoints

The [physical candidate checker](../vos/composition_roster_image.py#validate_roster_elf)
checks each code-only product against a distinct RX load and its entry symbol.
It requires the computed handler graph, the padded supervisor policy, a cleared
HTIF word and the exact declared grant sets. The
[layout controls](../tests/test_composition_roster_image.py) include symbol
substitution with unchanged load bytes. The executable probe below also needs
initialized storage, stacks and switchers.

### Single-image scalar replay

Run from a checkout with the qualified contained compiler, the verified OpenSSL
installation and a focused Sail build. For a shared simulator, add
`--build-source CHECKOUT` to each command while its producer checkout exists.
Use new directories for the results. Substitute the first command's
`report_sha256` for `DIGEST`.

```console
python tools/run.py boot probe-roster --build BUILD --ccomp CCOMP --openssl-root OPENSSL --out out/roster-join
python tools/run.py boot verify-roster --build BUILD --capture out/roster-join --report-sha256 DIGEST --out out/roster-signature
```

The [capture](../vos/roster_target.py#run) compiles the lifecycle and resident
clients, imports the [protected copy member](#copy-service-roster-entry) at its
upper placement and checks that the compiler identities agree. It loads the
computed graph and the read-only supervisor policy. The development signer
binds the entire payload ELF, including writable initializers, with the
[scalar header](../../components/supervisor/README.md#signed-scalar-image-handoff).
The traced path trusts the host-verified reference. M-mode compared 2,611,522
installed bytes before entering the kernel. The timer ran at one instruction
per tick. The kernel and non-ASR supervisor completed start, retirement and
restart before the kernel dispatched either storage client. Five measured
successor releases matched their declared instants.

The storage switcher called the crypto core for a domain check before the
first client entered. The [two resident clients](../../components/storage/resident-reads.md#protected-calls-during-purecap-resident-completion)
made live protected calls. The trace includes 30 keyed digests, 19 domain
queries including startup, and 48 scrubbed client returns. The two read
windows delivered 78 and 154 bytes without common owner stores. The final
switcher entered the protected copy initializer, submitted request 7 and
returned its byte to the client. The boot observer checked issued words,
member order, HTIF and the console. Replaying the same image reproduced all
38 events, 10,753,259 instruction records and commit digest `abed90c121d07480`
with HTIF exit 0.
[Six-member development image, profile and observed replay](../../docs/implementation/retained-evidence/m71-single-image-20261230/manifest.json), SHA256 `0fb7f67f5fcc08f896f4a0d6e53c954ad8359d4602dbe43ca053f35308ea052b`.

The [untraced run](../vos/roster_signature.py#run) installs the staged
ML-DSA-87 verifier in M-mode with the same payload, key and signature.
It recomputes SHAKE256 on the target. The unchanged image returned HTIF 0.
Changing the signature stopped execution at 90 and changing the reference
ELF stopped it at 91. The [host controls](../tests/test_roster_signature.py)
reconstruct the three target images and check the installed copy ABI,
observed sentries and complete code population against the retained report.
[Target signature controls](../../docs/implementation/retained-evidence/m71-target-signature-20261230/manifest.json), SHA256 `337c09542129f6df48f91c9d33aa63c2fa4b8e0db7b6ef7255b55cdb04668d99`.

The [earlier grant replay](../../docs/implementation/completion-log.md#m71d-ii-p-observe-installed-grants-and-revocation-through-restart)
used the December 27 pair. Use those artifacts together when checking that record.
[Original development image](../../docs/implementation/retained-evidence/m71-single-image-20261227/manifest.json), SHA256 `2dfb4d463fbb38f94fc8c656c2057fd659639c46fb5b3f6f427b58d68b84b289`.
[Original target controls](../../docs/implementation/retained-evidence/m71-target-signature-20261227/manifest.json), SHA256 `4493106575252714065391ef9219ea7409572ae6ac08558d1fd265ac0f58df10`.

These are development runs. The loader supplies the public key and reset
authorities. The switchers retain privileged continuations. Crypto readiness
uses a function entry inside the compiled core. The clients still import
native successor lookup results and use public test keys. The workload runs
after the bounded lifecycle check and does not exercise every service across
restart. The [boot contract](../../docs/implementation/contracts/boot-roster.md#3-entry-and-handoff)
still requires the RoT, installed kernel root distribution and member entry
wiring. Production admission, the full model corpus and the measured installed
workload remain open. The [two measurement analyzers](../../docs/implementation/contracts/roster-measurement.md#replay-both-measurements-from-the-retained-images)
use separate timed copy captures with explicit trial limits.

### Refusal of changed physical loads

Run `python tools/run.py boot replay-roster-grants --build BUILD --load-refusals`
with the [focused simulator](#single-image-scalar-replay). The successful
[grant replay](../vos/roster_grants.py#run) also checks the read pairs.
The [refusal tests](../vos/roster_loads.py#run) share that run, its source
inventory and the same simulator. The `load_refusals` report includes the
addresses, widths, values and refusal sites. Run
`python tools/run.py test --only test_roster_loads` for the
[image and trace controls](../tests/test_roster_loads.py).

M7.1a checks the [signed development image](#single-image-scalar-replay)
at the last comparison before kernel entry. Reconstruct both wrappers
from the pinned capture and signature record. Require the same comparison
and handoff instructions in both. Use the traced wrapper with its trusted
reference ELF. First reproduce the successful boot and its console, event
and instruction digests on the focused Sail simulator.

For every physical payload load, run a fresh copy with only its last byte
changed. Include the handler graph, policy, every writable initializer,
each switcher and all member code. Check the paired physical and reference
reads through that byte, the mismatching values, the branch to the common
refusal path and the sole store of the failure word to HTIF. Require exit
93 before any payload instruction. A trap, timeout, earlier mismatch,
skipped read, substituted reference, additional store or execution outside
the comparator fails the test. Bind each observation to its image and
check the simulator and inputs again before reporting.

At `4306ed045` the successful replay reproduced the recorded digests and
grant observations. Each of the 25 changed images stopped before kernel
entry. The handler graph and copy client ended with a byte comparison.
The other loads ended with an eight-byte comparison. The final copy-service
control exercised the complete read sequence before refusal.
[Installed-load refusals on focused Sail](../../docs/implementation/retained-evidence/m71a-installed-loads-20261231/manifest.json), SHA256 `92af3ed4f13db1ae19a3869a3e200a1b91de447d44539b40c9a63e61e39a9344`.

This check exercises the installed bytes under development reset authority.
The separate target run owns signature verification. The measured RoT
chain, final roster and production root distribution remain open.

### Exporting the installed copy service

Run `python tools/run.py boot export-roster-copy` on the host to print the
[installed member record](../vos/roster_rebuild.py#export_copy) as JSON.
It reconstructs the [single-image replay](#single-image-scalar-replay)
and its signature controls from the retained manifests. It also rebuilds
the protected copy member at the address in the signed payload. The
complete executable, public entries, client, switcher and data initializer
must match their physical loads. The record includes the code bytes,
ELF offsets, lowering inputs, source changes since capture, current and
captured table identities and the bounds for every public entry.

The [instruction reader](../vos/roster_copy.py#inspect) checks the grants
against the client and service roles. It follows the client imports through
the switcher's argument checks, each saved frame, the protected return,
restoration and terminal cleanup. It checks the trap and refusal paths even
when the recorded run succeeded. The observed entry roots, sentry, call and
return addresses and public memory effects must match the decoded handoff.
Run `python tools/run.py test --only test_roster_copy` for the
[changed instruction and observation controls](../tests/test_roster_copy.py).

The switcher starts with development reset authority. This export retains
the historical executions, including their public keys. It supplies no
fresh execution, production root distribution, general proof of the
switcher or [admission verdict](../../docs/implementation/contracts/production-admission.md#first-case-eligibility-and-consumer-disposition).

### Rebuilding the signed development roster

Run `python tools/run.py boot rebuild-roster --ccomp CCOMP` with the
qualified compiler used by the [single-image replay](#single-image-scalar-replay).
The [rebuild](../vos/roster_rebuild.py#run) pins both retained manifests,
recompiles the kernel, supervisor, resident clients and crypto core, and
reassembles the protected copy member. It compares the complete payload
ELF with the signed snapshot, including writable initializers, unused
bytes, symbols, graph and padded policy. It also reconstructs the traced
wrapper, the staged signature verifier and both damaged target images.
The output reports current and historical projection identities separately.
The graph and policy bytes must match even when the source inventories
in the projection envelopes have changed.

The [kernel reader](../vos/scalar_wiring.py#roster_sites) follows every
instruction of the development adapter from reset through its halt loop.
It checks the first release, timer cause, start and retirement branches,
acknowledgment publication and the padded successor release. It requires
the supervisor restore on dispatch, the outcome and dispatchability checks
before the storage transfer and the failure exit on a non-timer trap.
The [stage reader](../vos/roster_wiring.py#stages) requires the captured
authority observations, including retirement of the saved context and
MEPCC, loss of the old root and the successor epoch.

The [storage reader](../vos/roster_wiring.py#storage_sites) checks the
switcher's grants against separate role constraints for the two banks,
crypto stack, fixture and readiness reply. It decodes the client import
instructions and checks the resulting return addresses against the
switcher's caller checks. Both callback paths must select the declared
slot and operation, narrow their arguments and reach the same frame
push. The reader follows the call through return checks, stack and frame
clearing, client restoration and transfer to the copy switcher.
The rebuild and fresh capture check sentry cursors against
the compiled symbols. The historical ELF exports only the crypto
readiness entry. Its other crypto and callback targets need the rebuild
for that comparison.

The [stage checks](../vos/roster_wiring.py#stages) place supervisor
requests, timer traps, acknowledgments and retirement in the same order
as the service transfers. They check both read windows and the number of
crypto entries against the boot events. Run
`python tools/run.py test --only roster_rebuild` for
[controls on installed bytes, grants and chronology](../tests/test_roster_rebuild.py).
Reconstruction reuses the historical execution. It establishes no run
on a changed model. The broad privileged continuations, import
adaptation and public keys remain development inputs. Executed effects
inside the callbacks, all-path authority and production admission retain
their own checks.

### Exporting the installed supervisor

Add `--export-supervisor` to [the qualified rebuild](#rebuilding-the-signed-development-roster)
to include the [publisher record](../vos/roster_supervisor.py#export) alongside
its digest. The rebuild assembles the C publisher again in isolation at its
installed address. It checks the function addresses, all direct transfer
targets, the return instruction form and every byte through the executable
alignment. The export includes the full supervisor text, immutable policy,
source descriptor and separate harness unit, physical offsets, zero-filled
context extents, grant sites and observed request and acknowledgment words.

The reader follows the entry guards from the kernel's restored capabilities
to the reaction, sequence-last publication, idle loop and refusal path. It
checks the retained start, retirement and restart against the installed
order, authority edges and backoff, including unused context words. The
reaction account uses the compiled functions and the policy's actual
backoff table. Run `python tools/run.py test --only test_roster_supervisor`
for [instruction, grant and history controls](../tests/test_roster_supervisor.py).

The privileged consumer remains in the kernel. The
[contained supervisor boundary](../../docs/implementation/contracts/production-admission.md#contained-supervisor-and-trusted-lifecycle-split)
still needs production wiring, recovery across service faults, a typing
derivation and checked source correspondence. The historical reactions and
finite instruction account give no physical WCET or new execution verdict.

### Exporting the resident storage and crypto members

Run `python tools/run.py boot export-roster-storage` on the host. The
[exporter](../vos/roster_rebuild.py#export_storage) checks the
[single-image capture](#single-image-scalar-replay) and its signed wrappers
once. It reuses the installed switcher grants for both storage instances.
The JSON record includes the three executable regions in full, physical
load offsets, initializer identities, sentry cursors, call sites, return
addresses, source identities and observations for each bank.

The [instruction reader](../vos/roster_storage.py#_code) separates the
executable alignment traps from each compiled body. It checks every
instruction, including code outside the direct paths from the installed
entries. The client may call out of its body only through the two
[assembled imports](../../components/storage/test/resident_imports.s).
The checker follows direct transfers and call continuations, requires
the canonical indirect return form in the bodies and checks that every
direct import call is reachable in that graph. The
[instance comparison](../vos/roster_storage.py#_instances) binds each
bank and the public fixture to the retained exchange. It checks delivered
lengths, call counts and common-store exclusions in both read windows.
Run `python tools/run.py test --only test_roster_storage` for
[changed code, placement and observation controls](../tests/test_roster_storage.py).

The export reports captured and current descriptor digests separately.
The [source check](../vos/roster_storage.py#_sources) uses the same
[client selection](../vos/storage_resident_join.py#_owner) as the build.
It requires the captured digests for the selected sources, crypto core,
headers and adapter. The directory capture also includes C files outside
the signed build, including the standalone authenticated tree reader.
`changed_uncompiled_sources` gives their current digests when they differ.
The original digests stay in `captured_source_inputs`.
The [qualified rebuild](#rebuilding-the-signed-development-roster)
compares sentries with compiler symbols. The offline reader recovers
their addresses from instructions. Neither static reachability nor the
recorded execution establishes all-path behavior. The native successor
lookup, adapted imports and public fixture remain development inputs.
The combined [storage proof route](../../docs/implementation/contracts/production-admission.md#storage-role-decision-still-owed)
remains unresolved.

### Exporting the complete development roster

Use `python tools/run.py boot rebuild-roster --ccomp CCOMP --export-members`
with the [qualified compiler](#rebuilding-the-signed-development-roster).
The command rebuilds the signed development payload once and emits
`member_export` and its canonical JSON digest. The
[inventory](../vos/roster_inventory.py#export) assigns each load to one
placement group and records the issuer, instruction, extent and physical
destination of each decoded grant. The kernel data load also holds the
supervisor's context. The caller's copy payload and the supervisor's
acknowledgment require read-only grants even though each shares a writable
load. Multiple members can hold authority over a placement group.

Use `inventory.installed_slots` to trace a bounded memory grant from
its issuer and role in `inventory.grants` to the instruction that installs
it. The [recipient check](../vos/roster_slots.py#resolve) compares the store's
source register, destination register and offset with the recipient ABI.
It checks the mask, seal and cleared destination and rejects distinct slots
at the same physical address. Each record locates both the store and the
slot initializer in the signed payload. The same resident import stores
populate separate slots on the two client stacks. The supervisor restore
slots hold the stack, policy, acknowledgment, request and sealed entry.
The old and fresh root arrays also have separate slots.

Use `inventory.supervisor_context` to follow each
[context slot](../vos/roster_slots.py#context_cycle) through the signed
kernel's trap save, fresh clear and restore. Each register has distinct
save and restore addresses. A grant points back to the corresponding
store in `installed_slots`. The integer policy uses c13. The remaining
slots start clear, and c0 never needs a reload. The retirement record
locates both frame clears and the MEPCC reset before the fresh grant.

These are static installation sites in the checked adapters. Register-only
grants, broad bootstrap roots and dynamic call frames lie outside this
slot list. A store site cannot establish which tags survived a restart.
The [stopped-state comparison](../../docs/assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes)
requires separate machine observations.

Inspect `inventory.privileged_handoffs` for the
[reset data root and privileged sentries](../vos/roster_roots.py#inspect).
The kernel clears each private slot immediately after loading its storage
sentry and data root. It clears MTDC before entering storage. The storage
switcher reloads the root and copy sentry before scrubbing its frame.
The [trace observer](../vos/roster_cleanup.py#Observer) follows the tagged
stores, reloads and null stores in all four slots. Compare
`inventory.observed_privileged_slots` with the decoded instruction sites
and the kernel, storage and copy entry orders.

On success the copy switcher clears the registers before client entry.
For the [storage refusal](../vos/roster_cleanup.py#refusal), a separate
unsigned run enters the storage switcher directly with the same executable
bytes and an empty provisioning fixture. The trace shows the root in c1
and the sentry in c6 before the failure handler clears both registers
and reports HTIF 91. Inspect `inventory.storage_refusal` for that order.
This check covers the development adapters. Whole-machine authority and
production root distribution remain open.

The [bootstrap reader](../vos/roster_bootstrap.py#inspect) keeps separate
records for the traced image and the signature-verifying image. It matches
both images to the signed payload, reads each comparison loop, follows
the refusal branches and checks register clearing through the no-link
kernel jump. The target prefix must call the staged verifier and digest
entries, check the header and reach the same comparison code. Inspect
`bootstrap.paths.verification.grants` for the actual argument lengths,
permission masks and unused bytes inside the rounded bounds. The public
key, signature and snapshot have excess readable bytes. The reader refuses
a rounded extent reaching another load. The broad reset roots remain
available to privileged code.

The [kernel reader](../vos/roster_kernel.py#export) independently assembles
the compiled consumer at its installed address. It checks the full body,
alignment, initializer, function sizes against the timer account, adapter
calls, direct edges, indirect return form and observed handler charges.
The [publisher](#exporting-the-installed-supervisor),
[storage and crypto](#exporting-the-resident-storage-and-crypto-members)
and [copy](#exporting-the-installed-copy-service) records share this rebuild.
The export compares first entries with roster ranks, the installed policy
with the start order and storage dependency, and the typed handler graph
with the package descriptors. It reports historical and current descriptor
identities separately. Run `python tools/run.py test --only test_roster_members`
for the [substitution controls](../tests/test_roster_members.py).

The [boot contract](../../docs/implementation/contracts/boot-roster.md#3-entry-and-handoff)
still requires production firmware, measured release and installed root
distribution. The verifier runs in the untraced development wrapper. No
fresh execution or whole-machine authority observation accompanies this
export. The symbolic artifact and derivation slots identify the intended
consumers. The [production refusal record](../../docs/implementation/contracts/production-admission.md#production-proof-route-record)
requires the complete runtime build, including the separate RoT product.

### Observing installed grants through restart

M7.1d-ii-b checks the [physical recipients](#exporting-the-complete-development-roster)
on the [signed development image](#single-image-scalar-replay). Start with
the retained ELF and profile, their pinned capture and verification reports
and a validated focused Sail simulator. Reconstruct the bounded memory
grants and their destination slots from the installed adapters and the
recipient contracts before reading the new trace. Keep startup order,
handler edges and [capability distribution](../../docs/assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes)
separate.

At each installation instruction require exactly the predicted tagged
store, including its physical address, width and complete capability
word. Check exact bounds, cursor, permissions and sentry type. Distinguish
the two storage clients even when the issuing instruction is the same.
For each supervisor dispatch require fresh stores and matching loads into
the restore registers before entry, on both sides of retirement. Refuse
a missing, repeated, displaced, out-of-order or altered effect, a different
trace or input drift. Check the ordinary boot verdict and retained event,
console and commit digests on that same run.

Check every declared grant without a memory destination at its last
general register write. Include the kernel private frame, handler,
manifest and initial owned span, the private frames of both switchers
and the copy trap and client targets. Require the predicted instruction,
register, tag and word in the issuer's startup window. Reject a grant
outside both recipient classes. A write to the register feeding the
trap vector does not establish a later value of the special register.

Trace the first old root through the load before publication of the
revocation bitmap and the reload after readback. The old memory operand
must still be tagged and the reloaded register must lose the tag. The
first fresh root must retain it. At each dispatch and at retirement,
observe the null stores to the supervisor's grant slots. Check the
terminal null stores to the private switcher slots and the caller and
resident import slots. Reject any intervening write to these bounded
slots outside the installation and clearing sequences.

This observation covers the exercised installation sites. It cannot
establish tag absence in other slots or a complete inventory of stopped
machine state. The qualified rebuild owns compiler correspondence for
the adapter call targets. The traced wrapper uses the previously checked
reference. Production admission and authenticated release remain open.

Run `python tools/run.py boot replay-roster-grants --build BUILD` with
the simulator build directory. Supply `--build-source CHECKOUT` for a
shared build and `--details` to include every checked slot and its
retirement order. The [observer](../vos/roster_grants.py#Observer)
shares the strict boot trace. Run `python tools/run.py test --only
test_roster_grants` for [focused controls](../tests/test_roster_grants.py).

Add `--authority-stops` to sample the same run between instructions.
The [stop comparison](../../docs/assurance/proof-reuse/hardware.md#stopped-scalar-authority-on-the-signed-development-image)
checks merged registers, trap state, tagged memory and the revocation
bitmap against the installation and trace. Use
`python tools/run.py capability-reachability --supervisor` to inspect
the retained captures without rebuilding or rerunning Sail.

The December 30 replay checks the same grant destinations on the image
with the kernel and storage cleanup instructions. The grant test binds
the observations to both the capture and target verification manifests.
[Grant replay after adapter cleanup](../../docs/implementation/retained-evidence/m71-cleanup-grants-20261230/manifest.json), SHA256 `757188a36c7ed858d020d455deacf189b0bc1ce1bb16f0c75aa0f3402a9abe64`.
