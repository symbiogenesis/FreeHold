# The Typed IDL Profile

> **What this is.**
> This document defines the typed interface profile required by R-12-010. It specifies the constructors used by server protocols and capability manifests in the register's [§12](../requirements-register.md#12-system-servers), their wire encoding, the obligations attached to each definition, and the contents of generated Coq interface skeletons.
> Its [§4](#4-the-wire-format-mapping) defines the wire-format mapping designated `CJ-IDL` by R-12-013 and listed in row 3 of [the crown-jewel inventory](../assurance/crown-jewels.md).
>
> **Authority.**
> This profile states numbered requirements and acceptance criteria, following [the typed assembly language](typed-assembly-language.md)'s form. The [requirements register](../requirements-register.md) governs FreeHold obligations; this document governs the profile's own language. A conflict over a FreeHold obligation is a defect in this document.
> Choices left open by the register appear as **declared parameters** in [§8](#8-declared-parameters), with rationale and conditions for changing them.
>
> **Normative form.**
> Every obligation is a numbered requirement of the form `**IDL-nnn** MUST | MUST NOT | IS:` carrying one `· Accept:` line and one `· Trace:` line. Prose around them is rationale and binds nothing. Identifiers are permanent: a retired requirement is struck in place and its identifier is never reused.
>
> **Section references.** Each section citation links to its owning document. The register, specification and this profile have independent section numbering.
>
> **Review status.**
> The mapping in [§4](#4-the-wire-format-mapping) is ready for review. Its recorded status remains in row 3 of [the crown-jewel inventory](../assurance/crown-jewels.md); changing that status requires the R-05-150 review gate.
>
> **Implementation status.**
> The ring declaration generates the Gallina interface artifact and the C configuration used by the bounded copy service. The general marshalling generator, verified parsers, systems-language bindings and admission checker remain open under sections 4 and 6. [Ring declaration](../../interfaces/ring-reference.json), [Gallina artifact](../../proofs/RingContract.v), [copy service](../../components/copy-service/README.md)

The [web application host](../implementation/userspace-porting.md#web-applications-one-engine-and-a-capability-scoped-host) is another consumer of this profile under R-14-008i. Its proposed WASI-inspired API and generated web and native bindings use the same declaration, narrowing and ring lifecycle rules as server interfaces. This adds no constructor, Canonical ABI or Component Model runtime; [Q29](../../PLAN.md#web-application-qualification) owns the bounded bridge pilot and qualification, while this document continues to own the profile.

---

## 1. The start-from, and what survives the read

R-12-010 requires a **fork-and-frozen** canonical IDL profile unifying WIT-derived interface/capability types, first-class flow labels (R-12-011), and a FIDL-derived packed wire layout (R-12-013) in a single schema without a two-formalism translation seam. The specification's [§12](../spec.md#12-system-servers-contained-outside-the-tcb) and [inspirations.md](../background/inspirations.md) name WIT for the type vocabulary and FIDL/Zircon channels for the zero-pointer-chase wire layout; this profile unifies both in one canonical schema ([interfaces/ring-reference.json](../../interfaces/ring-reference.json) → [RingContract.v](../../proofs/RingContract.v)) and records its parameters in [§8](#8-declared-parameters), subject to R-18-001a's maturity rule.

**IDL-001** IS: The type layer of this profile is a fork of **WIT**, the interface-definition syntax of `WebAssembly/component-model`, taken at its own `design/mvp/WIT.md`. The wire layer forks no artifact: its exemplar is **FIDL and the Zircon channel**, whose bytes-plus-out-of-band-handles discipline the register's [§12](../requirements-register.md#12-system-servers) ring data plane already carries, and what [§4](#4-the-wire-format-mapping) states over that data plane is authored here and generated directly from the same canonical schema.
· Accept: every constructor row of [§2](#2-the-type-constructors) names WIT's own spelling or is marked as this profile's own; no row of [§4](#4-the-wire-format-mapping) is transcribed from an upstream's encoding, and no separate FIDL source file stands beside the canonical IDL schema.
· Trace: [§2](#2-the-type-constructors), [§4](#4-the-wire-format-mapping), [§8](#8-declared-parameters)

### 1.1 The terms, read at each upstream's own licence file

**A licence is read at the milestone that would incorporate the upstream, at that upstream's own licence file, and never inferred from its lineage** (R-18-001a). Both readings are dated **2026-08-31** and are recorded in [THIRD-PARTY.md](../../THIRD-PARTY.md), which is where their terms live; this section states only what the readings decided for the profile.

Both licences are permissive, non-reciprocal and unrestricted by field of use. Neither triggers the repository's restriction on terms affecting shipped artifacts or its containment rule for build-time producers. A wire-format mapping would be a shipped artifact. Neither upstream is incorporated: the repository tracks no upstream file, source URL, integrity hash or gitlink for either.

**IDL-002** MUST: No text, grammar file, schema, or generated artifact of either upstream is copied, vendored, or transcribed into this repository. What the type layer takes from WIT is a **vocabulary of constructor names and their intended meanings**, which is a discipline rather than an artifact.
· Accept: no tracked file of this repository is derived from an upstream interface-definition source, and [THIRD-PARTY.md](../../THIRD-PARTY.md) carries neither upstream in its vendored, fetched, or submodule tables.
· Trace: [§1](#1-the-start-from-and-what-survives-the-read), [§2](#2-the-type-constructors)

### 1.2 Why the wire layer is authored rather than forked, and the two grounds are technical

**The Canonical ABI targets Wasm linear memory, not this profile's native endpoints.** The Component Model's ABI flattens values to `i32`, `i64`, `f32` and `f64`; lifting and lowering use a module's memory and a realloc callback. Here, native compartments exchange authority out of band through session-table indices (R-12-006, R-12-007). Wasm is interpreted guest data rather than a native system-interface target (R-05-085, R-14-013e).

R-14-013a specifies one pure-interpreter library that an application may bind. Its guest state stays within the embedding's CHERI-bounded memory plan, and the embedding's manifest names the available host functions. This profile describes the embedding's native interfaces, not the guest ABI. Importing the Canonical ABI would therefore introduce an inapplicable memory model.

**FIDL provides a structural example, not an implementation to fork.** Its bytes-plus-out-of-band-handles model resembles the register's [§12](../requirements-register.md#12-system-servers) data plane. This profile retains bounded constructors, separate handles and validation at the receiving trust boundary in [§2](#2-the-type-constructors), [§4](#4-the-wire-format-mapping) and [§3.3](#33-the-receiver-validation-obligation). FIDL's unverified C++ encoder and decoder do not meet the requirement for Narcissus-generated, copy-once verified marshalling (R-05-042, R-05-046, IDL-022), so the wire mapping is authored here.

**The wire mapping needs review as an authored specification.** The type vocabulary can be compared with its WIT source, while the wire mapping has no upstream encoding to check against. This explains the review burden in this profile; R-12-013 itself designates the mapping as `CJ-IDL` without giving that rationale.

### 1.3 What the freeze is, as an act

**IDL-003** IS: The fork is a **subset-and-delete** of the vocabulary [§2](#2-the-type-constructors) names, and the freeze is **this document's own version**. A change to [§2](#2-the-type-constructors)'s constructor set, to [§3](#3-what-every-definition-carries)'s declaration obligations, or to [§4](#4-the-wire-format-mapping)'s mapping is an amendment carrying a review-gate event, in the shape R-18-034 fixes for the register and R-05-135b fixes for a pinned language version, and never a transparent upgrade from an upstream's later edition.
· Accept: this document declares one version; a generated artifact records the version it was generated against; no artifact is admitted against an unversioned profile.
· Trace: [§8](#8-declared-parameters)

**IDL-004** MUST NOT: No later edition of the upstream reaches this profile by inheritance. A constructor the upstream adds is absent here until an amendment adds it, and a constructor the upstream removes stays here until an amendment removes it.
· Accept: no row of [§2](#2-the-type-constructors) cites an upstream edition as its ground; every row cites a requirement of the register or a parameter of [§8](#8-declared-parameters).
· Trace: [§2](#2-the-type-constructors), [§8](#8-declared-parameters)

**The profile declares its own version; the register does not pin it.** R-05-135a names [the typed assembly language](typed-assembly-language.md), and R-05-135b requires review of its version changes. R-12-010 names no profile artifact. IDL-003 therefore governs amendments to this document, but binding a particular profile version at register level requires an amendment to the register.

---

## 2. The type constructors

R-12-012 requires closed variants, no recursion and explicit bounds on lists and strings. This document defines the constructor set because the register does not enumerate it. Each row cites a requirement or a declared parameter in [§8](#8-declared-parameters).

**Standing** is `admitted` where the constructor is carried as the upstream states it, `narrowed` where it is carried under a restriction this table names, and `deleted` where no declaration may use it.

| Id | Constructor | Standing | Decided by |
| --- | --- | --- | --- |
| `TC-1` | `u8`, `u16`, `u32`, `u64`, `s8`, `s16`, `s32`, `s64` | admitted | fixed width, so no bound is owed (R-12-012) |
| `TC-2` | `bool` | narrowed: exactly two admissible encodings, one per value | R-05-051b |
| `TC-3` | `char` | narrowed: a Unicode scalar value, surrogates excluded | R-05-051b |
| `TC-4` | `string` | narrowed: an explicit bound and one declared encoding | R-12-012, R-05-143, [§8](#8-declared-parameters) |
| `TC-5` | `list<T>` | narrowed: an explicit bound on the element count | R-12-012, R-05-143 |
| `TC-6` | `tuple<T, ...>` | narrowed: fixed arity, fixed member order | R-12-012 |
| `TC-7` | `record` | narrowed: a fixed field set in a fixed order, no optional field beyond `TC-11` | R-05-051b |
| `TC-8` | `variant` | narrowed: closed, every case enumerated at the definition | R-12-012 |
| `TC-9` | `enum` | narrowed: closed, no open-ended value space | R-12-012 |
| `TC-10` | `flags` | narrowed: a closed flag set of declared width, no reserved bit | R-12-012, R-05-051b |
| `TC-11` | `option<T>` | narrowed: one presence encoding | R-05-051b |
| `TC-12` | `result<T, E>` | narrowed: relevance-graded at its definition | R-18-016, R-05-097 |
| `TC-13` | `resource` | narrowed: two declared readings, control-plane and data-plane | R-12-010, R-12-006, R-12-007, [§8](#8-declared-parameters) |
| `TC-14` | `borrow<T>` and the owned handle | narrowed: a borrow is valid for one operation and never outlives it | R-12-006, R-12-099 |
| `TC-15` | `future<T>` | deleted | unbounded in time, and no admitted transport carries it (R-12-093, R-12-098) |
| `TC-16` | `stream<T>` | deleted | unbounded in length (R-12-012, R-05-143) |
| `TC-17` | `map<K, V>` | deleted | unbounded, and no declared key order, so no canonical encoding (R-12-012, R-05-051b) |
| `TC-18` | any type naming itself through any chain of definitions | deleted | R-12-012, R-05-143 |
| `TC-19` | an open or extensible variant, and any accept-and-ignore case | deleted | R-12-012, R-05-051b |
| `TC-20` | `f32`, `f64` | deleted | [§8](#8-declared-parameters), on R-05-051b's one-encoding-per-value rule |
| `TC-21` | the `@since`, `@unstable` and `@deprecated` gates | deleted | a frozen profile has one version and R-18-034 owns its motion |

**IDL-005** MUST: A declaration uses only the constructors [§2](#2-the-type-constructors) marks `admitted` or `narrowed`, under the narrowing its row states.
· Accept: an admission checker reading a declaration that uses a deleted constructor rejects it; the empty use of a deleted constructor is decidable syntactically, no constructor here being introduced by inference.
· Trace: [§2](#2-the-type-constructors), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

**IDL-006** MUST: Every `list` and every `string` declares a bound at its own definition, and the bound is a **sound existence condition** rather than a claim of tightness (R-05-105): a value shorter than the bound is not a defect and the bound is not sharpened by measurement.
· Accept: no declaration carries an unbounded former; no proof over a declaration reads a bound as an equality.
· Trace: [§2](#2-the-type-constructors), [§3.5](#35-the-bounds-and-what-a-magnitude-is)

**IDL-007** MUST NOT: No type admits an unbounded value, and no type is recursive.
· Accept: the constructor graph over a declaration's type definitions is acyclic, and every former of `TC-4` and `TC-5` carries its bound; this is R-12-012's own acceptance criterion decided over [§2](#2-the-type-constructors)'s closed set.
· Trace: [§2](#2-the-type-constructors)

For a map (`TC-17`), use a bounded `list` of key/value records with a declared sort order; an unordered association permits multiple byte encodings and cannot meet canonicity. The concurrency constructors (`TC-15`, `TC-16`) are replaced by the ring lifecycle: each request receives one terminal completion (R-12-093), and repeated results require repeated requests. `TC-20` is excluded by a declared parameter rather than a register requirement; [§8](#8-declared-parameters) records the alternatives.

---

## 3. What every definition carries

Under R-18-016, the obligations below attach to type or operation definitions. The frontend propagates them to callers, avoiding repeated declarations at call sites.

### 3.1 The flow labels

**IDL-008** MUST: Every type definition carries a **confidentiality label** and an **integrity label**. The labels are declared at the definition and are not restated per operation or per call.
· Accept: no type definition is admitted without both labels; the IDL-to-Coq generator emits the matching flow predicates and a cross-domain server's Tier-1 proof carries flow theorems against them (R-12-011).
· Trace: [§3.1](#31-the-flow-labels), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

**Composition fixes the label lattice, whose members remain unspecified.** R-07-025 fixes the confidentiality-label lattice with the topology at build time; R-08-024 also fixes the declassification points, and R-07-026 forbids runtime authority transfers from adding labels. Labels are therefore composition attributes, not values a peer may supply. The register does not specify the label set, order, or join. The security policy model that would supply them is `CJ-NI`, row 2 of the crown-jewel inventory, whose status is `not authored`. This profile specifies where labels are declared and states its obligations over an arbitrary lattice ([§8](#8-declared-parameters)).

**IDL-009** MUST NOT: No label of this profile is carried on the wire. A label is a property of the declaration and of the generated typing.
· Accept: no row of [§4](#4-the-wire-format-mapping) encodes a label; a label is fixed by the composition R-07-025 and R-08-024 make the lattice's owner, so a field carrying one would have no peer entitled to set it, and the labeling is what defines secret-labeled material for IDL-borne material and is one source of the label rather than the definition of the population (R-12-011). Declining the field is a decision this document takes rather than a sentence of R-12-011 read out ([§8](#8-declared-parameters)).
· Trace: [§3.1](#31-the-flow-labels), [§4](#4-the-wire-format-mapping), [§8](#8-declared-parameters)

### 3.2 The relevance grade

**IDL-010** MUST: Every **fallible result type** declares itself relevance-graded **at its own definition**, and nowhere else.
· Accept: the declaration carries the grade; no call site re-declares it; the front end propagates from the definition (R-18-016).
· Trace: [§3.2](#32-the-relevance-grade), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

**IDL-011** IS: The content of the grade is R-05-097's: weakening denied, contraction allowed, so every error verdict is consumed at least once and a derivation that drops a graded value fails to type-check.
· Accept: this profile states the placement of the grade and never a second definition of what the grade is.
· Trace: [§3.2](#32-the-relevance-grade)

**IDL-012** MUST NOT: The generated bindings and the generated Coq skeleton admit **no wildcard elimination** at a relevance-graded result. Discarding a verdict requires an explicit elimination that names the outcome.
· Accept: a generated binding contains no `_`-bind at graded type, and the typed discard form the generator emits is auditable (R-05-099).
· Trace: [§3.2](#32-the-relevance-grade), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

**IDL-013** MUST NOT: This profile adds no member to R-05-098's closed list of relevance-graded result kinds. The IDL call outcome is that list's member; the list is closed by amendment to the register.
· Accept: no requirement of this document asserts the grade of a result kind outside that list.
· Trace: [§3.2](#32-the-relevance-grade)

**Which result types carry the grade is a parameter.** R-05-098's list names *IDL call outcomes* as one member, and R-12-093 admits a per-operation closed refinement variant beside the common status set; whether each refinement is separately graded at its own definition in R-18-016's sense, or inherits the grade of the common set, is undecided by the register. [§8](#8-declared-parameters) carries the value this profile takes.

### 3.3 The receiver-validation obligation

R-12-012a requires validation when a receiver uses a value as an index, length, offset or selector into its own state. A declared type and capability bounds cannot establish that receiver-specific meaning. The register requires the IDL to identify these values; this profile chooses per-field markers in [§8](#8-declared-parameters).

**IDL-014** MUST: Every field of every received type carries a **validated-at-use marker**, set where the receiver uses the value as an index, a length, an offset, or a selector into its own state.
· Accept: the marker is per field, which is this document's form ([§8](#8-declared-parameters)) over R-12-012a's *which received values*, a wording that rules a per-operation granularity out and fixes no finer one; the Tier-1 proof discharges the obligation at the receiver and never inherits it from a sender's compliance.
· Trace: [§3.3](#33-the-receiver-validation-obligation), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

**IDL-015** MUST: An operation whose received values carry **no** marker declares that emptiness as an explicit claim.
· Accept: the empty case is a claim the checker reads rather than a default it assumes, so an interface marking nothing is admitted only where no received value is used as an index, length, offset, or selector (R-12-012a); an operation with neither markers nor the claim is rejected rather than read as empty.
· Trace: [§3.3](#33-the-receiver-validation-obligation)

### 3.4 The initialization state of a delegated buffer

**IDL-016** MUST: Every delegated buffer type declares its **initialization state**, and the state rides the message type and the manifest's import and export tables.
· Accept: no delegated buffer arrives without a declared initialization state, and a copy-once parser writes its fixed destination buffer whole (R-05-124).
· Trace: [§3.4](#34-the-initialization-state-of-a-delegated-buffer), [§5](#5-worlds-manifests-and-resources)

### 3.5 The bounds, and what a magnitude is

**IDL-017** IS: Every composition magnitude of a declaration is a **field rather than a figure**: the number of operations an interface carries, the number of types, the number of fields of a record, the number of cases of a variant, the number of imports and exports of a world, and every declared bound of `TC-4` and `TC-5`.
· Accept: no figure of this kind is written in this document; each is a field of the declaration and of the generated artifact.
· Trace: [§2](#2-the-type-constructors), [§8](#8-declared-parameters)

**The register bounds values, not declaration size.** R-05-143 bounds recursive formers and R-12-012 bounds lists and strings. Neither limits the number of operations, types, fields or worlds in a declaration. IDL-017 follows the existing Gallina artifacts by recording those magnitudes as declaration fields.

### 3.6 The per-operation records

**IDL-018** MUST: Every operation variant of a declaration carries the per-variant record R-12-101 requires, as a **declaration form with one field per member of that entry's list and no values**.
· Accept: R-12-101 states the list and this document states only the form; a generated interface artifact carries the record with its composition-time values, and the composition proves the joint bound that entry requires.
· Trace: [§3.6](#36-the-per-operation-records), [§4](#4-the-wire-format-mapping), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

**IDL-019** MUST: Every cancellable operation declares the cancellation points, commit point, cleanup bound, DMA-quiescence rule, and maximum time to terminal completion R-12-097 requires, and an operation carrying no such declaration is **non-cancellable**.
· Accept: the declaration form exists in the profile and its absence is a property of the operation rather than an omission the generator repairs; deadlines are drawn from the interface's finite deadline classes.
· Trace: [§3.6](#36-the-per-operation-records), [§4](#4-the-wire-format-mapping)

---

## 4. The wire-format mapping

*R-12-013 designates this mapping as a crown jewel, recorded in row 3 of [the crown-jewel inventory](../assurance/crown-jewels.md). Independent review must assess the specification itself: a correct proof can still establish the wrong intended property (R-17-016).*

The mapping follows three register obligations:

- **Parsing.** Every attacker-facing wire format is parsed by a verified copy-once Narcissus parser and the parser proof is against the descriptor rather than against any prose (R-05-042, R-05-046). A descriptor arriving from another compartment is attacker-facing by R-12-008a's Byzantine-peer posture, which assumes no protocol compliance beyond admission of the typed binary.
- **Canonicity.** A descriptor whose encoding is ever an input to a signature, a hash used as a name, a content address, a cache key, or an equality test carries a machine-checked canonicity theorem and admits no encoding slack (R-05-051a, R-05-051b), and a format that cannot carry one is refused that role rather than used with a caveat (R-05-051c).
- **Transport.** The transport is the register's [§12](../requirements-register.md#12-system-servers) ring data plane, handles travel out of band, and ring pages are mapped without capability-store permission (R-12-005 through R-12-009, R-12-091, R-12-092).

### 4.1 The standing position

**IDL-020** MUST: The mapping is authored to R-05-051b's no-slack rule **whole**, whether or not a given encoding sits on an identity-bearing path: one admissible length form, one presence encoding per optional field, fixed field order, no free padding, no reserved bits, and no accept-and-ignore field.
· Accept: no value of any type [§2](#2-the-type-constructors) admits has a second admissible encoding under [§4](#4-the-wire-format-mapping); a non-canonical input is a decode failure and is never normalized into the canonical encoding of the same value.
· Trace: [§4.2](#42-the-encoding-per-constructor), [§8](#8-declared-parameters)

**IDL-021** MUST: Every descriptor generated from this mapping carries an R-05-051a **canonicity theorem** beside its Narcissus correctness pair.
· Accept: the theorem quantifies over the whole admissible language rather than a corpus, and the correctness pair alone is never cited for it, the two directions being separate theorems.
· Trace: [§4.1](#41-the-standing-position), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over), [§8](#8-declared-parameters)

**Whether the mapping is on an identity-bearing path is undecided by the register**, and IDL-020 takes the stronger reading rather than waiting for the answer. R-13-003 puts the capability manifest's interface descriptor of the register's [§12](../requirements-register.md#12-system-servers) inside the content-addressed admitted artifact, which makes that descriptor's own encoding look identity-bearing; R-05-051c's enumerated site list names the pack reader, the typed manifest, the content address and the deterministic-reuse key and does not name a live IDL call. [§8](#8-declared-parameters) carries the reading and what taking the weaker one would have bought.

**IDL-022** MUST: Every descriptor of this mapping is parsed by a verified copy-once Narcissus parser generated from the type source, and no parser for it is hand-written.
· Accept: the descriptor is an output of [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)'s generator rather than an artifact authored beside it; the set of hand-written attacker-facing parsers over this mapping is empty.
· Trace: [§4.1](#41-the-standing-position), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

### 4.2 The encoding, per constructor

**The wire encoding is packed; alignment belongs to the destination buffer.** The copy-once parser initializes that buffer whole (R-05-124), so wire padding is unnecessary and would violate R-05-051b's no-slack rule. Multi-byte scalars are little-endian, matching the machine. This profile chooses the byte order in [§8](#8-declared-parameters); R-05-051b requires a single form without choosing an order.

| Id | Constructor | Encoding |
| --- | --- | --- |
| `WF-1` | `TC-1` fixed-width integers | the declared width in bytes, little-endian, two's complement for the signed forms, no padding before or after |
| `WF-2` | `TC-2` `bool` | one byte, `0` or `1`; any other byte is a decode failure |
| `WF-3` | `TC-3` `char` | four bytes, little-endian, an unsigned Unicode scalar value; a surrogate code point or a value above the scalar range is a decode failure |
| `WF-4` | `TC-4` `string` | a length in the declared bound's width, then exactly that many bytes of the declared encoding; a length above the bound, and any sequence the declared encoding does not admit, is a decode failure |
| `WF-5` | `TC-5` `list<T>` | a count in the declared bound's width, then exactly that many `T` encodings back to back; a count above the bound is a decode failure |
| `WF-6` | `TC-6` `tuple`, `TC-7` `record` | the members in declaration order, no tag, no count, no interior padding |
| `WF-7` | `TC-8` `variant`, `TC-9` `enum` | a case index in the declared discriminant width, first, then the case's payload where it has one; an index at or above the declared case count is a decode failure |
| `WF-8` | `TC-11` `option<T>` | discriminant `0` and no payload bytes, or discriminant `1` and `T`'s encoding; there is no second presence encoding |
| `WF-9` | `TC-12` `result<T, E>` | discriminant `0` and `T`'s encoding, or discriminant `1` and `E`'s encoding |
| `WF-10` | `TC-10` `flags` | a bit field of the declared width, bits in declaration order; every bit above the declared flag count is zero and a set one is a decode failure |
| `WF-11` | `TC-13` `resource`, data-plane reading | a session-table index of the declared index width, plus offset, length, direction, and declared content type (R-12-092) |
| `WF-12` | `TC-13` `resource`, control-plane reading | no wire bytes: the capability travels out of band and the encoding carries nothing that names it (R-12-006, R-12-007) |
| `WF-13` | `TC-14` `borrow<T>` | the data-plane reading of `WF-11`, valid for one operation, revoked with the session generation (R-12-099) |

**IDL-023** MUST: A **length form is one form.** The width of every length and count field is the smallest of one, two, or four bytes that holds the declared bound, and the width of every discriminant is the smallest of one, two, or four bytes that holds the declared case count.
· Accept: no declaration admits two spellings of one length; the width is a function of the declared bound alone and is recorded in the generated artifact. The ladder and its four-byte ceiling are this document's ([§8](#8-declared-parameters)): R-12-012 requires an explicit bound and fixes no width, so a declarable bound at or above 2^32 is outside this profile until an amendment adds a rung.
· Trace: [§4.2](#42-the-encoding-per-constructor), [§8](#8-declared-parameters)

**IDL-023a** MUST: An operation's declared parameter and result values ride the wire in exactly two places. A value R-12-092's enumeration admits as a descriptor member is encoded by the row of [§4.2](#42-the-encoding-per-constructor) IDL-053 names for its kind; **every other value is the payload of a delegated buffer** whose reference the descriptor carries, and a buffer payload is encoded by [§4.2](#42-the-encoding-per-constructor)'s rows exactly as a descriptor member is.
· Accept: no declared parameter or result type of an admitted operation is without a place on the wire, and no row of [§4.2](#42-the-encoding-per-constructor) encodes nothing; an aggregate or a variable-length former is a buffer payload rather than a descriptor member, which is R-12-092's own enumeration read as a placement rather than as a deletion, and IDL-016's initialization state is the buffer's own declaration. That reading is a decision and not a sentence read out of that entry, and [§8](#8-declared-parameters) carries it.
· Trace: [§4.2](#42-the-encoding-per-constructor), [§4.3.2](#432-the-descriptor-and-the-completion), [§3.4](#34-the-initialization-state-of-a-delegated-buffer), [§8](#8-declared-parameters)

**IDL-024** MUST: Every descriptor variant of one interface encodes to **exactly** that interface's declared descriptor size, a variant shorter than the slot being followed by a declared zero fill.
· Accept: a fill byte that is not zero is a decode failure, so the fill is not free padding and carries no value; the descriptor size and alignment are composition-time constants of the generated interface artifact (R-12-091). That a short variant is filled rather than length-prefixed, and that the fill byte is zero, are this document's ([§8](#8-declared-parameters)), R-12-091 fixing the slot size and saying nothing about what a short variant leaves in it.
· Trace: [§4.2](#42-the-encoding-per-constructor), [§4.3](#43-the-ring-schema-and-its-lifecycle), [§8](#8-declared-parameters)

**IDL-025** MUST NOT: No field of any encoding under [§4](#4-the-wire-format-mapping) is a path, a raw address, a capability encoding, an executable name, a recursive value, or an unbounded collection.
· Accept: no descriptor field is dereferenceable as an address (R-12-006), and rings carry indices and never capabilities (R-12-007); this is R-12-092's own refusal decided over [§2](#2-the-type-constructors)'s closed constructor set.
· Trace: [§4.2](#42-the-encoding-per-constructor), [§2](#2-the-type-constructors)

**IDL-026** MUST NOT: There are **no reserved bits and no reserved fields**. A field a later interface version adds produces a **new declaration**, and so a new content address under IDL-036, never a reserved bit spent; a change to [§4](#4-the-wire-format-mapping)'s own encoding is separately an amendment under IDL-003.
· Accept: an unknown tag or a reserved flag produces one of R-12-093's defined refusal completions rather than a fallback interpretation (R-12-092); a skeleton generated from the old declaration does not match one generated from the new, IDL-046 deciding matching on the recorded content address.
· Trace: [§4.2](#42-the-encoding-per-constructor), [§1.3](#13-what-the-freeze-is-as-an-act), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

### 4.3 The ring schema and its lifecycle

**IDL-027** IS: The common ring schema and lifecycle R-12-091 through R-12-101 state are **content of this mapping** and not a second normative ring-semantics artifact beside it. [§4.3](#43-the-ring-schema-and-its-lifecycle) is where that schema lands.
· Accept: this is R-12-091's own acceptance criterion, which puts the schema inside the mapping rather than in a second normative ring-semantics artifact beside it; the entries R-12-091 through R-12-101 are what that criterion reads and no third artifact of this repository restates them normatively.
· Trace: [§4.3](#43-the-ring-schema-and-its-lifecycle)

**IDL-028** MUST: A descriptor is a member of its interface's closed variant under `TC-8`, and a completion carries a status from R-12-093's closed common set, which that entry states and this document cites.
· Accept: an interface refines the statuses with a closed operation-specific result variant under `TC-8` and cannot alter their lifecycle meaning; no requirement here restates the status set, the figure being one entry's to state and every other site's to cite (R-05-152).
· Trace: [§4.3](#43-the-ring-schema-and-its-lifecycle), [§3.2](#32-the-relevance-grade)

**The register owns the membership of every enumeration below and this section owns the encoding and the declaration form.** Where a requirement here says *the members that entry enumerates*, that is deliberate: a list written twice is a list free to drift, and [§9](#9-what-holds-this-document-and-what-nothing-holds)'s closing paragraph states the rule this section keeps.

**[§4.3](#43-the-ring-schema-and-its-lifecycle)'s obligations are numbered IDL-050 through IDL-068 and the numbers are not in document order.** Identifiers are permanent under the normative form above and are never renumbered, so a block whose numbers sit apart from its position keeps them. The section is the order; the number is only a name.

#### 4.3.1 What a ring declaration declares

**IDL-050** MUST: Every ring instance declares the composition-time constants R-12-091 enumerates, as fields of the declaration with no value fixed here.
· Accept: the constants appear in the generated interface artifact; capacity is an admission parameter rather than a runtime negotiation (R-12-095), and no figure of this document states one.
· Trace: [§4.3.1](#431-what-a-ring-declaration-declares), [§3.5](#35-the-bounds-and-what-a-magnitude-is)

**IDL-051** MUST: A ring header is exactly the header words R-12-091 names, in that entry's own order, and carries nothing else. Which of them are R-12-008a atomics and which is immutable between reinitializations is that entry's own division and is not restated here.
· Accept: a header carrying a word R-12-091 does not name, a counter, or a flags cell is not this schema's header, so the count is that entry's and moves with it; [§4.2](#42-the-encoding-per-constructor)'s packed rule does not apply to the header, whose cells are separately addressed atomics rather than fields of one encoding.
· Trace: [§4.3.1](#431-what-a-ring-declaration-declares)

**IDL-052** MUST: Indices are interpreted modulo the declared capacity, with sequence information distinguishing full from empty, and **no implementation infers validity from descriptor contents**.
· Accept: this is R-12-091's own criterion; a reader that decides occupancy by inspecting a slot rather than by reading the indices is refused.
· Trace: [§4.3.1](#431-what-a-ring-declaration-declares)

#### 4.3.2 The descriptor and the completion

**IDL-053** MUST: A descriptor carries exactly the members R-12-092 enumerates, each encoded by the row of [§4.2](#42-the-encoding-per-constructor) its kind names: the operation tag and the flag set by `WF-7` and `WF-10`, the request identifier and the operation-specific scalars by `WF-1`, each buffer reference by `WF-11`, and the deadline by `WF-8` over the interface's finite deadline classes.
· Accept: no member is encoded by a row [§4.2](#42-the-encoding-per-constructor) does not carry, and IDL-025's refusal decides every field kind R-12-092 forbids.
· Trace: [§4.3.2](#432-the-descriptor-and-the-completion), [§4.2](#42-the-encoding-per-constructor)

**IDL-054** MUST: The server validates bounds, permissions, direction, content type, and generation against the pre-delegated session table **before** the operation becomes eligible to execute, and a validation failure produces one of R-12-093's defined refusal completions rather than a fallback interpretation.
· Accept: the obligation is the receiver's under [§3.3](#33-the-receiver-validation-obligation) and is never inherited from a sender's compliance; the generated artifact carries the marked fields as the obligations IDL-042 states.
· Trace: [§4.3.2](#432-the-descriptor-and-the-completion), [§3.3](#33-the-receiver-validation-obligation)

**IDL-055** MUST: Every accepted request receives exactly one terminal completion carrying the members R-12-093 enumerates, unless the session itself is torn down, which is that entry's own exception and is restated here only because a MUST written without it would be stronger than the entry this document is defective against.
· Accept: teardown is represented out of band by revocation plus a generation change, after which every formerly live request has that entry's own logical result, and not by a status; no separate server-unavailable status exists.
· Trace: [§4.3.2](#432-the-descriptor-and-the-completion)

#### 4.3.3 The lifecycle

**IDL-056** MUST: A request slot advances the monotone lifecycle R-12-094 states, in that entry's own order, and the successor relation is a **function**: each state has at most one successor and the last has none.
· Accept: the generated artifact carries the states and the successor relation emitted from R-12-094's own sentence rather than transcribed beside it, so a state added or reordered there moves the artifact.
· Trace: [§4.3.3](#433-the-lifecycle), [§4.3.6](#436-the-generated-interface-artifact)

**IDL-057** MUST: A malformed request moves from the submitted state directly to the terminal one without acquiring device authority or beginning payload mutation, which is the one admitted step past a successor.
· Accept: R-12-094 states that step; the generated artifact carries it as a second relation beside the successor function rather than as an exception inside it, so the successor function stays total in its own terms.
· Trace: [§4.3.3](#433-the-lifecycle)

#### 4.3.4 Capacity, notification, and batching

**IDL-058** MUST: Exhaustion is fail-closed on both sides. Submission against a full request ring has the sole typed result R-12-095 names, with no partial enqueue, and a server accepts a request only against completion capacity at least its maximum number of simultaneously accepted requests, established at composition.
· Accept: no terminal completion is dropped or overwritten to recover space; the typed result is relevance-graded under [§3.2](#32-the-relevance-grade) like every other fallible result.
· Trace: [§4.3.4](#434-capacity-notification-and-batching), [§3.2](#32-the-relevance-grade)

**IDL-059** MUST: The notification word is a **binary armed state with a defined reset** and no counter exists. The consumer drains within its admitted budget, arms the word, re-reads the producer index, and sleeps only if the recheck still shows no work.
· Accept: spurious and coalesced notifications are admitted and cost one bounded empty drain; the indices are the source of truth and the notification is a hint (R-12-096).
· Trace: [§4.3.4](#434-capacity-notification-and-batching)

**IDL-060** MUST: A batch is an amortization unit and never a transaction: every member validates, accepts, cancels, completes, and accounts independently, and **no descriptor names a predecessor or encodes cross-request control flow**.
· Accept: no field of [§4.2](#42-the-encoding-per-constructor) carries a predecessor's identity or a condition on another request's outcome, so within a batch the refusal is a property of the encoding rather than a rule a server enforces; the one field naming another request is IDL-061's cancellation target, which is a control-plane request of its own and is what R-12-097 requires rather than what R-12-098 forbids; publication and drain are bounded by the declared maximum batch size (R-12-098).
· Trace: [§4.3.4](#434-capacity-notification-and-batching), [§4.2](#42-the-encoding-per-constructor)

#### 4.3.5 Cancellation, generation, and DMA

**IDL-061** MUST: Cancellation is a typed control-plane request naming its target by generation and request identifier, and its race semantics are the deterministic answers R-12-097 fixes, decided by where the target stands against its declared cancellation and commit points.
· Accept: the answers are that entry's and are generated into the artifact from it; an operation carrying no cancellation declaration under IDL-019 is non-cancellable and the request answers accordingly rather than being refused as malformed.
· Trace: [§4.3.5](#435-cancellation-generation-and-dma), [§3.6](#36-the-per-operation-records)

**IDL-062** MUST: Every ring and descriptor is bound to a session generation that changes before any reuse across peer restart, device reset, or revocation, and no operation is replayed implicitly.
· Accept: no old-generation descriptor is accepted, indices and the notification word are reinitialized before the new generation is live, and an interface claiming idempotence names the operation subset, the stable request identity, the deduplication retention bound, and the duplicate-effect proof (R-12-099).
· Trace: [§4.3.5](#435-cancellation-generation-and-dma)

**IDL-063** MUST: Zero-copy DMA executes only through a session-table capability whose permissions match the descriptor's declared direction, with the complete extent validated before the transfer starts and never reinterpreted after; scatter and gather exist only as a bounded list under `TC-5` with a declared maximum segment count.
· Accept: no capability is retained past terminal completion, and the maximum segment count is a declared field of IDL-018's record rather than a figure of this document (R-12-100, R-12-101).
· Trace: [§4.3.5](#435-cancellation-generation-and-dma), [§3.6](#36-the-per-operation-records)

#### 4.3.6 The generated interface artifact

**IDL-064** IS: The **generated interface artifact** is what a ring-bearing declaration is compiled to. It carries three parts: [§6.2](#62-what-a-skeleton-contains)'s skeleton, the composition-time constants R-12-091 and R-12-101 name, and the conformance campaign R-18-037 requires.
· Accept: IDL-045's refusal of a proof is a property of the skeleton part and not of the artifact, whose campaign part is exactly the generated obligations that entry's criterion names.
· Trace: [§4.3.6](#436-the-generated-interface-artifact), [§6.2](#62-what-a-skeleton-contains)

**IDL-065** MUST: The two closed enumerations the artifact carries from the register, R-12-093's status set and R-12-094's lifecycle states, are **emitted from those entries** rather than transcribed into the generator or into the declaration.
· Accept: the register is the enumeration's one owner and the artifact is its second statement, generated; a member added at either entry moves the artifact's bytes, and a generator carrying its own copy of either list is a defect rather than a convenience.
· Trace: [§4.3.6](#436-the-generated-interface-artifact), [§9](#9-what-holds-this-document-and-what-nothing-holds)

**IDL-066** MUST: The conformance campaign is generated **from the artifact's own constants**, and every obligation it carries is decided by computation over those constants rather than by an authored proof.
· Accept: the campaign covers the cases R-18-037's criterion enumerates; a declaration whose constants do not satisfy an obligation fails to compile the artifact, which is the fail-closed reading of *no interface world declaring rings is admitted before its campaign runs*.
· Trace: [§4.3.6](#436-the-generated-interface-artifact)

**IDL-067** MUST: The declaration is the **one authored owner** of everything a composition fixes, and the artifact is a function of the declaration and of the register alone.
· Accept: no hand edit of the artifact survives, the artifact being regenerated and compared byte for byte; a fact stated in both the declaration and the artifact is stated once and generated once.
· Trace: [§4.3.6](#436-the-generated-interface-artifact), [§9](#9-what-holds-this-document-and-what-nothing-holds)

**IDL-068** IS: Two things this schema names are not emitted in this repository, and each is a limit of what exists rather than of the schema.
· Accept: the reference bindings are Gallina rather than systems-language, the implementation plan's [§0](../../PLAN.md#0-the-discipline-two-languages-two-golden-models) putting base components assigned to safe Rust in Gallina for the reference and no purecap backend existing; and the admission checker R-12-010 and R-18-037 both name does not exist here, so a generated artifact has an admission rule to satisfy and nothing to be admitted by. Neither limit is repaired by narrowing the schema.
· Trace: [§4.3.6](#436-the-generated-interface-artifact), [§7](#7-what-this-profile-does-not-carry)

---

## 5. Worlds, manifests, and resources

**IDL-029** MUST: A `world` maps to a **capability manifest**, and its home in the admitted artifact is R-13-003's capability manifest with its interface descriptor of the register's [§12](../requirements-register.md#12-system-servers).
· Accept: the manifest is generated from the world declaration; no manifest is authored beside the world it is the image of.
· Trace: [§5](#5-worlds-manifests-and-resources), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

**IDL-030** MUST: A world declares **import and export tables**, and those tables carry the cross-compartment edges the typed set leaves out.
· Accept: scope is per compartment, cross-compartment sentry edges stay outside the typed set, and the system call graph is the composition of per-compartment graphs with manifest edges (R-05-117); initialization state crosses on those tables (R-05-124).
· Trace: [§5](#5-worlds-manifests-and-resources), [§3.4](#34-the-initialization-state-of-a-delegated-buffer)

**IDL-031** MUST: A `resource` maps to a **capability**. The declaration states which of `TC-13`'s two readings a given occurrence carries, control-plane or data-plane, and the reading is a property of the field rather than of the constructor.
· Accept: a control-plane occurrence carries no wire bytes and a data-plane occurrence carries a session-table index ([§4.2](#42-the-encoding-per-constructor)); new authority arrives via control-plane IPC only (R-12-006).
· Trace: [§5](#5-worlds-manifests-and-resources), [§4.2](#42-the-encoding-per-constructor), [§8](#8-declared-parameters)

**IDL-032** MUST: An **object reference** is an out-of-band capability plus a typed metadata identity; an **intent** is a closed variant under `TC-8`; a **transformation** declares bounded input and output types, its resource limits, and its interface world.
· Accept: no desktop-specific wire protocol, open-ended intent string, or authority-bearing path is introduced, and all three ride this profile rather than a second one (R-12-013a).
· Trace: [§5](#5-worlds-manifests-and-resources), [§2](#2-the-type-constructors)

**IDL-033** MUST: A `package` is a name and a declaration set. Version ranges, feature gates, and conditional inclusion are absent: a world's import and export tables are literal.
· Accept: `TC-21`'s gates are deleted and no world declaration admits a union operator, so a world's edge set is decidable by reading the declaration rather than by resolving a set of conditions.
· Trace: [§5](#5-worlds-manifests-and-resources), [§2](#2-the-type-constructors)

**IDL-034** MUST: A type shared between interfaces is referenced rather than copied, and the reference names a declaration inside the same package.
· Accept: one type has one definition and every other statement of it is generated; a cross-package reference is an amendment rather than a resolution step.
· Trace: [§5](#5-worlds-manifests-and-resources), [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)

---

## 6. The generated artifacts, and the subset a Coq interface is stated over

**IDL-035** MUST: Marshalling, the verified parsers, and the Coq interface skeletons are **all generated from the same type source**.
· Accept: no artifact of the three is hand-written; a hand-written restatement held equal to a generated one by a rule is a finding rather than a repair, the fact having one owner.
· Trace: [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over), [§4](#4-the-wire-format-mapping)

**IDL-036** MUST: Every generated artifact records the profile version it was generated against and a **content address over the bytes of the declaration** it was generated from.
· Accept: an artifact carrying one without the other is refused by the admission checker; an edit to a declaration moves its content address, so an artifact generated before the edit and one generated after it are two artifacts to every consumer, and a profile version bump is an amendment under IDL-003 rather than a transparent regeneration. That a declaration is identified by a content address is this document's ([§8](#8-declared-parameters)): R-12-010's criterion decides matching and gives a declaration no identity.
· Trace: [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over), [§1.3](#13-what-the-freeze-is-as-an-act), [§8](#8-declared-parameters)

### 6.1 What has a Gallina image and what does not

| Constructor | Gallina image |
| --- | --- |
| `TC-1` fixed-width integers | one bounded numeric type per declared width |
| `TC-2` `bool` | the prover's own two-case inductive |
| `TC-3` `char` | a bounded numeric type carrying the scalar-value restriction as a proposition |
| `TC-4` `string`, `TC-5` `list<T>` | a list paired with a proof its length is at or below the declared bound |
| `TC-6` `tuple`, `TC-7` `record` | one record type, fields in declaration order |
| `TC-8` `variant`, `TC-9` `enum` | one closed inductive, one constructor per declared case |
| `TC-10` `flags` | one record of booleans, one field per declared flag |
| `TC-11` `option<T>`, `TC-12` `result<T, E>` | the two-case inductives, the second carrying its grade as a typing obligation on the generated elimination |
| `TC-13` `resource`, `TC-14` `borrow<T>` | an abstract index type with no elimination, so no proof reads a handle's representation |
| `TC-15` through `TC-21` | none: the constructors are deleted, so the image is empty by construction |

**IDL-037** MUST: The image is **total over [§2](#2-the-type-constructors)'s admitted and narrowed set**, so no declaration this profile admits has a part the generator cannot state.
· Accept: every row of [§2](#2-the-type-constructors) not marked `deleted` has a row above; a constructor added by amendment adds a row to both tables in the same act.
· Trace: [§6.1](#61-what-has-a-gallina-image-and-what-does-not), [§2](#2-the-type-constructors)

### 6.2 What a skeleton contains

**IDL-038** IS: A **Coq interface skeleton** is the generated Gallina artifact a Tier-1 proof is stated against. It contains exactly six things.
· Accept: the six are enumerated in IDL-039 through IDL-044 and a skeleton carrying a seventh, or missing one, is not this profile's skeleton.
· Trace: [§6.2](#62-what-a-skeleton-contains)

**IDL-039** MUST: The skeleton contains the **type images** of [§6.1](#61-what-has-a-gallina-image-and-what-does-not) for every type the declaration defines and every type it references.
· Accept: no image is authored beside the skeleton; the closure is over the declaration's own type graph, which `TC-18`'s deletion makes finite and acyclic.
· Trace: [§6.1](#61-what-has-a-gallina-image-and-what-does-not)

**IDL-040** MUST: The skeleton contains one **signature per operation**, over those images, with the operation's result type in its graded form.
· Accept: a signature names the operation's declared parameter and result types and nothing else; it carries no implementation and no proof.
· Trace: [§6.2](#62-what-a-skeleton-contains), [§3.2](#32-the-relevance-grade)

**IDL-041** MUST: The skeleton contains the **flow predicates** matching [§3.1](#31-the-flow-labels)'s labels, emitted by the generator rather than authored.
· Accept: a cross-domain server's Tier-1 proof includes flow theorems against those predicates (R-12-011); the predicates are stated over an arbitrary lattice until one is fixed ([§8](#8-declared-parameters)).
· Trace: [§3.1](#31-the-flow-labels), [§8](#8-declared-parameters)

**IDL-042** MUST: The skeleton contains the **receiver-validation obligations** [§3.3](#33-the-receiver-validation-obligation) declares, as hypotheses the Tier-1 proof discharges at the receiver.
· Accept: a marked field yields an obligation and an operation carrying IDL-015's empty claim yields the claim as a proposition rather than as nothing (R-12-012a).
· Trace: [§3.3](#33-the-receiver-validation-obligation)

**IDL-043** MUST: The skeleton contains the **per-variant record** IDL-018 declares, as a record of the composition-time constants R-12-101 names, so a conformance campaign generates its tests from the artifact's own constants.
· Accept: the record carries the values the composition fixed and the skeleton restates none of R-12-101's list as prose (R-18-037).
· Trace: [§3.6](#36-the-per-operation-records), [§6.3](#63-the-two-consumers-the-subset-must-be-adequate-for)

**IDL-044** MUST: The skeleton contains the **lifecycle statuses** as R-12-093's closed set cited rather than restated, and the interface's own refinement variant beside it.
· Accept: one closed inductive per set, generated from the register's enumeration through the declaration rather than transcribed into the skeleton.
· Trace: [§4.3](#43-the-ring-schema-and-its-lifecycle)

**IDL-045** MUST NOT: A skeleton contains no proof, no proof obligation of the implementation, no wire bytes, no ring buffer, no scheduling term, and no axiom.
· Accept: the skeleton is what a Tier-1 proof is stated *against* and never part of that proof; a skeleton carrying a `Parameter` or an `Axiom` is refused.
· Trace: [§6.2](#62-what-a-skeleton-contains)

### 6.3 The two consumers the subset must be adequate for

**IDL-046** MUST: The subset is adequate for the **admission checker's** criterion, which verifies each Tier-1 proof is stated against the matching skeleton (R-12-010).
· Accept: matching is decided on the recorded profile version and the recorded content address of IDL-036 rather than on a structural comparison of two Gallina terms, so a declaration edited in place is a different declaration to the checker and a proof stated against the superseded skeleton matches nothing.
· Trace: [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over), [§1.3](#13-what-the-freeze-is-as-an-act)

**IDL-047** MUST: The subset is adequate for **conformance among the generated client, server, parsers, and Coq interface skeleton**, which is R-18-037's campaign.
· Accept: the suite generates each interface world's tests from the artifact's own constants, and no interface world declaring rings is admitted before its campaign runs.
· Trace: [§6.3](#63-the-two-consumers-the-subset-must-be-adequate-for), [§3.6](#36-the-per-operation-records)

**Section 6.2 defines the skeleton's contents because the register leaves them unspecified.** R-12-010 requires a Tier-1 proof against *the matching skeleton*, and R-18-037 requires conformance among four generated artifacts, but neither defines that skeleton. Section 8 records its contents as this profile's own decision.

---

## 7. What this profile does not carry

**IDL-048** MUST NOT: This profile carries **no kernel ABI**. The kernel is not an IDL endpoint.
· Accept: R-07-031b closes the invocation list and states the figure, R-07-031a fixes the surface, and R-07-031 puts rich interfaces one layer up, in the register's [§12](../requirements-register.md#12-system-servers); this document cites those entries and restates neither the list nor the figure, an interface profile authored for servers being the wrong home for a syscall surface (R-12-013).
· Trace: [§7](#7-what-this-profile-does-not-carry)

**IDL-049** IS: The types of this profile are **documentation of the contract and never the contract**. Enforcement remains kernel capabilities plus CHERI plus the Coq specifications.
· Accept: no requirement of this document claims that a declared type enforces anything at run time; the wire-format mapping's obligations are discharged by the generated parser's proofs and by the Tier-1 proofs stated against [§6](#6-the-generated-artifacts-and-the-subset-a-coq-interface-is-stated-over)'s skeleton, not by the declaration.
· Trace: [§7](#7-what-this-profile-does-not-carry), [§4](#4-the-wire-format-mapping)

**Three further absences, each named so it reads as a boundary.**

- **No value of any composition magnitude.** IDL-017 makes every one a field, so no figure here is a number a later composition could contradict.
- **No admission checker, and no behaviour of one past what it matches on.** IDL-046 fixes that, on [§8](#8-declared-parameters)'s row: matching is decided on the recorded profile version and the recorded content address rather than on a structural comparison of two Gallina terms. Everything else about how a checker decides is unstated here. R-12-010 and R-18-037 both name that checker, and no artifact of this repository is it.
- **No marshalling, no parser, and no systems-language binding.** IDL-035 states what is generated and from what. One generator exists and reaches [§4.3.6](#436-the-generated-interface-artifact)'s interface artifact alone, emitting Gallina; the marshalling code, IDL-022's verified Narcissus parsers, and IDL-047's client and server bindings are obligations rather than files.

The [strict UTF-8 DFA](../../proofs/RuntimeBoundary.v#utf8_dfa_valid_equiv)
is the starting point for byte validation in the generated `WF-4` string codec.
The codec proof connects that check to the declared string bound, decoded scalar
sequence and copy-once parser.

---

## 8. Declared parameters

*These are the judgments this document takes that the register does not fix. Each has a value, a ground, and a stated way to be wrong. A parameter is here rather than inside a sentence of [§2](#2-the-type-constructors) or [§4](#4-the-wire-format-mapping) precisely because taking one by fiat would put a decision in an artifact the review gate does not audit, and collecting them is what makes each findable in one place.*

| Parameter | Value | Ground | What would change it |
| --- | --- | --- | --- |
| this document's version and amendment rule | version 1; a change to [§2](#2-the-type-constructors), [§3](#3-what-every-definition-carries) or [§4](#4-the-wire-format-mapping) is an amendment carrying a review-gate event | R-12-010 says fork-and-frozen and names no artifact, where R-05-135a pins the language document by name and R-05-135b makes its bump a gate event | a register act pinning this document by name, which is what would make IDL-003 bind anything but this document |
| the start-from's name | WIT, at `design/mvp/WIT.md` of `WebAssembly/component-model` | the specification's [§12](../spec.md#12-system-servers-contained-outside-the-tcb) prose and [inspirations.md](../background/inspirations.md) say WIT-derived; neither is the audited artifact, so naming it is a maturity claim under R-18-001a with no register owner | a register act naming the start-from, or a reading that finds the fork is of something else |
| the edition the fork is cut from | the reading of 2026-08-31; the upstream publishes no release and the document states no version of itself | measured at the upstream rather than characterized: the release list is empty and the specification carries no version line | pinning the upstream as a submodule, which would fix the edition as an object id a rule could hold, at the cost of a gitlink and its pin row |
| the constructor set of [§2](#2-the-type-constructors) | closed at `TC-1` through `TC-21` | R-12-012 restricts without enumerating, so nothing the gate audits closes the set | a register act enumerating it, in the shape R-07-027a used to close the object inventory before an artifact could be authored against it |
| floating point | `TC-20` deleted | IEEE-754 gives NaN a payload field and zero a sign, so one value has many encodings, which is exactly the slack R-05-051b forbids of any descriptor on an identity-bearing path; IDL-020 takes that rule whole | a register act admitting a float type together with the canonical subset it is restricted to, or a decision that bit-pattern equality is the equality on the identity-bearing path, at which point each encoding is a distinct value. The arm not taken forfeits a direct declaration of a measured quantity: an interface that needs one declares a scaled integer pair and states the scale |
| the `string` encoding, and what its bound counts | UTF-8; the bound counts bytes of the encoded form; an over-long, ill-formed, surrogate-encoding or out-of-range sequence is a decode failure and is never replaced | R-12-012 requires an explicit bound and says nothing about the encoding, and UTF-8 admits over-long encodings of the same scalar, which R-05-051b's one-admissible-form rule reaches | a register act fixing the encoding, or a declaration that the bound counts scalar values, which would make the encoded length a computed rather than a declared quantity |
| which result type carries the grade | every result type at its own definition, the common status set and each operation-specific refinement variant alike; a refinement inherits nothing | R-18-016 places the declaration at the definition and R-12-093 makes a refinement its own closed variant, hence its own definition | a register act stating that a refinement inherits the common set's grade, which would remove the declaration from every refinement and put it on one |
| the grade's wire consequence | none: no field of [§4](#4-the-wire-format-mapping) encodes the grade | R-18-016 places the grade at the definition and R-05-097 makes it a typing property; a grade on the wire would be a field IDL-020 then has to admit no slack in, bought for no decided reader | a register act making the grade observable to a peer, which is the only reading that would need it encoded |
| the flow-label lattice | not invented here: the labels are declared per type and the obligations are stated over an arbitrary lattice | R-07-025 and R-08-024 make the composed graph the lattice's owner and fix it at build, and neither they nor R-12-011 enumerate a label set, an order or a join; the security policy model that would is `CJ-NI`, row 2 of the crown-jewel inventory, reading `not authored` | authoring `CJ-NI`, or a register act enumerating the lattice; either would let IDL-041's predicates be stated over a fixed set rather than a parameter |
| the label's wire consequence | none: no field of [§4](#4-the-wire-format-mapping) encodes a label | R-07-025 fixes the lattice with the composed topology at build and R-08-024 makes the fixed graph fix it, so a label is a composition-time attribute and a wire field carrying one would have no peer entitled to set it; R-12-011 requires the labels and says nothing about the wire, so declining the field is a decision rather than a reading | a register act making a label observable to or settable by a peer, which is the only reading that would put one in [§4](#4-the-wire-format-mapping) and oblige IDL-020's no-slack rule over it |
| the byte order of multi-byte scalars | little-endian | no entry fixes a byte order, and R-05-051b requires one admissible form, which either order satisfies equally, so the choice is free and taking it is what makes the form one; little-endian is the machine's own, so a copy-once parser's destination buffer needs no swap | a register act fixing the order, or a peer that is not this machine, at which point the swap is stated once at the mapping rather than per field |
| the width ladder of every length, count and discriminant | the smallest of one, two or four bytes that holds the declared bound; no eight-byte rung | R-12-012 requires an explicit bound and fixes no width, and IDL-020's one-form rule needs the width to be a function of the bound alone; the ceiling puts every declarable bound below 2^32 | a register act fixing the widths, or a declaration needing a bound at or above 2^32, which adds a rung and moves every generated width function |
| where an operation's declared values ride | a value R-12-092's enumeration admits is a descriptor member; every other value is the payload of a delegated buffer whose reference the descriptor carries, encoded by [§4.2](#42-the-encoding-per-constructor)'s rows exactly as a member is | R-12-092 enumerates what a descriptor carries and says nothing about where a value outside that enumeration rides or how a buffer payload is encoded, so reading the enumeration as a placement rather than as a deletion is a decision; taking it as a deletion would refuse every operation whose parameters are not all descriptor members, which is most of them | a register act stating where a non-descriptor value rides, or the deletion reading, which removes IDL-023a and refuses those operations instead of placing them |
| what a short descriptor variant leaves in its slot | a declared zero fill to the interface's declared descriptor size, checked rather than ignored | R-12-091 makes the descriptor size a composition-time constant and says nothing about a variant shorter than it; a fill nobody reads is exactly the free padding R-05-051b forbids, so the fill is checked and a non-zero fill byte is a decode failure | a register act stating the slot discipline, or a variable-size slot, which removes the fill and puts a length in the ring's own header |
| how a generated artifact names its declaration | a content address over the declaration's bytes, recorded beside the profile version | R-12-010's criterion decides matching between a Tier-1 proof and *the matching skeleton* and gives a declaration no identity; a name and a profile version do not move when a declaration is edited in place, so matching would admit a proof stated against a superseded skeleton | a register act naming the declaration's identity, or an admission checker comparing two Gallina terms structurally, which IDL-046 declines |
| the mapping's membership in the R-05-042 wire-format inventory | stated here as attacker-facing and owing a Narcissus descriptor; the inventory row is not written | R-12-024f puts translator content formats in that inventory and R-05-046 makes each descriptor its own crown jewel; the mapping is crown-jewel row 3 under `CJ-IDL` rather than row 10 under `CJ-FORMAT` | a crown-jewels and register act adding the descriptor to row 10, which would confer separately on it |
| whether the mapping is identity-bearing | the stronger reading: IDL-020 admits no slack anywhere, whether or not a given encoding feeds an identity | R-13-003 puts the interface descriptor inside the content-addressed manifest, which makes that descriptor look identity-bearing; R-05-051c's enumerated site list does not name a live IDL call | a register act deciding the reading. Taking the weaker one would have bought encoding slack on the call path and a second audit at every site that later became identity-bearing |
| the receiver-validation vocabulary | a per-field marker, plus a per-operation claim where an operation marks none | R-12-012a says the IDL declares *which received values* carry the obligation, which is per value, and requires the empty case to be a claim the checker reads | a register act fixing the form as a per-operation clause or as a type of its own, either of which would move IDL-014's granularity |
| `resource`'s two readings | one constructor, two declared readings, the reading a property of the field | R-12-010 maps resources to capabilities and R-12-006 with R-12-007 admit only session-table indices on the data plane, and no entry says whether that is one constructor or two | a register act splitting it, which would make `TC-13` two rows and `WF-11` and `WF-12` two constructors rather than two readings |
| declaration magnitudes | every one a field, no figure stated | R-05-143 and R-12-012 bound values and nothing bounds a declaration, so a declaration's size is a composition magnitude with no owner | a register act bounding a declaration, in the shape R-15-014a uses for a frozen-but-unvalued parameter |
| the Coq subset's boundary | [§6.2](#62-what-a-skeleton-contains)'s six contents, and no seventh | R-12-010's criterion requires a Tier-1 proof to be stated against the matching skeleton and R-18-037 requires conformance among four generated artifacts, and no entry says what a skeleton contains | a register act stating the skeleton's content, which is the act that would make [§6.2](#62-what-a-skeleton-contains) a reading rather than a decision |

---

## 9. What holds this document, and what nothing holds

`tools/check.py` applies the corpus checks listed in [the rule registry](../../tools/check-rules.md), including reference, link, table and encoding checks. Those checks validate structure and selected cross-artifact agreements; they do not establish that this profile specifies the right behavior.

The [ring emitter](../../tools/vos/cli/ring.py) implements this profile. An encoding disagreement requires repair to the emitter because [§4.2](#42-the-encoding-per-constructor) defines the encoding (R-15-001a). Two rules check different relationships:

- **K-89** regenerates the [interface artifact](#436-the-generated-interface-artifact) from the declaration and the register entries the emitter reads, then compares the bytes. It does not compare the emitter with this profile or judge the ring obligations in [§4.3](#43-the-ring-schema-and-its-lifecycle).
- **K-99** compares the emitter with three profile definitions: IDL-023's width ladder, IDL-053's descriptor-member encoding assignments in both directions, and the widths of `WF-11`'s buffer-reference members. The ladder is recomputed from the stated rungs, so adding an unsupported rung produces a finding.

K-99 does not cover the completion's encoded size: R-12-093 defines its members, and IDL-055 assigns them no encoding rows. Nor does it detect a new member added to `WF-11`'s prose sentence. Other encoding rows are checked only where IDL-053 assigns a width the emitter uses; `WF-2` through `WF-6`, `WF-9`, `WF-12` and `WF-13` have no such comparison. The constructor set in [§2](#2-the-type-constructors) and the rules in [§4.1](#41-the-standing-position) also have no independent artifact to compare. These boundaries still require R-05-150's independent review.

Register-owned enumerations are cited here and read by generators rather than copied into prose. IDL-053 must name R-12-092's descriptor-member kinds to assign their encoding rows. K-99 checks that assignment against the emitter, but does not establish that the assignment covers the register's current member set; that relationship remains an independent-review duty.
