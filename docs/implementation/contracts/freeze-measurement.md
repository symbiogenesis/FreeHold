# The Profile-Freeze Measurement Contract

This contract defines how to measure the composed image for the final profile freeze. The [requirements register](../../requirements-register.md) governs the decisions and their order. R-15-014a limits what may change after the provisional freeze.

The [implementation plan](../../../PLAN.md#the-profile-freeze-measurement-instrument) assigns this specification to M0 (R-18-003b). M1.8a delivered the analyzer. M1.8b connects the backend's [provenance records](#4-the-emitter-provenance-schema) and the composer's outputs, runs the sweep and publishes the report.

## Why this document exists

The provisional profile lets the backend and Sail model proceed before measurement (R-18-003a). The proof uses the final profile. Its delta is closed at nine enumerated items. **Six of the nine are measured against generated output** from the backend and composer (R-18-003c). The remaining three are re-derived at that same act using [separate hardware measurements](#10-what-this-contract-does-not-decide-and-what-it-owes-elsewhere).

Fix the corpus, baseline and thresholds before measuring a candidate. Each decision shows the arithmetic for derived thresholds. The [declared parameters](#8-declared-parameters) collect the remaining choices.

- Measure the [composed image](#3-the-composition-recipe). Merging functions changes the histogram and can remove call sites (R-13-010b, R-13-010e, R-15-036i).
- Select a dictionary from each variant's own histogram. Report hit rates by operand class (R-15-036k).
- Count actual encoded bytes (R-15-036g). Compare the observation with the slot and packing models (R-15-036h, R-15-036j). A residual outside tolerance flags the model and does not by itself invalidate the freeze.

---

## 1. The measured act: what is decided, and in what order

The Instrument column maps each in-scope item to a [decision](#6-the-decisions). The [freeze gate](#9-the-freeze-gate) checks the Order column against R-15-036i and R-15-036p.

| Delta item (R-15-014a) | Governing | Instrument | Order |
| --- | --- | --- | --- |
| (i) realized dictionary size, entry selection, site-varying policy | R-15-036i, R-15-036k | FD-1 | 2, and again as the closing pass |
| (ii) bundle, header, and slot widths | R-15-036a | FD-2 | 2, jointly with FD-1 |
| (iii) call and global-address materialization form, and any absolute form's reachable region | R-15-036l | FD-4 | 3, jointly with FD-3 |
| (iv) the bitfield pair's specifier form, its insert form, and whether the pair is carried | R-15-067d | FD-5 | 4 |
| (iv, continued) the one further code-size candidate weighed in the same act | R-15-067e | FD-6 | 4 |
| (v) the capability indexed load and store's scale immediate | R-15-007g | FD-7 | 4 |
| (vi) frozen fusion-set membership | R-15-031a | FD-8 | 4 |

The report also includes two supporting measurements outside the delta.

| Instrument | Governing | Why it is here | Order |
| --- | --- | --- | --- |
| FD-3, outlining and tail merging | R-15-036o, R-15-036p | sets the baseline and measures the joint effect with FD-4 | 1 |
| FD-9, `rcstep` | R-15-067h, R-15-238c | compares worst-case cycles per frame on a separate corpus | 4, independent |

Measure FD-3 first because outlining changes every later byte comparison, including the joint comparison with FD-4. Sweep FD-1 and FD-2 together because the slot geometry affects dictionary capacity and packing. With that configuration fixed, measure FD-4 through FD-8 independently against the same baseline. Record the order for `G-6`.

Follow the [composition recipe](#3-the-composition-recipe) for every variant. Within each build, merge (S3) and link (S5) before selecting the dictionary (S6). Select the final dictionary once more at the admitted configuration.

R-15-036n strikes single-check multi-register save and restore before the freeze. The report records the strike and its governing requirement, with `n/a` in every byte and cycle column. Measuring the candidate requires an amendment under R-18-034. The freeze gate rejects a row with measurements. [Freeze gate](#9-the-freeze-gate)

FD-8 supplies the emitted adjacency histogram for the hardware design-space exploration, which decides fusion-set membership as a composition-time parameter under R-15-031a. [Hardware design](../../spec.md#15-hardware-platform) · [Measurement boundary](#10-what-this-contract-does-not-decide-and-what-it-owes-elsewhere)

---

## 2. The corpus

Each corpus member is a named, hashed, reproducible input to at least one decision. Version the manifest as a whole. Its identity hashes every member's hash together with the [recipe's pins and tool versions](#3-the-composition-recipe).

| Id | Member | Produced by | Pinned by | Feeds |
| --- | --- | --- | --- | --- |
| `FM-1` | the composed base image, position-fixed, over the first-release roster | M1.4′'s image composer, after the [§10](../../spec.md#10-storage--state) and [§13](../../spec.md#13-packaging--supply-chain) levers | roster revision (R-18-004), backend commit, composer commit, provisional profile revision | FD-1, FD-2, FD-3, FD-4, FD-5, FD-6, FD-7, FD-8 |
| `FM-2` | generated UPER RRC codecs, encoder and decoder | the verified ASN.1 (X.691 UPER) to Narcissus front end over the published 3GPP modules (R-05-048, R-18-029) | 3GPP TS 38.331 edition, front-end commit | FD-5 |
| `FM-3` | generated IEI/TLV 5G-NAS codecs | the hand-written NAS grammar's generator (R-05-050, R-18-029) | TS 24.501 edition, grammar revision | FD-5 |
| `FM-4` | generated MMIO register accessors | the verified HAL's accessor generator over the attested devicetree (R-05-083, R-18-018) | devicetree revision, generator commit | FD-5, FD-7 |
| `FM-5` | the emitted call, prologue and epilogue, and global-address materialization sites | derived from `FM-1` by the provenance join of [§4](#4-the-emitter-provenance-schema), not separately built | `FM-1` | FD-3, FD-4 |
| `FM-6` | the decode conformance streams and their per-frame digests | the formally derived stream corpus of R-15-238d, at the tuples the media server is admitted at (R-15-238c, R-12-084b) | corpus revision, admitted-tuple table revision | FD-9 |

**Measure `FM-2` through `FM-4` in place whenever possible** (R-15-067d). A standalone build changes call sites, globals and the set of merged functions, which can change dictionary hit rates.

- For a component in the roster, select the sites in `FM-1` by provenance and report their count.
- Otherwise build the member separately and mark the result `standalone`.
- If neither is possible, [reject the report](#9-the-freeze-gate) under R-18-003c.

**`FM-5` uses `FM-1`'s hash and a selector.** The [provenance join](#the-join) identifies the sites for FD-3 and FD-4 without a separate build.

**`FM-6` measures cycles only.** Use the timing-annotated Sail model (M0.9) to measure each frame of a conformance stream. Record `n/a` in every byte column.

---

## 3. The composition recipe

Every byte measurement uses this ordered build. Record each step's inputs and outputs so the report identifies which step produced each artifact.

| Step | What it does | Governing | Recorded in the report |
| --- | --- | --- | --- |
| S1 | compile the roster to the **provisional** profile, one component at a time, with provenance sidecars on ([§4](#4-the-emitter-provenance-schema)) | R-15-014a, R-18-003a | backend commit, provisional profile revision, per-component source pins |
| S2 | whole-image **dead** elimination over the frozen component graph, typed callee sets, manifest and entry roots, and the capability-wiring table | R-13-010a | retained-closure size, roots count |
| S3 | whole-image **duplication** elimination: identical-function merging, link-time specialization of call sites the frozen graph fixes, and one shared service compartment in place of a per-consumer library | R-13-010b, R-13-010e | merged-function count, specialized-site count |
| S4 | **outlining and tail merging**, intra-compartment, over the admitted region classes of [§5](#5-admitted-region-classes) | R-15-036o | per-region-class admissions and refusals with reasons |
| S5 | **link and compose** the position-fixed image; resolve every call and global-address site under the variant's form selection | R-15-036l, main-spec [§13](../../spec.md#13-packaging--supply-chain) | image layout hash, reachable-region parameter where an absolute form is in force |
| S6 | **select the dictionary** over this variant's histogram, by the variant's selection policy | R-15-036i, R-15-036k | realized size, entries, policy, per-stratum hit rate |
| S7 | **encode** to the bundle format and hash the result | R-15-036a, R-15-036j | encoded bytes, bundles, slots, padding slots, escapes |

Apply these rules to every comparison.

- **Order.** Measure the combined effect of merging and encoding. Their savings overlap, so multiplying standalone gains overstates the result (R-13-010e, R-15-036i). Run S3 before S6. Run S4 before all byte decisions except its own (R-15-036p).
- **One change per variant.** Record the parameter ID and configuration diff. Only FD-1 with FD-2 and FD-3 with FD-4 may vary together. Declare these joint comparisons in the report.
- **Per-variant selection.** Record that S6 ran inside each variant. Reusing a baseline dictionary would score the candidate against a stale histogram.
- **Closing pass.** After the [decisions](#6-the-decisions), repeat the recipe at the admitted configuration. Freeze that pass's S6 dictionary for the proof and record its configuration hash in the dictionary block.

The [freeze gate](#9-the-freeze-gate) rebuilds each cited artifact from its pins and rejects the report if any hash differs.

Keep provisional images in a build tree inaccessible to signing and storage. They cannot be deployed or stored (R-18-003c). Only the final freeze commits the dictionary and capability format permanently (R-15-036i, R-15-007d).

---

## 4. The emitter-provenance schema

The backend labels operands and regions before assembly. The analyzer joins those labels to the link map and encoded image. The encoded bits alone cannot identify the construct that produced a materialization pair or a dictionary index.

### The record

Emit one sidecar record with each instruction in a stable, line-oriented or length-delimited stream.

```
site_id          stable within a compilation unit; the link map carries the same id
unit             compilation unit identity (source pin plus unit path)
compartment      the compartment the site lands in; outlining may not cross it
function         the enclosing function symbol before any merge
opcode           the canonical mnemonic emitted
operand_class    exactly one of OC-1 .. OC-5
producer         the pass and construct that emitted it (see below)
region_id        the outlining region this site belongs to, or none
region_class     exactly one of RC-1 .. RC-5, where region_id is set
ct_arm           set where the site lies on a secret-dependent arm under R-15-036f
knob             the variant knob whose setting caused this form, or none
```

`producer` names the pass and construct responsible for the site. Use a text label from the closed set the backend declares. Include that set in the report.

### Operand classes

Assign exactly one operand class to each emitted site. Report hit rates by class and by the site-invariant and site-varying groups required by R-15-036k.

| Id | Class | What is in it | Dictionary behaviour |
| --- | --- | --- | --- |
| `OC-1` | site-invariant, operand-free | register-register forms, `nop`, fences, and every instruction whose whole encoding recurs | hits, by construction |
| `OC-2` | site-invariant, immediate-bearing | recurring constant immediates: the stereotyped `csc cs_i, off(csp)` frame saves at recurring register-and-offset pairs, small constants, fixed field specifiers | hits where the exact instruction recurs, immediate included (R-15-036a) |
| `OC-3` | site-varying, PC-relative code displacement | `cjal` targets, forward and backward branch displacements | misses by construction |
| `OC-4` | site-varying, PC-relative data or global materialization | the `auipcc` plus `cincoffset` pair (R-15-031b) and any other displacement-bearing global reference | misses by construction |
| `OC-5` | site-varying, composition-time absolute | the absolute call and global-address forms, present only in FD-4's absolute variant | site-invariant *per target*: one entry serves every site calling one callee (R-15-036l) |

In FD-4, several sites may share one absolute target while requiring different PC-relative displacements. Report `OC-5` separately so those repeated dictionary hits remain visible.

### The join

Join sidecar records (S1 and S4), link map (S5) and encoded image (S7) by `site_id`. Report one row per emitted site with its class, final address, bundle, slot, index or escape status, and dictionary entry if used. The [gate](#9-the-freeze-gate) rejects any unmatched site or sidecar record because the mismatch distorts per-class counts.

---

## 5. Admitted region classes

FD-3 reports bytes and worst-case cycles for each admitted region class (R-15-036p). Outline only within a compartment. Exclude helpers that need their own frame because they would repeat the saves and restores the pass removes (R-15-036o).

| Id | Region class | Why it is a class of its own |
| --- | --- | --- |
| `RC-1` | frameless prologue and epilogue idioms: the stereotyped multi-register save and restore sequences | this is the class that struck the multi-register instrument (R-15-036n), so its measured yield is the evidence for that strike |
| `RC-2` | shared epilogues reached by tail merging | R-13-010b names tail merging beside outlining, and its cycle cost is a branch rather than a call and a return |
| `RC-3` | frameless straight-line sequences, no call, no frame | the general residual R-15-036o assigns to software |
| `RC-4` | capability-derivation idioms: bounds-then-use sequences around `csetbounds` | FD-6's counterfactual is exactly the sequence this class removes, so measuring them apart is what keeps the two from being counted twice |
| `RC-5` | wire-format and accessor inner sequences: the bitfield access loops of `FM-2` through `FM-4` | FD-5's counterfactual sits inside this class for the same reason |

**Four refusal reasons are enumerated.** Count each separately to distinguish a shortage of eligible sites from a low return on the transformation.

- **crosses a compartment**: a helper and every site calling it must lie in one compartment; cross-compartment sharing stays on R-13-010b's own terms (R-15-036o).
- **needs a frame**: the profitability rule above.
- **changes an interface**: the construction is rejected if a merge or an outlining changes a rooted symbol, capability edge, interface, or proof obligation (R-13-010a, R-13-010b).
- **on a balanced arm**: refuse a site marked `ct_arm` unless both arms receive identical transformations. The [constant-time check](../../spec.md#r-15-036f) compares **encoded bundle counts** (R-15-036f) and must run again on the merged image.

---

## 6. The decisions

Each decision specifies its corpus, unit, procedure, threshold, default and report columns. Print the thresholds in force in the report.

### FD-1 · The realized dictionary, its entry selection, and the site-varying policy

**Question** (R-15-036i, R-15-036k). The realized size N, the procedure that selects N entries from the composed image's histogram, and the policy for the site-varying class: selection by instance count alone, which admits single-use entries whenever indices remain, or a marginal-value rule reserving indices for recurring forms.

**Corpus and unit.** `FM-1` after S5. The measured unit is **encoded bits per instruction**, `encoded_text_bytes * 8 / instructions`, taken on the S7 output.

**Procedure.** Run S6 and S7 at each candidate N in the declared candidate set, under each of the two site-varying policies, at the FD-2 configuration under test. Count the fixed padding entry at index zero in N and select the other entries from the histogram. Report the full curve so the chosen point can be re-judged at an amendment.

**Threshold, derived.** The density claim is that the encoding recovers what excluding `C` costs, so acceptance is against the *optimistic* `C` counterfactual: R-15-036 sets it at 70% of the canonical stream, and the canonical stream is 32 bits per instruction, so the bar is **22.4 encoded bits per instruction** measured on `FM-1`. The pessimistic counterfactual, 75% and 24 bits, is reported beside it and is not the bar. A configuration failing the bar fails the density claim R-15-036 rests the `C` exclusion on, which is a finding against the profile and not a number to round.

The `FM-1` result applies only to the measurement corpus (R-18-003c). Shipped images use the frozen dictionary, but each has its own histogram and encoded density.

Use R-15-036k for the optimistic break-even in *p* and the [packing-corrected model](../../spec.md#r-15-036j) for the pessimistic value. Report both as diagnostics. Apply the threshold to measured bits per instruction and use the modeled value for the [residual check](#8-declared-parameters).

**Selection policy.** Whichever policy is realized, it is recorded with the freeze (R-15-036k). The report carries both policies' curves, because the difference between them is exactly the site-varying class's fate and that class is the density model's dominant risk factor.

**Headroom.** N is frozen with headroom and indices above the realized size trap (R-15-014, R-15-036i). The declared reserve is in [§8](#8-declared-parameters); the report carries allocated entries, reserved indices, and the trapping range.

**Default.** None. If no candidate N meets the threshold, report a failed freeze precondition.

**Columns.** `N`, `policy`, `entries_allocated`, `indices_reserved`, `instructions`, `bundles`, `slots_used`, `slots_padding`, `escapes`, `p_hit` per `OC-1` to `OC-5`, `p_hit_invariant`, `p_hit_varying`, `encoded_text_bytes`, `canonical_text_bytes`, `bits_per_instruction`, `bits_per_instruction_model`, `model_residual`, `lambda_realized`.

<a id="fd-2-bundle-header-and-slot-widths"></a>

### FD-2 · Bundle, header, and slot widths

**Capacity and identity checks.** Eight slots with four possible verbatim
escapes require 128 payload bits and eight start bits, so a 128-bit bundle
cannot carry them. Allocating one bit inside each 16-bit slot as a marker
would leave 30 payload bits for an escape. The declared sweep below uses
only geometries with room for both fields. The [feasibility controls](../../../tools/tests/test_dictionary_feasibility.py)
check the capacity bound and the frozen ROM identity. Moving an index
without changing the ROM changes the decoded word. The freeze may compare
candidate tables during selection. All later compositions encode against
the selected table, including index zero for the padding instruction.
The [profile](../../hardware/isa-profile.md#11-the-instruction-encoding)
gives the byte layout and entry refusals for the standalone decoder.

**Question** (R-15-036a). The bundle width, the header width *h*, and the slot count *k* at the reference instantiation of 128, 16, and 7, carried as a DSE parameter. This is the one structural item in the delta, and it allocates no opcode and changes no instruction semantics.

**Slot width.** A verbatim escape stores a 32-bit instruction in two slots, so `w >= 16`. A dictionary index needs `w >= log2(N)` bits. At most 2^16 entries are allowed. A wider slot would waste `2(w - 16)` bits per escape. Fix `w = 16` and sweep the [declared pairs](#8-declared-parameters) `(h, k)` with `bundle = h + 16k`. The header needs one start bit per slot, so `h >= k`.

**Corpus, unit, procedure.** Measure encoded bits per instruction on `FM-1` for every combination of `(h, k)`, FD-1 size N and selection policy. Run this joint sweep before FD-4 through FD-8.

**Threshold, derived.** Apply FD-1's density threshold. Within the declared indifference band among passing configurations, minimize realized padding λ. Break any remaining tie with the smaller bundle to reduce fetch size and waste at region boundaries.

**Default.** None. The reference geometry is a provisional compilation target (R-15-014a). Distinct bundle widths settle the last tie. If no configuration qualifies, report the same failed precondition as FD-1.

**Columns.** `bundle`, `h`, `k`, `w`, plus FD-1's columns at that configuration, plus `lambda_bound` = `(2 - p) / (k - 1)` and `lambda_realized`.

### FD-3 · Outlining and tail merging, on two axes

**Question** (R-15-036o, R-15-036p). Which admitted region classes the backend's outlining and tail-merging pass is enabled for. This is not a delta item; it is the transform that produces the corpus every other byte-axis decision is measured against, and it is the one code-size lever that **may not be settled on the byte column alone**.

**Corpus and unit.** `FM-1` and `FM-5`; bytes removed on the byte axis, and **worst-case cycles added** on the cycle axis, per region class.

**Procedure.** Build the baseline with S4 disabled and one variant per region class with only that class enabled. For each, take encoded bytes from S7 and worst-case cycles from the timing-annotated Sail model over every partition containing an outlined site. Cycles come from [§1](../../../PLAN.md#1-the-processor-the-fusion-soc-sail)'s Sail timing table; **host timing is inadmissible** anywhere in this report ([§0](../../../PLAN.md#0-the-discipline-two-languages-two-golden-models)), and the report records the model revision the cycles were taken from.

**Threshold, derived and hard.** A region class is admitted iff it removes bytes **and** no partition's admitted slot must widen to hold the new worst case. A partition's capacity is its slot width under the static cyclic executive (R-07-032, R-07-037), so WCET inflation widens a slot or does not fit rather than degrading smoothly (R-15-036p): the acceptance number is therefore **zero slot widenings**, which is derived from the schedule's structure and not a judgment this contract could soften.

**Joint measurement with FD-4.** R-15-036p states the arithmetic and this contract makes it a column set. For a region of *n* instructions at *m* site-invariant sites, the region costs *nm* slots inline, `n + m + 1` outlined under a composition-time absolute call whose one target is one shared dictionary entry, and `n + 2m + 1` outlined under a PC-relative one whose per-site displacement is a site-varying two-slot escape. A two-instruction region therefore pays from four sites under the absolute form and never under the PC-relative one, and the report carries the per-class `n`, `m`, and all three slot counts so that a reader can check the inequality rather than take the verdict.

**Default.** Region classes not clearing the threshold are disabled, and the disabled set is recorded: `FM-1` for every later decision is built with the admitted set and no other.

**Columns.** Per region class: `regions_found`, `regions_admitted`, refusal counts for each of [§5](#5-admitted-region-classes)'s four reasons, `sites_m`, `region_len_n`, `slots_inline`, `slots_outlined_abs`, `slots_outlined_pcrel`, `delta_bytes`, `delta_pct_encoded`, `wc_cycles_delta`, `slot_width_cycles`, `slot_headroom_cycles`, `slots_widened`.

### FD-4 · Call and global-address materialization form

**Question** (R-15-036l). Whether the emitted call and global-address-materialization forms are PC-relative or **composition-time absolute**, and, if absolute, the reachable code region its immediate can name.

**Corpus and unit.** `FM-1` and `FM-5`; encoded bytes, with the site counts of `OC-3`, `OC-4`, and `OC-5` beside them.

**Procedure.** Two variants over the FD-3-admitted baseline, differing in the form knob alone, each with S6 re-run: the absolute form makes one target one shared dictionary entry where every PC-relative displacement was a distinct miss, so the dictionary must be re-selected or the measurement scores the old histogram. Where an absolute form is under test, record the reachable-region parameter and the count of targets outside it that fall back to materialize-then-`cjalr`, since those sites are the form's real cost and are invisible in an aggregate byte figure.

**Threshold, declared: T-form.** An absolute form is admitted iff its byte delta against the PC-relative baseline is at least `T-form` of `FM-1`'s encoded text. The floor is low because the choice consumes no opcode space and adds no instruction: any absolute form admitted remains one canonical 32-bit instruction, and it adds no architectural state, no CSR, no `fence.t` flush-set member, and no target-membership structure (R-15-036l, R-15-036q).

**Default, from the register.** An immaterial measured delta **leaves the PC-relative forms in place** rather than carrying an absolute form on the argument alone (R-15-036l). The default is stated by the requirement, not chosen here.

**Columns.** `form`, `delta_bytes`, `delta_pct_encoded`, `reachable_region_bits`, `fallback_sites`, `oc3_sites`, `oc4_sites`, `oc5_sites`, `p_hit_varying`, plus FD-3's joint slot counts.

### FD-5 · The bitfield pair

**Question** (R-15-067d). Three decisions in one row: the field-specifier form, whether the two 6-bit immediates earn their encoding bits or a register-specified field suffices; whether the insert form `bfins` is carried; and whether the pair is carried at all.

**Corpus and unit.** `FM-1`, with `FM-2`, `FM-3`, and `FM-4` reported as separate strata, per R-15-067d's naming of them. Encoded bytes.

**Procedure.** Four variants over the FD-3-admitted baseline, each with S6 re-run: neither form; extract only; extract and insert with immediate specifiers; extract and insert with a register-specified field. The insert form's decision is **marginal, not joint**: it is admitted on its own delta *given* the extract form's admission, because the extract form collapses a shift-and-mask pair while the insert collapses a four-to-six-instruction sequence, and scoring them together lets the larger carry the smaller (R-15-067b).

**Threshold, declared: T-enc.** Each form is admitted iff its delta is at least `T-enc` of `FM-1`'s encoded text. The floor is the higher of the two because carriage spends custom opcode space, one Sail clause, one instruction-selection rule per production backend, and a review-gate rerun (R-15-067d, R-18-034).

**Default, from the register.** A measured delta immaterial against the [§15](../../spec.md#15-hardware-platform) capacity budget **drops the instruction at the freeze** rather than carrying it into the frozen profile on the argument alone (R-15-067d).

**A cycle term is recorded and not scored.** The insert form's dependent chain is longer than adjacent-pair fusion collapses; R-15-067b says explicitly that this is not what admits the instruction and is not scored, so the report carries the cycle column for the record and the verdict reads the byte column.

**Columns.** `variant`, `delta_bytes`, `delta_pct_encoded` on `FM-1` and per stratum on `FM-2` through `FM-4`, `sites_extract`, `sites_insert`, `specifier_form`, `wc_cycles_delta` (recorded, not scored), `opcodes_consumed`.

### FD-6 · The further code-size candidate

**Question** (R-15-067e). Whether a `csetbounds` taking a large immediate length, in CHERIoT's form, is carried. It is a candidate and not a commitment, and the recorded expectation is that it is dropped.

**Corpus, unit, procedure, threshold.** As FD-5, with two variants, and measured **against R-15-036p's outlined corpus** as R-15-067e requires: the sequences it would collapse are `RC-4`'s, which FD-3 has already had its chance at, so measuring against an un-outlined baseline would credit this instrument with the outliner's yield. `T-enc` applies, on the same ground.

**Default.** Dropped.

**Columns.** As FD-5, plus `rc4_regions_admitted` from FD-3, so the substitution is visible in the same row.

### FD-7 · The indexed load and store's scale immediate

**Question** (R-15-007g). Whether the shift amount in `cld rd, cs1[rs2 << imm]` and its store form earns its encoding bits, or an unscaled index suffices because element strides are known where the slot plan is decided (R-08-011).

**Corpus and unit.** `FM-1`, with `FM-4` as a named stratum, the accessor surface being where indexed access concentrates. Encoded bytes.

**Procedure.** Two variants over the FD-3-admitted baseline with S6 re-run: scaled and unscaled. Beside the byte delta the report carries the **fraction of indexed accesses whose stride is a slot-plan constant**, because that fraction is the register's stated alternative ground and a byte delta alone cannot distinguish "the scale is unused" from "the scale is used where a constant would have served".

**Threshold, declared: T-form**, the instruction being admitted either way and the choice spending bits inside an existing encoding rather than opcode space.

**Default.** The Sail clause states one form (R-15-007g); where the delta is immaterial the unscaled form is taken, being the smaller encoding and the smaller model.

**Columns.** `form`, `delta_bytes`, `delta_pct_encoded`, `indexed_sites`, `sites_stride_constant`, `immediate_bits`.

### FD-8 · Frozen fusion-set membership

**Question** (R-15-031a). Which pairs are in the frozen fusion set, selected against the instruction mix this profile emits and not inherited from the general RISC-V fusion literature.

**Measurement.** After S5, use the provenance join to count adjacent pairs actually emitted in `FM-1`. A disassembly pattern alone cannot establish their provenance. Send the histogram to the hardware design-space exploration for selection.

**Candidate floor.** Report pairs meeting the [declared adjacency share](#8-declared-parameters). The exploration decides admission. Freeze the selected set with the proof and list it in the timing-annotated Sail model without re-deriving certificates, WCET bounds or constant-time statements on its account (R-15-034).

**Columns.** Per candidate pair: `pair`, `adjacent_sites`, `share_of_static_pairs`, `legal_under_profile`, `admitted` (from the exploration, or `pending`).

### FD-9 · `rcstep` carriage, on the cycle axis

**Question** (R-15-067h). Whether the fixed-latency range-coder step is carried, decided by the same single measured act as the byte instruments but on the cycle axis: the decoder's worst-case cycles per frame over the conformance streams, set against the [§11](../../requirements-register.md#11-updates) slot the media server is admitted at and the ceiling that slot declares.

**Corpus and unit.** `FM-6`, the conformance streams at the admitted tuples (R-15-238d, R-15-238c). Worst-case cycles per frame, from the timing-annotated Sail model. Byte columns are `n/a` throughout, and the row is carried in **this** report rather than a second one ([§0](../../../PLAN.md#0-the-discipline-two-languages-two-golden-models)).

**Procedure.** Two variants of the decoder over the same streams, with and without the instruction, at the same VLEN and the same admitted worker set and frame pool (R-12-084b), with S6 re-run inside each variant as [§3](#3-the-composition-recipe) requires. The cycle axis does not exempt a variant: R-15-036e charges fetch by encoded bundle count, which the dictionary affects. Take the worst case per frame per tuple, not the mean: the quantity the slot is admitted against is a bound.

**Threshold, derived and categorical.** Carriage requires that the instrument **moves the admission outcome**: there is at least one tuple in the declared ceiling table that the without-variant refuses and the with-variant admits, its worst case fitting the declared slot. An instrument that does not move that bound is dropped at the freeze rather than carried on the argument alone (R-15-067h), and a percentage improvement that changes no tuple's admission is exactly that case, since decode capacity is a ceiling declared at composition and refused above rather than degraded through (R-15-238c).

**Default.** Dropped. Contention is recorded either way: `rcstep` competes for the same uncontended custom opcode space as R-15-007e, R-15-067a, and R-15-069a, so the opcode ledger of [§7](#7-the-report) carries it whether it is admitted or not.

**Columns.** Per tuple: `format`, `level`, `resolution`, `frame_rate`, `wc_cycles_frame_without`, `wc_cycles_frame_with`, `slot_width_cycles`, `ceiling_conforms_without`, `ceiling_conforms_with`, `admission_moved`; and `bytes` columns `n/a`.

---

## 7. The report

Publish the machine-readable record with the profile freeze. The [gate](#9-the-freeze-gate) reads that record. Generate the Markdown review copy directly from it.

### Blocks

| Block | What it carries |
| --- | --- |
| `manifest` | corpus id and hash, analyzer version, backend and composer commits, Sail model revision the cycles came from, provisional profile revision, thresholds-in-force with their values |
| `corpus` | one entry per `FM-` member: hash, producer, pins, `in_place` or `standalone`, or the roster ground that excludes it |
| `recipe` | one entry per step S1 to S7: tool version, input hash, output hash, and the step's own recorded quantities from [§3](#3-the-composition-recipe) |
| `provenance` | site counts for `OC-1` to `OC-5`, the two-way split, the producer enumeration, and the join residue, which must be zero |
| `regions` | one entry per `RC-` class: admissions, the four refusal counts, and the byte-and-cycle pair |
| `decisions` | one entry per `FD-` row: variants, each carrying the knobs it moves and whether S6 ran inside it, columns as [§6](#6-the-decisions) lists them, threshold applied, verdict, and for FD-3 the nil-row treatment of R-15-036n |
| `dictionary` | the frozen block from the closing pass: realized N, allocated entries, reserved and trapping indices, policy, per-stratum hit rate, and the configuration hash it was selected at |
| `opcode_ledger` | custom encodings consumed by each admitted instrument, encodings remaining, and the trapping range (R-15-014) |
| `residuals` | anything measured and not decided, including FD-8's pending admission, with the artifact that will decide it |

### Skeleton

Generate the complete record from [the instrument](../../../tools/quarantine/freeze-report.py), whose serialization supplies the field names and cell representation:

```console
python tools/quarantine/freeze-report.py --json --no-fixture
```

Absent producer values remain pending in this diagnostic record. `G-8` reads each variant's configuration diff and `G-13` reads its S6 record.

### Column conventions

- **A byte column is bytes of encoded text**, `FM-1`'s S7 output, never canonical bytes and never a file size. `canonical_text_bytes` is carried beside it for the `C` counterfactual and is labelled as such.
- **A cycle column is worst-case cycles from the timing-annotated Sail model**, with the model revision in the manifest. There is no host-timing column, and a report carrying one is rejected.
- **Use `n/a` for an inapplicable axis.** Blanks and dashes cannot distinguish missing measurements from inapplicable ones.
- **An aggregate hit rate is never carried alone.** `p_hit_aggregate` is present only in a row that also carries the stratified split, per R-15-036k.
- **Every delta is signed from the baseline**, positive meaning the candidate saves, and every percentage is against that row's baseline `encoded_text_bytes`, stated in the row rather than assumed.

---

## 8. Declared parameters

Record each value in force in the report's `manifest`. Flag any departure from the table.

| Parameter | Value | Ground | What would change it |
| --- | --- | --- | --- |
| `T-enc`, materiality floor for a choice consuming custom opcode space or adding an instruction | 0.5% of `FM-1` encoded text | carriage spends opcode space, a Sail clause, a selection rule per backend, and a review-gate rerun, so the win must be visible against the [§15](../../spec.md#15-hardware-platform) capacity budget rather than against measurement noise | a stated SRAM allocation quantum from the [§15](../../spec.md#15-hardware-platform) exploration, which would let the floor be one quantum rather than a fraction |
| `T-form`, materiality floor for a choice among forms of already-admitted instructions | 0.1% of `FM-1` encoded text | the choice consumes no opcode space and adds no instruction, so the bar is only that the delta be real | the same quantum, or a demonstrated measurement noise floor above 0.1% |
| dictionary headroom reserve | at least 12.5% of N left unallocated at the freeze | the dictionary is a permanent freeze-time commitment invalidating stored objects wholesale (R-15-036i), and unallocated indices trap (R-15-014), so the reserve is cheap and its absence is not recoverable | a later amendment mechanism that made re-selection affordable, which R-15-036i currently rules out |
| FD-2 candidate set | `(h, k)` in {(16, 3), (16, 7), (16, 15)}, `w = 16`, `bundle = h + 16k` | `w` is pinned by the two-slot verbatim escape and the 2^16 dictionary bound (FD-2); `h >= k` by one escape-start bit per slot; power-of-two bundles keep fetch alignment trivial | a change to the escape rule, which is a structural amendment rather than a second-act decision |
| FD-1 candidate set for N | powers of two from 2^10 to 2^16 | the curve, not the point, is what the freeze records; the top is the slot width's bound | nothing short of a slot-width change |
| indifference band for the FD-2 tie-break | 0.5% of bits per instruction | below it the configurations are indistinguishable on the axis that decides them, so the structural tie-breaks (smaller λ, then smaller bundle) take over | a measured run-to-run variance above the band, which would itself be a finding, the pipeline being deterministic |
| model residual tolerance | 2% of measured bits per instruction | R-15-036h and R-15-036j are a model with a measured input, so a residual outside the band is a defect in the model | a corrected model, at which point the band is re-derived rather than widened |
| FD-8 candidate floor | 0.5% of static emitted adjacent pairs | the candidate set is an input to an exploration, not an admission, so the floor only keeps the histogram's tail out of the report | the exploration's own selection pressure, which supersedes it |

---

## 9. The freeze gate

Run the [quarantined analyzer](../../../tools/quarantine/README.md#how-it-is-run) manually against the [report](#7-the-report). Routine CI does not evaluate a freeze report. M1.8b connects the remaining producers. A deferred check supplies no passing verdict.

| Id | The gate rejects when | Governing |
| --- | --- | --- |
| `G-1` | a decision's corpus member is absent without a recorded roster reason | R-18-003c |
| `G-2` | a stratum from `OC-1` through `OC-5` lacks a count (zero is valid), or `join_residue` is nonzero | R-15-036k |
| `G-3` | an admitted region class lacks either half of its bytes-and-worst-case-cycles pair | R-15-036p |
| `G-4` | a required [decision row](#6-the-decisions) or column is missing or blank. Use `n/a` only when the column does not apply. The [separate measurements](#10-what-this-contract-does-not-decide-and-what-it-owes-elsewhere) have no decision rows here | R-15-014a |
| `G-5` | the report adds a choice outside the allowed delta, omits the struck single-check multi-register save and restore, or reports measurements for it | R-15-014a, R-15-036n, R-18-034 |
| `G-6` | the recorded order violates [§1](#1-the-measured-act-what-is-decided-and-in-what-order): FD-3 not first, or a byte-axis decision whose corpus hash is not the post-S4 image's | R-15-036i, R-15-036p |
| `G-7` | a recorded artifact hash does not reproduce from its recorded pins | main-spec [§9](../../spec.md#9-boot--root-of-trust) |
| `G-8` | a variant pair's recorded configuration diff names more than one knob, outside the two declared joint pairs | this contract, [§3](#3-the-composition-recipe) |
| `G-9` | a cycle column carries no Sail model revision, or the report carries a host-timing column | [§0](../../../PLAN.md#0-the-discipline-two-languages-two-golden-models) of the plan, R-15-036p |
| `G-10` | an aggregate hit rate appears in a row carrying no stratified split | R-15-036k |
| `G-11` | the frozen dictionary block's configuration hash is not the admitted configuration's, so the realized dictionary is not the closing pass's | R-15-036i |
| `G-12` | a threshold value in the report differs from [§8](#8-declared-parameters) without the difference being recorded as such | this contract, [§8](#8-declared-parameters) |
| `G-13` | a variant that moves a knob fails to record a new S6 selection. `n/a` is invalid here | [Composition recipe](#3-the-composition-recipe) |

---

## 10. What this contract does not decide, and what it owes elsewhere

The measurements determine the verdicts in [the decision table](#1-the-measured-act-what-is-decided-and-in-what-order). Two inputs require particular care.

- FD-8 reports the histogram. Until the hardware exploration decides fusion-set membership, record `pending` in `residuals`.
- FD-9 requires the timing-annotated model (M0.9) and the class parameters (M0.8) to measure `FM-6`.

Bound-directed lowering uses emulator measurements until the WCET annotation pass is available (R-18-014c). Sail takes precedence if those measurements disagree with FD-3's cycle column. R-18-014d prohibits displacing another admitted component from the capacity budget.

The gate rejects reports that attribute any of the following decisions to this analyzer.

- **Two of R-15-014a's nine delta items are not this instrument's.** The welded CBO block size (R-15-007q) and the per-class bank count (R-15-247p) are re-derived at the final freeze from measured macro geometry. The [block-size constraints](../../hardware/block-geometry-constraint.md) cover both memory classes. The [bank-count search](../../hardware/bank-count-dse-contract.md) enforces the R-15-247g droop limit.
- **The matrix extension is not this instrument's decision.** Its instructions, operand sources and encoding (R-15-009, R-15-116) require the [sustained dense-GEMM comparison](matrix-margin.md#measurement-and-denominator). Including it here would require adding that workload to the corpus and a per-watt unit to the parameters. R-15-009 ties the Sail semantics to the selected instruction set.
