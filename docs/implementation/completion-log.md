# Completion Log

*Completion evidence and archived estimates for [the project plan](../../PLAN.md). The plan owns outstanding work, open estimates and sequencing.*

## How to read this

Record the accepted artifact, decisive validation, provenance, findings, material limits and landing tier. Distinguish specifications from implementations, bounded checks from general guarantees, and passing checks from failed, skipped, canceled or pending ones. For retained estimates, keep the original range and explain why actual effort is unavailable.

Use the exact checklist labels and order, with child headings one level below parents. `tools/check.py` checks membership, findings and tiers. Keep open work in the plan and finding descriptions and dispositions in their register. Omit dispatch plans, progress history, transcripts, diff sizes, routine gate inventories and incidental counts. [Findings register](../assurance/findings-register.md)

Link to retained verbatim evidence that survives working-storage cleanup. Preserve its identity and bind measurements to their recorded inputs. [Retained evidence](retained-evidence/README.md)

An archived item keeps its exact heading, result and original landing tier here. Mark an unpriced completed item with `**Archived completion**` and a struck item with `**Archived disposition** · struck`. Give its estimate in the form `**Archived estimate** · Q · 6 h actual`, where `Q` is the name before `subtotal` in PLAN.md. Use the plan's completed hours forms and optional `· agent-parallel` clock. A retained estimate requires Tier A, the original range and an explanation of the missing actual. The checker counts the leaf in its original subtotal and resolves its work-order references by the same ID. An accepted or struck historical record without a declared tier carries `**Original landing tier** · unrecorded` in place of a tier declaration. [Checklist conventions](../../PLAN.md#checklist-conventions)

## S · Serial-path decisions and program instruments

<a id="s1-discharge-the-owed-register-acts"></a>

### S1 · Discharge the owed register acts

**Archived estimate** · S · 9 h actual

The register and profile decisions unblock kernel semantics, capability-bounds containment, test-exit policy, IDL ownership, SoC scope, single-instance bring-up and static measured boot. The matrix instruction decision remains with M0.8c and requires R-15-116's measured margin. Entry/prose agreement is recorded in the co-read ledger.

  * Landed: Tier A.

<a id="s2-adopt-the-two-tier-landing-rule-and-hold-it-by-rule"></a>

### S2 · Adopt the two-tier landing rule and hold it by rule

**Archived estimate** · S · 2.6 h actual

K-84 checks that holder citations name registered rules and that Tier-B declarations name holders. Checker, mutation selftest, tools suite and typechecks passed. Whether a rule holds the claimed fact remains a review judgment; prior undeclared tiers are not assigned retroactively.

  * Landed: Tier A.

<a id="s3-delete-the-dormant-backends-and-inert-vendored-surface-initialize-the-gitlinks"></a>

### S3 · Delete the dormant backends and inert vendored surface; initialize the gitlinks

**Archived estimate** · S · 2.1 h actual

**Original landing tier** · unrecorded

Removed dormant Lean, Lem, Isabelle and HOL4 targets and unused imported support while preserving Rocq, SMT, live test downloads and build dependencies. Initialized the imported cores reached by R1b/R1c; absent OpenTitan still blocked elaboration. Model build, tests, profile sweep, corpus, proof audit and host checks passed; affected owner claims were repaired.

<a id="s4-measure-sail-emulator-throughput-against-the-m2-gate"></a>

### S4 · Measure Sail emulator throughput against the M2 gate

**Archived estimate** · S · 3.5 h actual

Measured twelve integer/capability-loop runs at model revision `d359483-dirty`: untraced floors were 95/71 kIPS and traced floors 73/66 kIPS. Existing loops through M6 were not emulator-bound, so M2 remained struck. The projected 240-second boot ceiling permits about 1.7 × 10<sup>7</sup> instructions; M7.1 must replace it with a composed-boot measurement. Trace storage was 57.6–67.0 bytes per instruction. Model, proof and host checks passed.

  * Seven findings.
    * **The M2 gate carries no threshold.** Its entry asks whether Sail is *sufficient through M6*, and its trigger whether S4 finds it *insufficient through M6*; no repository artifact defines a number.
    * **No register entry owns a throughput floor or a boot-time ceiling for the development vehicle**, and no profile line or contract states a kIPS floor either.
    * **No workload short of the composed boot can carry the figure, and none can before M7.1.** The 199 `riscv-tests` are refused 199 of 199 on the frozen profile, every one addressing memory through an integer base register; the 26 differential-corpus members run 120 to 1,996 records and are startup-dominated; the rig is socket-bound; and the composed image does not exist until M7.1.
    * **The commit trace's cost is storage rather than speed.** Tracing costs twenty percent of the rate against 57.6 to 67.0 bytes a retired instruction: the CI arm's constraint is disk and the daily driver's is neither.
    * **A lane's emulator is stamped `-dirty` whatever the lane's state is.** [The configure line](../../tools/vos/cli/model.py) exports `GIT_DIR` to the child so that `git describe` finds the lane's commit, which is I7's finding answered, but it exports no `GIT_WORK_TREE`, so git takes the child's working directory as the tree and reads every tracked file as deleted.
    * **Three commands the table declares host-capable could not run on the host.** `config-keys`, `validate-config` and `asm` were in the `model` command's `host_ok` set, and `model`'s own `main` called `env.load()` before dispatch, which refuses on `win32`, so the declaration was unreachable and an assembly on the host was a hop into the guest.
    * **The merged register file makes an ABI integer name an authority destroyer, and the failure surfaces millions of instructions late.** `s0` is `x8` and `c8` is where every program here parks the root data capability, so a loop counter named `s0` clears that authority and the program runs correctly to its exit store and then traps there.

  * Landed: Tier A.

<a id="s6a-authenticate-bounded-host-replay-artifacts"></a>

### S6a · Authenticate bounded host replay artifacts

**Archived estimate** · S · 0.2 h actual · agent-parallel

The [host replay envelope](contracts/host-replay-envelope.md), landed before implementation at `f555b70b`, authenticates exact bounded replay bytes and independently supplied capture/trace identities before decoding. At `7dfb1cfa`, all eleven focused cases, typecheck and Ruff passed; integrator review checked authentication ordering and the independent wire oracle. The integrated host wave remained required.

Landed: Tier A. This accepts a development host instrument only. Production
sealing, device export authority, source completeness, signed-image trust and
paired machine replay remain open under S6, whose operational estimate is unchanged.

<a id="s7-reconnaissance-passes-on-r1b-m44-m62-and-m23"></a>

### S7 · Reconnaissance passes on R1b, M4.4, M6.2 and M2.3

**Archived estimate** · S · 6 h actual

The source/licence review rules out CHERI-seL4 kernel incorporation under this tree's terms and reprices clean implementation owners. CVA6 review separates configuration from authored cache removal and identifies the second store-holding structure and literal drain-bound dependencies. Kami's permissive terms were confirmed; Kôika's only/or-later status remained undecided. A cache-free elaboration measurement still requires R1b's replacement work.

  * Landed: Tier A.

<a id="s8-extract-and-index-the-findings-register"></a>

### S8 · Extract and index the findings register

**Archived estimate** · S · 4.5 h actual

Extracted [the findings register](../assurance/findings-register.md). K-82 holds counted findings and their index total in both directions; prose-only findings retain a manual reading boundary. Checker, mutation/repair tests, tools tests and typechecks passed. Admission-input and capability-exponent gaps were reported to their owners.

  * Landed: Tier A.

<a id="s9-make-the-lane-host-portable-and-retire-s14s-first-blocker"></a>

### S9 · Make the lane host-portable, and retire S14's first blocker

**Archived estimate** · S · 5.5 h actual

[The provisioner](../../tools/vos/cli/provision.py) represents the lane as probes and owned installation recipes, with a report-only default and explicit apply arm. Versions come from their owners. Host checks, mutation selftests, tools tests and typechecks passed. Installation was unexercised on the already-provisioned host; WSL reclamation and editor posture remain outside its verdict.

  * Ten findings.
    * **The pinned solver's acquisition route was stated in no artifact and is now measured.** `/root/z3-5.1.0` is an unpacked `z3-solver` wheel, tagged `manylinux_2_38_aarch64`, and `uv pip install --target` of that distribution reproduces its `bin/z3` byte for byte at 20,515,824 bytes on one sha256.
    * **No register entry owns the development lane's toolchain at all.** The register books reproducibility of the shipped placement map and of the certifying toolchain, and nothing about the environment the golden model is built in.
    * **Verilator's pin was restated in three places and no rule held it, and I15 has since answered it**: [THIRD-PARTY.md](../../THIRD-PARTY.md)'s development-tools row, its own Verilator paragraph, and `rtl.py`'s `VERILATOR_PIN`.
    * **No artifact declared the distribution-package set the model build needs**, and the provisioner becomes its owner.
    * **Three provisioning routes have owners this tree cannot state as argv, and they are not the rows that plan nothing.** Each is reachable prose and none is a command a tool can run.
    * **The install arm is unexercised on this box, every fact being satisfied already**, so the tests hold the plan and never the execution: an injected table drives the probe-to-command mapping, and idempotence is held as the property that a satisfied probe yields an empty plan, a claim that decides nothing about an arm that never ran.
    * **I7's lane defect reaches a second site, and it is the corpus parse rather than cmake.** [vos/corpus.py](../../tools/vos/corpus.py) reads the git index without the `GIT_DIR` translation `env.git_dir` already provides, so inside the guest on a *linked worktree* `python3 tools/check.py` ends in a traceback naming `not a git repository` rather than in a verdict, and three `test_figures` cases fail the same way; the primary worktree is green on both lanes.
    * **I8's ground names two opam switches and this lane now carries four**, M1.5's CertiRocq switch and S13a's QuickChick switch having landed after that sentence was written.
    * **Every figure any document states about the fact table was a hand-copy, and three of them were wrong on the day they landed.** The row count, the rows carrying a command, the rows carrying none and the opam switches among them are each read off `FACTS`, restated across this cell, S14's and [tools/README.md](../../tools/README.md), and owned by nothing: K-75 holds one literal in that file and no rule computed a count over the table.
    * **A lane can block its own merge from outside its worktree, and no gate it runs can see that it has.** A zero-byte untracked `tools/vos/cli/provision.py` stood at this tool's own path in the primary worktree, where `git merge` refuses to overwrite an untracked file with a tracked one, and where the selftest's sandbox, which reads untracked files against `check.py`'s index, would take it as an empty source under `tools/`.

  * Landed: Tier A. Tier B's fourth condition is met in more than part and still not in whole: K-75 holds the one figure this act restated and K-24 the counts any document states about its table, while the two facts the act *created*, the distribution-package set and the z3 acquisition route, are held by nothing, and a full read is owed for the rest. Inventing a rule to hold a package list would be worse than saying so, I12's and S13b's precedent.

<a id="s10-shard-the-hot-files-for-ten-lane-operation"></a>

### S10 · Shard the hot files for ten-lane operation

**Archived completion**

**Original landing tier** · unrecorded

Both child items landed; their evidence follows.

<a id="s10a-shard-countspy-by-rule-family"></a>

#### S10a · Shard `counts.py` by rule family

**Archived estimate** · S · 2.4 h actual

Split counts rules into sibling modules while retaining the claim table and run order. Definitions/functions matched the pre-shard implementation apart from intended comments/indentation; registry and selftest cases were unchanged. Host checks, mutation selftests, tools tests, typechecks and idempotent repair passed. Pre-existing dead-claim suppression under repair was left unchanged.

  * Landed: Tier B, held by **K-00**, which carries every one of the fifteen ids across the shard in both directions.

<a id="s10b-move-the-per-item-completion-notes-to-the-completion-log"></a>

#### S10b · Move the per-item completion notes to the completion log

**Archived estimate** · S · 0.8 h actual

Moved landing notes into this log and kept completed checklist cells, summaries and entry links. K-82 checks entry membership and K-12 checks links. Live calibration holds in frozen notes were removed. Host checks, mutation selftests, tools tests, typechecks and idempotent repair passed; no model, RTL or proof run was required.

  * Three findings.
    * **A figure a checker rule holds live inside an item's cell loses its hold when the item lands**, the cell becoming a note this file keeps frozen, so an item whose cell carries a K-96 judged sentence or a K-24 claim must move or drop the hold in the same act, as the two holds above did.
    * **No landed item carried prose after its child items**, so every note was one contiguous span between its header line and the next item line, with nothing to attribute by hand.
    * **The fragment links inside the moved notes named two headings of the checklist**: the build-loop instruments section, which this file carries and the links now resolve inside, and the calibration record, which it does not and whose link was rewritten to point back at the checklist.

  * Landed: Tier A. It rewrites the checklist's conventions and its summary, retitles this item, and edits the findings register's preamble, so it is read whole; **K-82** holds the entry set this landing created and **K-12** the links, which is more of Tier B's fourth condition than most landings meet, and the read is still owed for the conventions.

<a id="s11-join-the-testrig-ecosystem-over-rvfi-dii"></a>

### S11 · Join the TestRIG ecosystem over RVFI-DII

**Archived estimate** · S · 6.5 h actual

[The RVFI-DII rig](../../tools/vos/cli/testrig.py) shares trace adjudication with the corpus and documents packet projection/elisions. Generated no-defect streams agreed; all four seeded defects were detected on every seed; shrinking and packet/record comparison passed. Model build, corpus and host checks passed. This qualifies transport and seeded self-comparison: no independent second executor existed, and unrepresentable block operations were excluded.

  * Seven findings, the first two being why the rig works at all.
    * **A torn record reads as a divergence about a run that agreed.** The commit trace's default destination is `stdout`, block-buffered into a pipe, while the RVFI diagnostics go to an unbuffered `stderr`, and the end-of-trace acknowledgement prints verbosely whatever the trace flag says, its call site passing a comparison where every other passes the flag.
    * **Forty-seven milliseconds an instruction, and it is Nagle's algorithm on the implementation's socket.** A version-2 reply is two or three separate writes, the packet and each announced extension, and the second waits on an acknowledgement this side has nothing to piggyback on.
    * **The block operations stop the emulator rather than reporting something narrower.** The packet's write and read raise an internal error above sixteen bytes, so `cbo.zero`, `cbo.scrub`, `cloadtags` and `creclaim` abort a run under injection.
    * **The two emitters disagreed about a word whose low two bits are not `11`.** The profile excludes `C` and fixes ILEN at 32, but the fetch path still took upstream's compressed branch: the commit trace reported the sixteen-bit halfword the model decoded and the packet reported the whole injected word.
    * **The source half of the Integer extension is declared and never written**, both source addresses and their data always zero, which is vacuously legal under the packet's own rule and is what a comparison over the full field set would find first.
    * **The physical-address width is 64 and not 36**, so a commit memory record's address is sixteen hexadecimal digits: the 36-bit space is a property of the composition, not of the model's address type.
    * **The drift this item would otherwise leave unheld is held by a rule**, K-85 in the differential group: every record kind §4's schema table declares appears in exactly one of §9's meeting table and its elision table, and that membership is the record set the projection and the view actually produce.

  * Landed: Tier A.

<a id="s12-read-pin-and-dispose-the-six-unnamed-start-froms"></a>

### S12 · Read, pin and dispose the six unnamed start-froms

**Archived estimate** · S · 3.5 h actual

Read and pinned permissive Rupicola, Katamaran, Sail-to-μSail, Cerise/Cerisier and capability-property sources; [THIRD-PARTY.md](../../THIRD-PARTY.md) owns their terms/dispositions. Pin consistency, host checks, mutation coverage, tools tests and typechecks passed. Plain RISC-V Bedrock2 supplies no purecap backend. The NTT deposit still needs a terms reading under the recorded rule; the translation seam has no register-owned terms obligation.

  * Landed: Tier A.

<a id="s13a-the-three-instruments"></a>

#### S13a · The three instruments

**Archived estimate** · S · 11 h actual

Added standing [oracle](../../tools/vos/cli/oracle.py), [seed](../../tools/vos/cli/seed.py) and [QuickChick](../../tools/vos/cli/quickchick.py) instruments. Generated campaigns killed live capability, Keccak and admission mutants, reporting non-compiling mutants separately. Ten admission-definition mutants passed the original theorems but vectors detected them. Host checks, model build/tests, proof audit and unchanged RTL crosscheck passed. Checkout mutation needs exclusive use; enumeration and QuickChick provide complementary coverage.

  * Three findings.
    * **The `$[test]` harness reaches the packing after all, and the difference is resolution, not reach.** All five live packing mutants are killed on both sides; the harness reports the same property for all five, the alphabetically first to fire and the point at which it stops, where the vectors name which of six abutting fields moved and on how many lines.
    * **A mutation loop that writes into the checkout is a loop nothing else may read beside.** `seed.py properties` mutates `model/` because cmake is pointed there and a copy is a cold build per run.
    * **The model lane's opam environment leaks into the prover lane, and the failure names neither.** Every model loop needs the Sail switch's variables exported, a prover child inherits them, and where that child shells out to `ocamlfind`, as QuickChick's extraction does, findlib sees two definitions of one library and picks the wrong one.

  * Landed: Tier A.

<a id="s13b-absorb-the-checkers-selftest-into-the-mutation-engine"></a>

#### S13b · Absorb the checker's selftest into the mutation engine

**Archived estimate** · S · 2 h actual

Unified [mutation verdicts/reporting](../../tools/vos/seeded.py), keeping an unapplied authored seed (a failure) distinct from a non-compiling generated mutant (no oracle verdict). Case table and registry were unchanged. Host checks, mutation comparison, repair path, tools tests and typechecks passed. Narrowed selftests name cases not run.

  * Two findings.
    * **A fifth mutation loop was outside this absorption, and I14 has since absorbed it.** [tools/quarantine/gate.py](../../tools/quarantine/gate.py) carried its own `MUTANTS` table, its own in-memory seeding and its own accounting.
    * **This item's own stated blocker does not survive inspection.** An appended case sits at the end of a 570-line data region and the run loop is 170 lines below its close, far outside the three lines of context a merge reads; the region came through this act byte-identical, so a concurrent append had nothing to conflict with.

  * Landed: Tier A. Tier B's fourth condition is a rule holding whatever fact the landing created, and this act moves no rule id and creates no fact any K- rule reads, so K-84 has nothing to hold.

<a id="s14-unattended-ci-on-whichever-host-runs-it"></a>

### S14 · Unattended CI on whichever host runs it

**Archived estimate** · S · 1.5 h actual

Declined the then-unexercisable workflow after a stripped-host probe found missing bootstrap ownership. Repaired absent-installer traceback to per-step refusal. Host checks, mutation selftests, tools tests and typechecks passed; stripped-host probes exited 1 and no workflow ran at that decision. The push workflow subsequently landed; its evidence remains distinct.

  * Five findings.
    * **The gate group cannot be stood up from zero: two commands and one missing installer**, measured on the stripped host above.
    * **A workflow's green was unobservable at this decline**: no runner was registered against either remote and nothing in the session exercised a hosted image, so an authored workflow could not be held to anything before it landed.
    * **Three classes of fact a workflow must state have no owner in this tree**, the runner label, the action references it pins, and the bootstrap route.
    * **`--apply` ended in a traceback, not a verdict, where an installer was absent**: S9's artifact pointed at a host that is not the lane, the one defect this measurement found in it.
    * **The decline falsifies eight present-tense sentences elsewhere and each is repaired to what is true**: lane 9's open content, the two sequencing rows, the Tier-B risk row, M7's lead and M7.1's cell, S9's own forfeit clause naming this item as what answers the group split, and F-181's disposition in [the findings register](../assurance/findings-register.md).

  * Landed: Tier A.

Related findings: F-197d.

<a id="s15-generate-the-derived-artifacts-from-their-owners"></a>

### S15 · Generate the derived artifacts from their owners

**Archived estimate** · S · 5.5 h actual

Tracked the model-generated bundle and replaced live Sail parsers with artifact readers. K-88 checks tracked bytes/source digests on the host; guest regeneration decides emitter equality. Mnemonic enumeration is a safe ceiling, not an exact census. Host checks, mutation/repair tests, typechecks and guest bundle comparison passed. The bundle generates neither prose nor RTL restatements.

  * Six findings.
    * **The emitter writes the checkout into the artifact, so a generated file holding a commit could never be held byte-for-byte.** `sail --doc` asks git where it is standing and, where that answers, writes the commit and a dirty flag into the bundle.
    * **A generated artifact broke a total-class rule on contact, and the rule was silent about why.** The bundle is one line of four megabytes in which every Sail bit literal reads as a short object id on a line that has already named an upstream, which K-81 read as **2,809 pin restatements**.
    * **Repointing a parse moved a selftest case's subject out from under it.** K-78's mutant seeded a model source that the core-class reading no longer opens, so the edit reported as a stale artifact and the rule it was meant to prove survived.
    * **Two artifacts cited constructs this tree does not carry.** The decode parser's docstring and K-66's registry row named an instruction shape taken from upstream under a name the curated model does not spell, the vector segment form and a widened atomic having each been curated out.
    * **The encoder table was a subset of the surface and nothing held the gap, and M1.4′ has since closed it by generating the table.** 593 of the 946 mnemonics the model spells had no row in the dialect's encoder table when this item measured it, subject to the over-approximation above.
    * **A count went stale where its own list shrank.** The tools' README stood a sentence naming five readers above a list of four, S16's move having taken one out.

  * Landed: Tier A. The generated artifact and its owner record are held by **K-88**, but K-66's direction is a changed claim about what a registered rule decides, not a repair to it, and a changed normative claim is a full read.

<a id="s16-quarantine-the-instruments-whose-decisions-are-deferred"></a>

### S16 · Quarantine the instruments whose decisions are deferred

**Archived estimate** · S · 2 h actual

Moved deferred freeze/bank-count instruments into [quarantine](../../tools/quarantine/README.md), retaining contracts and separate gates. K-83 forbids landing-loop imports/path references into it. Host and quarantine checks, mutations and behavioral tests passed. Freeze inputs remained deferred and no bank candidate was admitted. Release requires the consumers/qualified data named by the owner.

  * Landed: Tier A.

<a id="s17-re-read-the-standing-adoptions-against-the-ratified-extension-list"></a>

### S17 · Re-read the standing adoptions against the ratified extension list

**Archived estimate** · S · 1.5 h actual

**Original landing tier** · unrecorded

The dated source review kept all five proposed extension adoptions active and unratified, updating [the profile](../hardware/isa-profile.md). Host checks, mutation selftests and typechecks passed without register/co-read change. R-15-067p's scalar premise and R-15-067k's review-trigger vocabulary required owner amendments; this survey admitted no instructions.

<a id="s18-author-the-acceptance-predicates-five-open-items-owe"></a>

### S18 · Author the acceptance predicates five open items owe

**Archived estimate** · S · 3 h actual

Authored independent acceptance predicates for M1.7, M4.4, M5.3, M6.3b and M6.5b with existing instruments. Partial predicates name missing decisions/mechanisms. The lane checker was red only on derived arithmetic under K-36, K-37 and K-82; typechecks and remaining rules passed. A red baseline supplies no mutation verdict; repair and integrated gate were deferred.

  * Nine findings, three of them the review gate's own reading of these cells and all three repaired here.
    * **Three device windows every shipped composition declares are claimed by no accessor, so an access answers zero instead of refusing.** `platform.blkdev`, `platform.uart` and `platform.boot_rom` are declared in all three configurations, held to `IOMemory` placement by [the validator](../../model/model/postlude/validate_config.sail), and emitted into the attested devicetree as `verifiedos,block-device`, `verifiedos,uart` and `verifiedos,boot-rom`; none appears in `within_mmio_readable`, `within_mmio_writable`, `mmio_read` or `mmio_write` in [sys/platform.sail](../../model/model/sys/platform.sail), so an access falls through to the RAM path.
    * **The emulator has no second bus initiator, so the DMA obligations have no mechanism to be measured over.** R-12-100's acceptance clause has the engine present the capability to the fabric for every access and a non-capability DMA write clear the tags of every granule it covers, and R-15-206 fixes the two admitted shapes; *DMA engine* occurs once in [sys/platform.sail](../../model/model/sys/platform.sail), in a comment naming what the reset hold covers, and every access this model makes is an instruction's.
    * **The recovery discipline M5.3's crash half would be stated over is still unchosen**, which is [JournalIndex.v](../../proofs/JournalIndex.v)'s reported gap met at the item that would measure it: both arms are exhibited, each keeps every obligation the other keeps, and from one crashed journal they reach different stores, so a predicate naming a post-crash store would take the decision, not measure it.
    * **The intent vocabulary a deterministic translation cache would be keyed on is still unenumerated**, which is [HandlerGraph.v](../../proofs/HandlerGraph.v)'s reported gap met at the item that owns the cache: the entry calling an intent a closed variant closes no variant set anywhere, so the key has nothing to quantify over.
    * **A predicate that would have a reader compute what the machine already decides is refused.** M4.4's containment half was first written as a condition on the trace, that no record carry a tagged capability outside the instance's root; deciding that means decoding the bounds triple, which [the corpus document's §4](../assurance/differential-corpus.md#4-the-commit-trace-schema-version-1) declines to do inside the reader, having the rig not re-derive base and top, a second implementation of the bounds algorithm inside a trace reader being a second place for it to be wrong.
    * **M4.4's name claims a plurality its own first bullet has ruled out, and no rule reads a cell's name against its bullets.** The item is *bring up one isolated C instance per emulated core* and its opening bullet takes the single-instance ruling, so *per emulated core* is one instance and the duplication the name promises is R2's.
    * **A predicate authored from a register entry alone re-asks what a landed artifact already answers.** R-18-037 names five test families and R-12-100 three clauses, and M6.4's generated [RingContract.v](../../proofs/RingContract.v) already attains the batch and segment maxima, states the payload as exactly the declared segments, spends a cancellation interval with the DMA quiescence inside it, and refuses a stale generation, over [a declaration](../../interfaces/ring-reference.json) fixing `max_segments` at 4 and `segment_max_bytes` at 1024.
    * **A measurement is stated in the unit its instrument emits.** An in-slot bound is cycles: R-11-015 derives it as a static max-path sum and [CyclicExecutive.v](../../proofs/CyclicExecutive.v) puts `slot_bound` in `slot_width`'s and `switch_cost`'s unit.
    * **Restating a condition already decided by a host rule adds no check.** **K-51** assembles every corpus program on every host run, so once M1.7's image is a corpus member its assembling is decided upstream of any condition that cell could write, and a condition that cannot fail where the bullet above it passes discriminates against nothing.

  * Landed: Tier A. Every cell this item writes is a claim about what a later gate must measure and no rule reads a predicate cell, so nothing holds what the landing created, which is why none of the three chain items becomes Tier-B admissible, and a full read is owed. The owed acts it reports are the register's, the model's and the plan's, none a rule this act could have written.

<a id="s19-re-fit-the-calibration-across-both-execution-modes"></a>

### S19 · Re-fit the calibration across both execution modes

**Archived estimate** · S · 3 h actual · agent-parallel

Kept attended/agent-parallel calibration separate because their actuals measure different quantities without a conversion. Recorded earliest/taken-price bases, excluded moved-scope pairs and changed no midpoint. Host checks, mutation selftests, crossed-record tests and typechecks passed. Small pools and unrecorded parallel pass counts limit interpretation.

Calibration: no original estimate was recorded; excluded from the fit.

  * Six findings.
    * **The two execution modes cannot be pooled, and the disqualifying fact is the unit, not the spread.** The attended and parallel actuals are different quantities, elapsed attended time and summed agent-session wall-clock.
    * **The overrun pattern does not separate the modes; the asymmetry this item set out to record was an artefact of reading overruns on one basis and ratios on another.** On the record's own basis the class-X-authored pool is the most overrun-prone in both modes, 2 of 2 attended and 1 of 2 under fan-out against 9 of 45 and 1 of 7 for class I; that no class-X item overran under fan-out holds only against the taken prices, where M6.3a reads 0.83 and on the record 1.25.
    * **The n = 2 pool is closed to new members by execution mode, not by scarcity.** Both class-X-authored items landed since the fit, M6.0b and M6.3a, ran under fan-out, while the class-X residue before the M8a gate, which the basis counts beside the gate figures, is not empty; the other two class-X landings are outside the pool for other reasons (M1.6 read rather than authored, M3.4a's scope moved).
    * **The record's earliest-estimate convention measures a different thing in each series.** Six of the ten fitted agent-parallel items were re-priced downward at one act before any of them ran, one upward at another, and three never were (third bullet), so the earliest figure and the price the work was taken at differ by 20.5 h over the series and by nothing for those three.
    * **M3.4a's pair is unusable for calibration, and the convention F-205l asked for is now stated**: an item whose scope moved between its pricing and its landing is outside the fit and carries `n/a`.
    * **The parallel actual is a sum over passes and nothing records how many.** The convention defines the figure as the summed wall-clock of an item's authoring, verification and repair passes, and no cell states its pass count, so two items reading 7.5 h may be one pass or four.

  * Landed: Tier A. The ruling is a decision item and the `n/a` convention is a new normative claim about the record, so the mechanical conditions do not reach it however green the gates are.

<a id="s20-repair-the-claims-a-later-act-falsified-across-the-plan-and-the-findings-register"></a>

### S20 · Repair the claims a later act falsified, across the plan and the findings register

**Archived estimate** · S · 2.5 h actual · agent-parallel

Aligned plan/register claims with their owner decisions and removed redundant live-figure copies. Historical gate measurements were not recomputed. Typechecks and non-arithmetic rules passed; derived arithmetic under K-36, K-37, K-96 and K-82 remained red. No mutant verdict was available until integrated repair.

Calibration: no original estimate was recorded; excluded from the fit.

  * Eight findings.
    * **A register act closes a gap the plan reported and nothing carries the answer back to the cell that reported it.** M3.6a reported five register gaps; all five are taken at their own entries and read `closed` in the findings register, while the cell went on saying *is unstated* and *Owed at* at four of the five bullets and naming no ruling at the fifth.
    * **A disposition moved to `closed` while the plan bullet it indexes still read *reported rather than closed*.** F-142i and F-204 record acts that have been taken, and the bullets at M1.9 and R1c-i that they index still owed them.
    * **A landing falsifies the decline that priced it, [F-198d](../assurance/findings-register.md)'s class running the other way.** S14 declined the workflow on a measurement, and the workflow has since landed; four present-tense sentences in S14's and I8's cells and two dispositions in the findings register asserted there is no continuous integration here.
    * **A figure an artifact computes about itself was transcribed into the plan and drifted by twenty-three members.** [DischargeSequence.v](../../proofs/DischargeSequence.v) computes its own generated-family size, and two later passes over that file took the family from twenty-eight to fifty-one and the early-release count from four to seven while M3.6a's cell stood.
    * **A count of a proof file's obligations moves when a later item adds to that file.** M6.4's cell counted the ring campaign's obligations and the repair pass that rewrote the lost-wakeup statement added three theorems to the same file, so the cell understated its own artifact while the exit-evidence figure beside it stayed frozen and correct.
    * **A denominator nothing owns goes stale at the next landing and the numerator does not.** Three sites carried one: six of nineteen gitlinks against twenty-two today, three of twenty declared parameters against twenty-one, and one of fourteen proof sources against sixteen, the last already wrong on the day it landed.
    * **A roster sentence stops enumerating and the same document names the omitted item complete in its own summary.** The `Wasm-parallel` validation list, the open-lane list, and two Sequencing rows each named or scheduled an item this document names complete in its own summary.
    * **The truth of a prose sentence is the one thing no rule in the registry is about, and this sweep measures what that costs.** Every one of the 31 repairs here landed on a tree where `check.py` exits 0, and ten of them are figures, so the gap is not confined to judgment sentences.

  * Landed: Tier A. Nothing holds what this item created: what it repaired is the truth of prose sentences, which no rule in [the registry](../../tools/check-rules.md) is about, so Tier B's fourth condition has nothing to name and a full read is what the rest is owed.

<a id="s21-repair-the-stale-claims-the-tools-own-documents-carry"></a>

### S21 · Repair the stale claims the tools' own documents carry

**Archived estimate** · S · 2.5 h actual · agent-parallel

Repaired tools descriptions and retired gate paths in proof comments. Landing checks remained red on derived arithmetic, supplying no complete mutation verdict. Earlier tools-only checks/mutations and typechecks passed; test_lanes failed identically on the unchanged linked worktree because an imported gitlink was unpopulated. The out-of-scope licence claim remained with its owner.

Calibration: no original estimate was recorded; excluded from the fit.

  * Ten findings, every one a claim this item measured false and repaired.
    * **A command table transcribed from the entry point's order stopped at seventeen where the entry point carries eighteen.** `run.py help` prints eighteen commands.
    * **A sentence about the one input directory this repository does not author described one artifact where the directory carries two, and sent the byte-identity claim to the artifact this gate cannot decide it for.**
    * **A reader's five documents outside the model were stated as four on the page describing it.** The page describes the capability-format reader; the block-geometry constraint's site and the constant that names it landed in the same commit as the sentence, so the figure was one short the day it was written; the module's own docstring names all five.
    * **A class list that declares itself total named ninety-three of ninety-four rules.** The registry's closing section names them under its four classes, beneath a sentence declaring that it names every one, on the ground that a class list which stopped growing would be that document's own version of the defect it describes.
    * **A rule row located its window two ways and only one of them was carried when the window widened.** K-75's passing-means cell said *every site under `tools/`* and the ground cell says the window is the enumerated sites and that `tools/` carries all but one, the exception being the push workflow's own interpreter line; only the ground was carried when the ninth site landed in the push workflow.
    * **The checker's own map closed an enumeration at eighteen groups where the tool runs twenty-three.** The map closed in the words *three further* and *last*, where `GROUPS` runs twenty-three.
    * **A lane split written when the table held one row survived the row that falsified it.** The generated group's docstring said its emitter *cannot run at this gate at all* and refused to run the generator; both were true of the guest row and false of the host row, whose generator is Python over artifacts this checkout already carries, needs no toolchain, and whose bytes are compared outright.
    * **A docstring counted by hand what an enumeration in the same file states.** That module's docstring stated the same window as a directory and counted its restating sites by hand: seven described where `_FLOOR_SITES` holds nine, the two it misses being a comment in a checker settings file and the workflow's interpreter line.
    * **Three wall clocks for the wave stood where the tool's own page refuses to quote one.** They sat in the wave's own docstring, taken over a population that has since grown by half, and F-128n is standing on the ground that this host does not reproduce a wave figure within a factor of two.
    * **A decline's present-tense ground outlived the act that took it.** The wave's docstring said nothing runs the gates but a person, by hand, before anything lands; the push workflow runs the wave and the tools' tests at every push and pull request to `main`, and the working rules and the tools' page were both carried at that landing while this docstring was not.

  * Landed: Tier A. The mechanical conditions do not reach it. The first fails on the tree, the checker standing red on 20 sums a lane may not repair and no mutant verdict being claimable over a red baseline. The fourth wants a rule holding whatever fact the landing created, and every fact this one created is the truth of a sentence: rules do read several of the artifacts this item edited, [the rule registry](../../tools/check-rules.md) at the rule ids K-00 pairs against the checks modules, [the tools' page](../../tools/README.md) at the claim figures and the pin and floor sites its own rules enumerate, and this document and the findings register at citations and sums, which is where the 20 findings above come from; none of those readings decides whether a sentence is true. A full read is what the item is owed.

Related findings: F-198d.

<a id="s22-re-read-the-model-tree-and-the-corpus-against-the-documents-over-them"></a>

### S22 · Re-read the model tree and the corpus against the documents over them

**Archived estimate** · S · 2 h actual · agent-parallel

Repaired corpus accounting, register conventions, test headers, encoder coverage and reviewer CI descriptions. Model build, tests and corpus passed with unchanged trace digests; the generated bundle was refreshed. Typechecks and non-arithmetic rules passed; derived arithmetic remained red, so no complete mutation verdict is claimed.

Calibration: no original estimate was recorded; excluded from the fit.

  * Seven findings.
    * **The reviewer onramp incorrectly denied the existing CI workflows.** Its live present-tense claims are outside the exemption for completed-item exit lines.
    * **The `test_cheri_insts.sail` header incorrectly described its properties as the only capability-instruction tests.** The purecap corpus also exercises that surface.
    * **The `test_capability.sail` header incorrectly described its properties as the entire regression corpus.** M0.12 also supplies eleven purecap programs.
    * **One program's trap accounting is stated in two tracked files and both are wrong, in opposite directions, from one authoring commit.** The source header undercounts the trap path at seven where the program takes it eight times; the corpus document's row breaks a correct total of eight into five capability violations where there are six.
    * **A method finding, and the reason the pair above went unreported: a rule that recomputes a quantity from a source does not read the prose restating that quantity beside it.** K-51 reports ok over `cap-trap`'s check count while the source's own header and the document's own row each state a different number.
    * **A corpus program's header states the register convention at a different register from the document that owns it.** `c10` upward against `c8` upward, refuted for every one of the 26 members.
    * **A landing repaired one of two sites in one document that state the same fact.** M1.4′ rewrote §3 to say the encoder table is generated and carries the vector arithmetic, and §7's absence table still gave *encoded by neither the assembler nor a member* as its ground.

  * Landed: Tier A. Nothing holds what this landing created: every edit is a sentence, and no rule in [the registry](../../tools/check-rules.md) decides whether a sentence is true. The one rule that moved is **K-88**, and it holds the generated bundle against the model tree, not anything this item wrote. A full read is what six repaired claims across six files are owed.

Related findings: F-198a, F-181.

<a id="s23-repair-the-stale-claims-the-recent-landings-left-in-the-proofs-the-plan-and-the-crown-jewels"></a>

### S23 · Repair the stale claims the recent landings left in the proofs, the plan and the crown jewels

**Archived estimate** · S · 2 h actual

Corrected hash-separation descriptions, completed roster and AES-GCM crown-jewel status. Host checks, mutation selftests, tools tests, typechecks and proof audit passed without added assumptions. Crown-jewel discharge status and stale CI dispositions were reported separately; the allegedly missing probing-model plan owner was verified false.

  * Six findings, three repaired and three reported.
    * **One hash-separation field described three ways as a thing the tree does not carry.** Keccak.v finding c, the M3.4a bullet and F-205g each named a total-separation `extend_separates` no hash function realizes, where the field is the finite `extend_separates_on_the_chain` discharged by conversion.
    * **A completed item missing from its own completed roster.** S22 is absent from the summary's `Completed:` line, which no rule reads.
    * **A crown-jewel row naming one functional reference where two exist.** Row 14's clause was true when written and falsified by AesGcm.v landing the day after.
    * **A statement artifact exists for a crown-jewel row that reads not authored, and the treatment is inconsistent with two sibling rows.** DischargeSequence.v states row 26's ordering as rows 14 and 17's artifacts state theirs, but row 26's conferred vehicle is a devicetree rider and its flip cascades to the crown-jewels totals and the coverage standings.
    * **Two clusters of continuous-integration framing in the findings register are stale.** The no-CI grounds of F-198a, F-181 and F-198b and the README wave-figure characterization of F-128n and F-235i were falsified by host-gates.yml and the F-229h repair; reported and not closed, each being self-corrected, kept deliberately by F-236a, or another item's disposition to restate.
    * **A sweep finding this item verified false.** The gap list at the off-clock paragraph does not undercount: row 23 is authored by the Post-M10 probing cell and so sits outside the no-item-authors gap, unlike row 24, which the Post-M10 reduction cell only stands over as an uncosted premise.

  * Landed: Tier A. It edits [crown-jewels.md](../assurance/crown-jewels.md), so it re-enters the R-05-150 review, and nothing holds what it created: every fix is a sentence, and no rule in [the registry](../../tools/check-rules.md) decides whether a sentence is true, the ground of the item and of its three predecessors. The one rule that moves is the proof gate over [Keccak.v](../../proofs/Keccak.v), whose comment this repairs, and it holds compilation and the assumption set, not the comment's truth.

<a id="s24-repair-the-stale-claims-the-deep-proof-file-audit-found"></a>

### S24 · Repair the stale claims the deep proof-file audit found

**Archived estimate** · S · 1.5 h actual

Deep-read remaining large proof files and repaired stale comments without changing terms. Host checks, mutation selftests, tools tests, typechecks and proof audit passed; edited-file constants and empty assumptions were unchanged.

  * Five findings, all repaired, all in proof-file comments no rule reads.
    * **A cross-file claim naming a sibling that carries the opposite structure.** HandlerGraph.v said neither AdmissionPath.v nor SupervisionTree.v carries an edge, a template, a pool or a format; SupervisionTree.v carries capability-grant edges and `PoolLow`/`PoolExhausted` pool signals.
    * **A discharge attributed to an unrelated item.** EndpointIPC.v attributed R-07-028's discharge to M6.0b, the IDL profile, which has nothing to do with the initial capability distribution; R-07-028 is stated by M3.3 and its discharge against an installed graph is deferred, which [field-bindings.md](../assurance/field-bindings.md) records as owed to no item yet.
    * **A phrasing attributed to the wrong paragraph.** MemoryPlan.v credited M1.2's axis-6 paragraph with "a plan that lands two items later", which is M1.9's own entry; M1.2's axis-6 now records M1.9 ahead of it.
    * **A record-type count one short, wrong at authoring.** CopyRingService.v's no-shadow inventory said four record types where RingContract.v exports five (`labels` beside `buffer_ref`, `descriptor`, `completion` and `op_record`, present when the header was written).
    * **A symbol named without its prefix, wrong at authoring.** CopyRingService.v's header named `shared_cell` where the symbol is `is_shared_cell`.

  * Landed: Tier A. Every fix is a sentence in a proof-file comment and no rule decides whether a sentence is true, so it cannot be Tier B and a full read is owed, as for its four predecessors. The one rule that moves is the proof gate over the four edited files, which holds their compilation and assumption sets, not their comments' truth.

<a id="s25-repair-the-stale-claims-the-final-proof-file-audit-found-and-carry-s1s-answers-back-to-the-m42-cluster"></a>

### S25 · Repair the stale claims the final proof-file audit found, and carry S1's answers back to the M4.2 cluster

**Archived estimate** · S · 2.5 h actual

Repaired proof comments and carried S1's kernel answers into the M4.2 cluster. Host checks, mutation selftests, tools tests, typechecks and proof audit passed with unchanged constants/assumptions. The complete proof-tree audit remained open: MModeFirmware had no body audit and RotFirmware only a targeted read.

  * Eight findings, six repaired, one verified false on severity, and one about repair accuracy.
    * **A register-gap cluster whose index S1 updated and whose prose it did not.** PartitionContext.v's gap-list and the M4.2a plan cell reported seven gaps, a budget reading and two further findings as owed, all closed by S1's R-07-029a, R-07-031b, R-07-027a, R-07-037c, R-07-037d, R-15-220a, R-11-023's amended Accept and a struck registry row, and S1 carried the closures to the findings-register index, where F-157 through F-164 read closed, but not to the note's content.
    * **A resolved narrowness still reported unresolved.** CyclicExecutive.v said R-11-023's criterion is narrower than the check and not resolved; R-11-023's amended Accept now enumerates the four quantities and makes *never occupants* load-bearing.
    * **An AEAD named absent that a later item authored.** Keccak.v's item d named the AEAD as residue at M3.4c and absent; it moved to M3.4d and AesGcm.v authors AES-GCM.
    * **A provenance overreach.** Keccak.v's 12-round known-answer provenance claimed a standard-library SHA-3 cross-check; the Sail harness header scopes that cross-check to its eleven digests and this is a permutation state, not a digest.
    * **A step-mapping count one over.** AesGcm.v's reading 5 said "five step mappings" and named four, AES having four round steps.
    * **A literal count one over, at three sites.** SupervisionTree.v said "five literals" and listed four, in the header, at the count block and at the `each_unit_once` comment.
    * **A false positive on severity, verified and disambiguated.** The audit flagged SupervisionTree.v:47, "S12 records that the purecap Bedrock2 backend does not exist", as blocks-a-fresh-read, reading "S12" as the file's own obligation-numbering S12 (R-12-073).
    * **Stale-claim repairs also require statement review.** Four corrected errors concerned AesGcm.v's reading number, overlapping proof/plan sets, the F-157 through F-164 finding range and an incomplete changed-file roster.

  * Landed: Tier A. Every fix is a sentence in a proof-file comment or a plan cell and no rule decides whether a sentence is true, so it cannot be Tier B and a full read is owed, as for its four predecessors. The rules that move are the proof gate over the five edited files, which holds their compilation and assumption sets, not their comments' truth, and the checker's arithmetic over the plan.

<a id="s26-close-the-critiques-work-list-where-the-documents-already-answer-it"></a>

### S26 · Close the critique's work list where the documents already answer it

**Archived estimate** · S · 1.2 h actual · agent-parallel

Closed critique actions already answered by register/spec decisions, recording co-read agreement. The oracle/tool baseline takes periodic human review at re-pin. Integrated checks passed. Critique items 10 and 37 stayed open for qualified composition/schedule evidence and backend-generated measurement; no physical qualification was conferred.

  * Five findings.
    * **The work-list paragraph's class count is hand-maintained and no rule reads it.** A search of `tools/vos` for "open items are" and "work list" returns no check, so a miscount after a deletion passes every gate; recounted by hand to the two B items, and reported and not held, K-109 reserved and unused.
    * **The critique's first movement restated a composition the corpus did not own.** Line 80 of [the critique's](../background/critique.md) first movement carried the reduced-software-tier sentence against the critique's own rule that a disposition another document owns is cited and never restated; R-01-002a now books it and the line cites the entry.
    * **Four restatements needed correction against their owners.** R-15-172 forfeits pooling rather than leaving pools mostly empty; R-15-173a's anchor precedes r-15-247; CJ-VELUS and CJ-HAL are two targets over six inventory rows; and R-06-015a's budget is per proof over the closure.
    * **The periodic reading item 35 takes has a schedule and no dated baseline.** No artifact records which emulators, independent implementations and re-checking provers are eligible at the current pin, so the first reading at a re-pin act is a survey, not a diff; an S-item of S17's shape is the act if a baseline is wanted ahead of the next re-pin, and none is scheduled.
    * **The contained class's one accepting consumer is the biometric matcher, and its residue is authority and not quality.** The refutation grep over the register's biometric, fingerprint, face and trusted-path sites, 22 lines at 4984708, found R-12-016's matcher, which it places in the class, as the one contained consumer that turns a sample into what the machine accepts, the consent front-ends being taken by the trusted-path agent under R-15-144 and so outside the class; R-12-004 carves the matcher out as a bound on authority under R-12-019 and R-17-054, not as a quality figure or a proof.

  * Landed: Tier A. Every edit is a register or spec sentence and every one moves a co-read pair, so no rule holds what the landing created and a full read is owed.

<a id="s27-carry-the-single-planar-tier-budget-to-every-site-that-restates-it"></a>

### S27 · Carry the single-planar-tier budget to every site that restates it

**Archived estimate** · S · 1.5 h actual · agent-parallel

Aligned capacity restatements with R-15-173a's single-planar-tier budget of order 0.5–1 GB. Changed pairs were read/blessed and anchored replacements/source searches verified the sites. Capacity still depends on qualified macro density, metadata and logic area; findings retain process and derivation gaps.

  * Two findings.
    * **The band does not name the process it is stated under, and the branch it is applied to may not be that process.** R-15-108a puts the ungraded branch's array on the same planar tier as the cores, R-15-161 declines gate-all-around and CFET on that bottom tier and R-17-063b keeps it on a frontside-powered fully-depleted SOI node an infra-red probe resolves, while R-15-170's band is stated for high-density SRAM at leading nodes.
    * **Two derivations of the same quantity disagree by a third and nothing holds them together.** The inspirations tree derives about 2.6 MB/mm² usable per full-reticle tier, which is 54.7% of its own raw macro figure, where R-15-170's band read with R-15-181a's metadata above the payload gives 27.7 to 46.2 Mb/mm² of payload.

  * Landed: Tier A. It edits the register, so it re-enters the R-05-150 review, and nothing holds what it created: what it repaired is the truth of sentences, which every rule in [the registry](../../tools/check-rules.md) is explicitly not about.

<a id="s28-state-that-no-device-region-is-executable-and-hold-it-at-the-map"></a>

### S28 · State that no device region is executable, and hold it at the map

**Archived estimate** · S · 1.5 h actual · agent-parallel

Specified non-executable device regions and added K-101 to check declared values across compositions/template. The implication is one-way: non-executable scratchpad is not device memory. Host checks, mutation selftests, typechecks and co-reads passed. K-88 supplies generated-map equality; K-101 does not independently derive RTL.

  * Two findings.
    * **A landed note and an open finding both named the next rule id as unspent, and only one of them could be repaired.** The completion-log note that named it is gate-time evidence and stays as written; the findings-register disposition beside it is open, so its sentence is carried to the act instead of asserting an id this landing spends.
    * **The rule reaches the declaration and never the map the RTL reads.** The SoC map package carries the same per-region bits and is generated from the primary composition, not authored beside it, which is K-88's subject, so K-101 holds the source and inherits the generation; a package hand-edited away from its source is that rule's finding, not this one's.

  * Landed: Tier A. It adds a register entry and edits the profile, so it re-enters the R-05-150 review and owes the full read, and the co-read pair it created is blessed on a reading of both sides, not on the arithmetic passing.

<a id="s29-discharge-a-decline-against-every-function-the-structure-performed-not-the-one-it-is-filed-under"></a>

### S29 · Discharge a decline against every function the structure performed, not the one it is filed under

**Archived estimate** · S · 1.5 h actual · agent-parallel

Extended the decline criterion to every function a removed structure performed, carrying fetch-permission and initialization-tag dispositions into owner entries. Roster review, host checks, mutation selftests, typechecks and co-reads passed. Function-enumeration completeness remains a judgment.

  * Two findings.
    * **The clause says its rosters are read off the citations, and they are not readable off the artifact the gate audits.** R-15-013's criterion states that every declined hedge cites *verify rather than hedge* at the point of decline and every admitted one at the point of admission, so that neither roster need be kept.
    * **The obligation R-15-013a states is not bounded from outside, and nothing decides when an enumeration is complete.** A reviewer can always name one more function a structure performed in its origin architecture, so the criterion decides that a named function carries a disposition and never that the naming has finished.

  * Landed: Tier A. It adds a register entry, edits two more and the absence contract, and creates a new normative claim, so it owes the full read.

<a id="s30-hold-the-summarys-completed-roster-against-the-items-it-names"></a>

### S30 · Hold the summary's completed roster against the items it names

**Archived estimate** · S · 1 h actual · agent-parallel

Added K-102 to check completed-roster membership against checklist items while preserving authored grouping. Host checks, mutation selftests, repair idempotence, tools tests and typechecks passed. It decides membership, not grouping.

  * Two findings.
    * **The defect this rule holds had already happened twice before the rule existed, and the repair preceded it.** Two landings in a row added themselves to the lists that are recomputed and not to the roster sentence that is not, moving the recomputed figures on the same lines and leaving the roster stating a set it no longer described, and every gate stayed green over both, so the arithmetic beside the sentence was correct while the sentence was not.
    * **The first mutant fired a second rule and had to be narrowed, a property of the sites and not of the seed.** The run of ids it dropped occurs twice in the plan, once in the roster and once in a list K-102's neighbour rewrites from the cells, so the seeded defect was read by both and decided neither.

  * Landed: Tier B under **K-102**, which holds the fact this landing created, with **K-00** holding the registry against the checks and the selftest's own coverage check holding the case against the row. No register, profile, crown-jewel, absence-contract or coverage-matrix edit is made, no co-read pair moves, and the checker is green with every mutant killed.

<a id="s31-supply-independent-specification-and-tooling-prerequisites"></a>

### S31 · Supply independent specification and tooling prerequisites

**Archived completion**

Accepted schedule, register-accessor, wire-format and calibration prerequisites under [the landed map](../assurance/unassigned-proof-map.md). At `9100fd96`, native proof audit passed compilation, symbol/assumption enumeration and kernel recheck; RTL lint and focused host checks passed. Final Windows/Ubuntu Host CI belongs to the published revision. No target execution, physical qualification, ownership theorem, Narcissus derivation or mode transition was accepted. Incomplete per-item author/review/integration intervals leave every child at retained estimate, actual n/a.

Landed: Tier A. This is the integrator's full read of the four artifacts, the crown-jewel status edits and their generated coverage effects. **K-88** holds generated views and source validation; **K-109** holds the authored schedule's requirement fingerprint. Neither proves the semantic coverage judgments.

The integrated proof audit at implementation revision `9100fd96` passed compilation, complete symbol and assumption enumeration and kernel recheck. Later edits touch documentation, generated review wording and a host selftest seed, not proof-gate inputs. The native receipt is `/root/build/proof-gate/proofs/proof-evidence.json`; its portable snapshot is retained locally at [`out/evidence/prereq-proof-evidence.json`](retained-evidence/out/evidence/prereq-proof-evidence.json). The pre-existing local modification of the tracked portable receipt is preserved byte for byte. Integrated Verilator lint passed on the complete standalone RTL set. Focused host evidence covers the prerequisite validators, checker behavior, K-26 and K-88 mutation checks and idempotent repair. The required final Windows and Ubuntu Host CI verdict is attached to the published landing revision, not inferred from these focused runs.

<a id="s31a-extend-the-shared-schedule-record"></a>

#### S31a · Extend the shared schedule record

**Archived estimate** · S · 12 h retained estimate, actual n/a · agent-parallel

[ScheduleRecord.v](../../proofs/ScheduleRecord.v) adds R-11-017 outputs, symbolic per-mode admission and target re-entry reservation while preserving frames. Executable checks and accepted/refused instances exercise the record. Integrated native audit accepted 131 file constants without added assumptions. Symbolic inputs establish no qualified timing. Original estimate: 12 h, range 8–16; actual n/a because complete per-item intervals were not captured.

Landed: Tier A, including the complete record/requirement read and the explicit distinction between symbolic inputs and qualified timing evidence.

<a id="s31b-generate-device-register-field-accessors"></a>

#### S31b · Generate device-register field accessors

**Archived estimate** · S · 14 h retained estimate, actual n/a · agent-parallel

[The register contract](contracts/device-registers.md) generates pure Gallina projections/RTL constants from reviewed bindings. Native audit accepted 221 file constants without added assumptions; RTL lint and stale/source/layout refusal tests passed. A non-convertible Gallina edit was refused at compilation, not counted as a killed executable mutant. Projections perform no MMIO and prove no ownership/device refinement. Original estimate: 14 h, range 9–19; actual n/a because intervals were incomplete.

Landed: Tier A, including the full modeled-field inventory read. **K-88** holds generated equality and source validation; semantic Sail correspondence remains a reviewed judgment.

Exit evidence: the integrated native gate enumerates 221 constants in `DeviceRegisters.v` and accepts the accessor equalities with no added assumptions; integrated RTL lint accepts the generated package. Behavioral checks reject stale generated constants, source/layout changes, omitted fields, new apertures and malformed bindings. The K-88 artifact-shift mutants are detected. A separate changed Gallina shift is refused at compilation as not convertible; that refusal is not counted as a killed executable mutant. The lane log is [`/root/logs/lane-prereq-registers-20260921-device-registers.log`](retained-evidence/root/logs/lane-prereq-registers-20260921-device-registers.log).

<a id="s31c-inventory-attacker-facing-wire-formats"></a>

#### S31c · Inventory attacker-facing wire formats

**Archived estimate** · S · 8 h retained estimate, actual n/a · agent-parallel

[The wire-format inventory](../assurance/wire-format-inventory.md) records families, descriptor status, ownership and canonicity, separating reference codecs from unavailable Narcissus descriptors. Focused tests/K-88 reject malformed families, owners/symbols, stale views and descriptor promotion. A family row admits no parser. Original estimate: 8 h, range 5–11; actual n/a because the author interval omits full review/integration.

Landed: Tier A, including the inventory's correspondence to the crown-jewel member classes and the limitation that no parser is admitted by a family row. **K-88** holds the generated view and its source checks.

<a id="s31d-state-calibration-field-classes-and-the-digest-binding"></a>

#### S31d · State calibration field classes and the digest binding

**Archived estimate** · S · 8 h retained estimate, actual n/a · agent-parallel

[The calibration schema](../hardware/calibration-manifest.md) defines unpopulated classes and reserved canonical-digest binding. Focused tests/K-88 detect invalid classes/bindings and stale views; independent review passed. R5 owns concrete fields/qualified bounds; authentication, encoding and measured-boot population remain open. Original estimate: 8 h, range 5–11; actual n/a because authoring/shared integration lacked complete intervals.

Landed: Tier A, including the requirement/field-class read and independent review. **K-88** holds the generated schema view and validator; schema validation establishes no physical containment or authenticity.

## Q · Assessment actions

<a id="q1-establish-the-baseline-and-its-rejection-gates"></a>

### Q1 · Establish the baseline and its rejection gates

**Archived estimate** · Q · 1.5 h actual · agent-parallel

Separated headline claims/comparators and authored [the product-gate contract](contracts/product-gate.md) independently of admission. Host checks, mutation selftests, tools tests and typechecks passed at `f2dbdf4c6fa36c8a92168595f948fcb42e4007c3`. Envelope values remain proposed; this supplies neither ratified bounds nor R-18-004d's demonstration set. Cross-focus input-to-response has no register-owned bound.

  * Six findings.
    * **The headline blended five classes that share no comparator and restated a band no rule reads there.** The old three bullets stated the general-scalar band's ends at three sites and an approximate midpoint, none of them a site K-32's pattern reaches, it reading only the archetype table's row, and blended the classes into one *parity-or-better* sentence that pulled symmetric crypto and AI inference to parity-or-better where the vector-crypto row excludes secret operands and the second-class row calls token generation bandwidth-bound.
    * **The porting guide carried a second headline.** Line 107's *parity-to-many-×* restated the old synthesis outside the estimates, so a repair to one left the tree with two headlines.
    * **The README's five repairs stand, and one expected line number measured one off.** Seven sites at f2dbdf4 under the six site predicates, lines 7, 27, 69, 95, 112, 155 and 174, against an expected 7, 27, 69, 95, 112, 154 and 174: the overflow row sits at 155, the table's header rule at 154.
    * **A result is four clocks and never one.** Host elapsed time, target model cycles, FPGA observations and silicon measurements are the record's four column families, never summed, averaged or converted.
    * **Five envelope values are proposed and owed a ratification.** Sustained device power, enclosure temperature, update turnaround and the two inference-quality thresholds (the KL-divergence ceiling and the top-1 floor) are the physical envelope R-18-004a's fifth Accept says reaches no pre-silicon gate and Q10 reserves to the product's owner; each carries a ground and what would change it, and none binds until ratified.
    * **No register entry states an input-to-response bound across a change of focus.** R-11-023 names the change of focus, a rebinding the compositor requests and the kernel enacts at a major-frame boundary by permuting the slot→tenant map; R-07-031b's Accept lists it among the transitions enacted at that boundary, R-11-006 fits the slots to the major frame, and R-17-007 adds only that the permutation timestamps the change to the unfocused.

  * Landed: Tier A. No rule in [the registry](../../tools/check-rules.md) reads the new contract, the limits it states are a new claim class held by nothing mechanical, and a headline split is a judgment about which row owns which figure, so the mechanical conditions Tier B is admitted on are not met and saying so is cheaper than a rule that would hold a table of proposed values.

<a id="q2a-demonstrate-the-lowering-route-host-only-on-a-wire-parser"></a>

#### Q2a · Demonstrate the lowering route host-only on a wire parser

**Archived estimate** · Q · 4.3 h actual · agent-parallel

Demonstrated one host-only descriptor check's assumption-free Gallina-to-Bedrock2 derivation and reproducible C emission. C printer, plain-RISC-V compiler and machine connection are separate unchecked/unavailable boundaries; the verified backend emits RV32, not purecap. Owner-constant edits replayed cheaply while specification tightening required proof repair. Host checks, mutation selftests, tools tests and typechecks passed at `d12bc11`; target execution/storage/cycles and manual-route proof comparison were not taken. [The regeneration record](../../tools/bedrock2-lowering/DIGESTS.md) owns output identities and boundary audit.

  * Ten findings.
    * **The route's checked relation covers the first of four boundaries and the other three are not near.** Only Gallina to bedrock2 is checked, at `Qed` under no axioms; the printer carries no theorem, the compiler's theorem is about a target the register forbids, and nothing relates any of it to the Sail model (second bullet).
    * **The maintenance cost of relational compilation is asymmetric, and the expensive direction is the specification.** A constant moved in the owner costs zero component lines and one regeneration; a precondition moved in the component costs the derivation, which stops at seventeen sites and emits nothing.
    * **The reaching exit's gap on this program is its whole stubbed-arm set, every arm one the program needs.** The lowering item took the same measurement; this second, larger program shows 16 arms against its 19, so the census sizes the gap and is not a property of one program.
    * **The verified backend's operation compiler takes no instruction-set argument, so an instance declared for the base integer set emits multiply instructions from the M extension.** `compile_op_register` maps `mul`, `mulhuu`, `divu` and `remu` to their own instructions unconditionally, and this component's array index scalings come out as that many such instructions under an `RV32I` instance.
    * **The generated C is 5.9 times a hand-written C of the same check by bytes and 2.4 times by instruction, and the proof side of that comparison is not taken.** The route re-materializes each bound boolean and gives every refusing path its own status assignment; the printer's preamble is a seventh of the difference.
    * **The generated owner fixes every width and count and fixes no field order, so a consumer's offset arithmetic restates the profile's prose and nothing holds it there.** The component computes each offset itself in the order section 4.2 states; the owner carries that order only as the summation order of two definitions.
    * **The item names a wire parser as the component and the tree carries none to lower.** The wire-format inventory row reads `not authored`, no item on the plan authors one, and no decoder over bytes exists under the proofs tree, so the demonstration authors its own component under the tools tree, and the inventory row is unmoved by this landing.
    * **Two register entries assume a single lowering path carrying both proof transport and an admissible target, met again on a second program.** One requires the synthesis be counted as transport rather than an anchor and the other admits a verified compilation step with no clause about where the transport stops, and this loop is again the exit with the C and without the theorem.
    * **The intermediate language the register, the specification and the plan all name for this route is emitted by neither exit, met again on a second program.** The reaching exit emits C source text and the verified exit encoded machine words, and neither emits the named intermediate.
    * **The proof gate's switch no longer carries its prover and nothing else, and two tracked sites still say it does.** An inventory of that switch today lists four Rocq libraries beside the prover, installed by other work, where the page recording the lowering stack's terms states the emptiness as a deliberate property.

  * Landed: Tier A.

<a id="q2c-scope-and-assign-the-cheri-primitive-and-representation-foundation"></a>

#### Q2c · Scope and assign the CHERI primitive and representation foundation

**Archived estimate** · Q · 0.6 h actual · agent-parallel

[The foundation map](../hardware/cheri-foundation-map.md) rejects commissioning missing common CHERI logic/representation at available scope/price. Independent/integrated review preserves R-13-016's translation-agreement duty and concrete laws required by a pilot. Integrated document checks, mutations and typechecks supply no primitive implementation or target proof. Closing review differs from original estimate scope and is excluded from calibration.

Landed: Tier A. Independent and integrator reads accept the reasoned rejection,
its required-route correction and preserved implementation obligations. The
checker cannot decide theorem adequacy or affordability.

<a id="q2d-execute-the-adapted-copy-once-descriptor-on-purecap-sail"></a>

### Q2d · Execute the adapted copy-once descriptor on purecap Sail

**Archived estimate** · Q · 0.16 h actual · agent-parallel

On 2026-12-28 at `d91b9b702`, the [target adapter](../../tools/vos/descriptor_target.py#_adapt)
combined the pinned staging body and header check. The installed Rupicola
9.2.0 switch regenerated the [recorded header bytes](../../tools/bedrock2-lowering/DIGESTS.md).
They also matched the retained 9.2.1 emission. This run supplies no new
9.2.1 switch qualification. The HoldFast lowering at `c010e0bd` matched
the reviewed staging receipt.

The retained Q39 `qual-v2-1` compiler and focused Sail build from
`e9be80dba` passed the [staged descriptor trial](../../tools/bedrock2-lowering/README.md#staged-descriptor-trial).
The clean image, SHA256 `81bdeac7d4e4f015224ed9c0e039428a6f0832ad78fbd51c138dad7c4607e5d5`,
contained 5,164 text bytes including the harness. It retired 100,006
instructions with HTIF 0 and trace digest `f2777fbf1a2be977`.
Q3d owns the shared behavioral comparison and defects.

Of Q2b's 6–14 h, 1.5–3.5 h covered the bounded pointer adaptation, image
and execution. The remaining 4.5–10.5 h retains the checked connection
through Clight and Sail, independent grants, ownership on every exit
and the manual comparison. The harness supplies one writable arena.
The pointer substitution has no refinement proof. This split has no
separate prior estimate for calibration.

Landed: Tier A.

<a id="q3a-connect-the-capability-helper-property-suite-to-the-narrowed-model"></a>

### Q3a · Connect the capability-helper property suite to the narrowed model

**Archived estimate** · Q · 4.3 h actual · agent-parallel

Transcribed the capability properties for the narrowed model because the pin cannot load unchanged. The suite has 17 carried, 2 restated and 14 new properties; five absent upstream subjects are named. All 33 solver verdicts proved, with non-vacuity/boundary probes separate. Host/model checks passed at `7ee702c`. Solver cost makes mutation unaffordable here; transcription/probe limits and the still-owed edge case remain findings.

  * Eight findings.
    * **The pinned suite loads at neither the compiler nor the record, so what connects it is a transcription, not a run of the pin.** `EXTZ` is a type error under Sail 0.20.2 and the property bodies read four fields the narrowing spent, so the pin's `smt` target cannot be pointed at this model and its `check_properties` target needs an Isla that is not installed.
    * **Five upstream properties have no subject at these widths and their contract is restated nowhere.** `getRepresentableLength` and `getRepresentableAlignmentMask` left with `cram` and `crrl` at M0.6f and the obligation they carried moved to the static memory plan, where no property and no register entry states it as a checkable claim.
    * **R-15-007a's owed edge case is exercised and stays owed.** The entry says the format's property harness owes the containment domain as a case; `propSetBoundsContains` states it, `propSetBoundsWellFormed` states well-formedness inside it, both are proved, and the probe dropping the domain is satisfiable.
    * **`encodableCap` is neither identically true nor identically false, and one of the two domains is probe-pinned while the other is read.** Both guarding premises were put to the solver as the properties that drop them rather than assumed: the property asserting every `Capability` round-trips is satisfiable, so the predicate is not identically true; the three concrete reset capabilities are proved encodable, so it is not identically false; and the containment property with its domain inverted is satisfiable, so the 2^36 bound in `propSetBoundsContains` restricts something.
    * **A property naming two `perms_narrow` calls does not emit at this shape.** `perms_narrow` is a thirty-two-way search the SMT backend unrolls: one call is about 390,000 bytes of SMT-LIB and a fifth of a second of solving, while a property naming three and a probe naming two each ran past 900 s of emission with no file written and were stopped.
    * **A seed oracle over these properties is not affordable at their measured cost.** A mutant changes the model, so no emission is reused and each pays the whole 751.1 s emission before any solving, so a sample of ten is over two hours in one lane before the oracle itself is written.
    * **A populated gitlink stamps the emulator's revision `-dirty` from the guest while the host reads the tree clean.** cmake's `git describe --tags --always --dirty --broken` runs under `GIT_DIR` and `GIT_WORK_TREE` and consults the submodule, which reports modified in WSL over a Windows checkout, so `run.py model reference` printed `0affe37-dirty` with the pin populated and `0affe37` with it de-populated, at one commit and one worktree.
    * **A derived count carried into a note was never any tree's answer, and the half a reader spot-checks agreed.** The lane's report quoted K-63 as resolving 1,689 citations across 98 files.

  * Landed: Tier A. The landing edits a licence position (a vendored row, a retained notice, a pin's Use cell), which is the full read whatever else it carries; it also makes a new claim about the format's properties that no rule holds, K-88 holding the bundle and K-80 and K-81 the licence paths and the pin id but nothing holding the census or the verdicts.

<a id="q3d-check-generated-descriptor-cases-and-compiled-mutations"></a>

### Q3d · Check generated descriptor cases and compiled mutations

**Archived estimate** · Q · 0.14 h actual · agent-parallel

On 2026-12-28 at `d91b9b702`, `descriptor-trial` passed 1,268 native
cases under ASan and UBSan and 41 selected cases in the
[Q2d image](#q2d-execute-the-adapted-copy-once-descriptor-on-purecap-sail).
The [oracle](../../tools/vos/descriptor_trial.py#Profile) uses the
reference declaration and status owner. The native trace transcript had
SHA256 `262b27002c171dce04445e322718e7412435dbec62e32f862b232e61446845ff`.
The target matched 3,953 non-stack effects. Both campaigns killed all
five compiled controls with the predicted behavior. Skipping initialization,
changing the copied bytes and passing capacity instead of length affected
the observed results or bytes. Repeating a source read and validating
the external header required the ordered access check. No control was
stillborn or survived. The three [reader tests](../../tools/tests/test_descriptor_trial.py)
and seven CI selection tests passed.

Of Q3b's 10–24 h, 3–7 h covered case generation, observations and the
compiled controls. There was no separate calibration estimate. The
remaining 7–17 h retains the functional proof, common-mode assessment
and reviewed fault-model application. The comparisons share a layout
interpretation, use stable input and omit stack semantics.

Landed: Tier A.

<a id="q3c-author-the-protected-sequence-fault-model-specification"></a>

### Q3c · Author the protected-sequence fault-model specification

**Archived estimate** · Q · 20 h retained estimate, actual n/a · agent-parallel

[The protected-sequence fault model](../hardware/protected-sequence-fault-model.md) states R-16-008f's single-fault transition relation over `try_step` and `run_hart_active` in [postlude/step.sail](../../model/model/postlude/step.sail), with both perturbation sites (`corrupt(w')` at `F_Base` binding and `skip` substituting `Retire_Success()`), activation boundaries (`PC` in `R`, `PCC` capability authority, `N`-step composition bound), all three R-16-008c sequence-class boundaries and data-reduction completeness readings, the three-class partition with named exclusions (including transient datapath/fetch-path strikes, stored-state ECC, multi-fault activations, out-of-region steps, and resident dictionary bundles), concrete witnesses (`N`, `F`, `C`, `X`, and naive-OR refutation `W_or`), and the named R-16-008f first-silicon bring-up characterization. All seven Q3c review findings were closed by register acts at `d60d7cd5`, and [the crown-jewel inventory](../assurance/crown-jewels.md) row 24 (`CJ-SAIL`) moves to `authored`.

Verified across all 23 cited Sail symbols in 10 curated Sail files; `python tools/run.py markdown` and `python tools/run.py check --through K-39` passed (`exit 0`) at worker handoff `9b1c2b17`. Limits and downstream owners: U-19 owns the Coq detection theorem quantifying over this accepted relation, R-16-008c/R-05-029 own compiler instrumentation and binary admission checks, first-silicon bring-up characterization owns physical/dictionary correspondence (`R-17-058b`), and R-05-150 independent release review remains a release gate. Host CI and cold Guest CI remain user-managed pending checks.

Calibration: original estimate 20 h, range 8–32; retained estimate, actual n/a · agent-parallel. Discovery and initial Tier-A authoring/review ran across earlier sessions whose partial intervals are excluded from measured calibration.

Landed: Tier A. No checker rule enforces semantic fidelity of the fault relation, so completion rests on reading all three sequence classes, the two-site perturbation rules, exclusions, and witnesses against the register entries and Sail sources.

<a id="q4a-measure-host-side-inference-demand-and-state-the-target-traffic-budget"></a>

#### Q4a · Measure host-side inference demand and state the target traffic budget

**Archived estimate** · Q · 9.5 h actual · agent-parallel

[The inference-demand report](../performance/inference-demand.md) records host measurements, tensor/cache demand, quality comparison and target traffic budgets at `87ce1e3`. Publisher digest checks/generated records establish inputs. Host observations neither measure target speed nor establish its bottleneck. Complete demand exceeds the minimum island grant; cache placement stays conditional and Q1 owns quality acceptance. Measurement variability limits ordering; host repacked weights differ from target storage.

  * Twelve findings.
    * **The floor's inference member and the floor's bandwidth line are jointly satisfiable only at a grant well above the stated minimum, and the aggregate is where the room has to come from.** At R-18-004a(vii)'s own rate and context, a three-billion-parameter model at a real four-bit density demands 9.29 GB/s of weight stream before any cache is read and whichever class the cache is on, above R-18-004b's 8 GB/s M-class grant floor, and 12.50 GB/s with the cheaper cache, 62% of the 20 GB/s aggregate that entry also requires to carry scanout, the compositor, the decode pool and the camera ring concurrently with it.
    * **The floor says *four-bit* and no artifact says what four-bit costs in bytes.** Every published four-bit format of a model this size costs more than four bits per parameter once block scales and the wider embedding and down-projection tensors are counted: 4.955 on the file measured, which the loader's own `4.95 BPW` agrees with.
    * **A pin taken from a release page is not a pin, and a correction that stops at the prose is not a correction.** The commit this lane and its brief recorded as a release carries the build tag `b10816` and nothing else, and sits seven commits after the `v0.4.0` tag, and its binaries report `0.4.0-dev`.
    * **A throughput comparison carries only what its own standard deviations resolve.** The eight per-file rows, taken over nearly three hours beside nine lanes and across a power change, put the widest file fastest in all four columns, the reverse of what bytes predict, while one invocation over the five files, twice, resolves the four-bit file above every wider one at 5.7 combined standard deviations and does not separate the three widest from each other at three repetitions under contention.
    * **This backend holds the repacked weights a second time, and the repacked set is identifiable to the byte.** For the four files whose block type it repacks, the second buffer is every tensor less the 784,384 bytes of `f32` normalizations; for the one it does not, the `q6_K` embedding alone (the loader figures and byte counts are in the allocation bullet above).
    * **Two five-bit formats show that bits per parameter alone do not determine quality.** `Q5_0` and `Q5_K_M` differ by 0.131 bits per parameter, and the k-quant divides mean KL divergence by 5.6 and lifts top-1 agreement by 8.3 points, tens of combined standard errors wide, because one carries a single scale over 32 elements and the other a super-block scale and minimum plus a per-sub-block scale and minimum over 256 (figures and block layouts in the bullet of the same title).
    * **The realized narrowing factor is bounded well below the nominal width ratio, because the head and the block scales do not narrow with the block type.** [The estimates](../performance/performance-estimates.md) read narrower weights as "a factor of two to four directly on bandwidth" against a nominal width ratio.
    * **The comparator's base is itself a quantization, and one of the instrument's three columns fails its own self-check.** The only permissively licensed dense GGUF at this size publishes no unquantized weight at its pinned revision, so the widest weight, and with it the base every divergence is measured against, is an eight-bit file.
    * **The two terms `llama-bench` excludes and the plan's item names do not move a token rate on this host.** Sampling stays under a tenth of one percent of every end-to-end total and the tool's own unaccounted term is 10.18 to 14.61 ms (exit evidence).
    * **The second-class capacity comparison has no per-consumer split and its figure is a floor, so a single-consumer measurement cannot be closed at that entry.** The 3.2 GB usable payload is R-18-004b's *at least* 4 GB less an exclusivity fraction of *at most* 20%, summed over R-15-247s's second list for the whole roster, of which the inference server is one member; the floor's own projected model takes 88% of it under the cheaper cache before any other consumer is placed.
    * **A truncated download passes every size-free check and only the publisher's own digest refuses it.** Two of the five weights ended at `curl` exit 56 at 57% and 32% of their length; both loaded far enough to look like files, and the tree listing's SHA-256 caught them before either was measured.
    * **The KV cache's memory class is a placement nobody has taken, and the budget's second-largest term rides on it.** R-18-004a(vii) places the model wholly on the second class and fixes nothing about the cache; R-15-247s's second list names bulk by volume and model weights and names no cache, and its criterion is latency-criticality, which a cache read once per generated token can be argued either side of.

  * Landed: Tier A.

<a id="q5a-export-the-placement-problem-and-search-it-over-the-standing-plan"></a>

#### Q5a · Export the placement problem and search it over the standing plan

**Archived estimate** · Q · 1.3 h actual · agent-parallel

Exported [MemoryPlan](../../proofs/MemoryPlan.v) witnesses and searched a declared finite base-placement set. Python checks mirror Gallina definitions; results admit no image and change no witness. Export/check/search and host validation passed at `2957352`. Owner, bank and separate reservation/timing fields are absent; footprint is independent of bases and improvement is over demo values. Q5b owns the composed-workload comparison.

  * Eight findings.
    * **The plan carries no owner and no bank, so two of the register's own terms cannot be exported.** R-08-012a's third locality term is bank spreading over banks the plan does not model, R-15-228a making the map an input the plan reads only as `island_of`, `island_base` and `island_span`; R-08-045's per-line-item charge is read over `placed` as region indices with no line item named.
    * **The footprint is not a function of bases, so a base search cannot reach R-08-012a's first objective.** The proven simultaneous peak is decided by live ranges and lengths alone; bases move span used, unused reservation with it one for one, and padding.
    * **The improvement found is over witness values and credits nothing.** The demo plan's bases were chosen to exhibit refutations, region 6 at 224 being the odd-base witness's neighbour, so the packings of the exit evidence, 32 bytes tighter in island 0 and 16 in island 1, show only that the machinery reaches an admitted assignment better than the standing one.
    * **The brief's ground for refusing OR-Tools was false the day it was written; the refusal stands on the item's own order.** The scout recorded ortools 9.15.6755 as shipping cp310 to cp313 wheels only; the same PyPI record read 2026-09-05 lists 34 wheels over cp39 through cp314.
    * **The candidate set is chosen by the plan it compares against.** Defining the quantum by the standing plan's own bases, their gcd from the island's base, makes the standing plan a member and the set small enough to walk, and a standing plan at coarser offsets yields a coarser grid; the finer granule grid (356,944,861,377 and 7,321,746,600 points at `2957352`) is counted and printed beside the enumerated one and never walked.
    * **The contract restates two facts the tool owns and no rule holds the restatement.** §2 quotes `PREDICATE` verbatim and §4's table restates `CONSTRAINTS`'s check-to-entry pairs; a change to either in [vos/memplan.py](../../tools/vos/memplan.py) leaves the document stale with no finding.
    * **`docs/background/critique.md:154` becomes a claim to re-read on landing.** The paragraph says nothing in the corpus prices packings; this landing prices a packing on span used, unused reservation and padding over a witness plan.
    * **The comparison on admitted workload is Q5b's and owed behind Q1 and a composed roster.** No admitted-workload comparison is taken and no composed roster exists to compare on: the plan's figures are witness values carrying no composition claim, R-18-004d's demonstration set is unauthored, R-18-004b's per-class resident bytes are summed by a whole-program plan that does not yet exist, and the absolute limits are Q1's to state.

  * Landed: Tier A.

<a id="q6a-decide-a-credible-memory-supply-path"></a>

#### Q6a · Decide a credible memory supply path

**Archived estimate** · Q · 4 h retained estimate, actual n/a · agent-parallel

The [dated public-source screen](../hardware/memory-supply-screen.md) accepts Q6a's
explicitly permitted undecided arm. Relevant imec/NanoIC exploration access exists,
but same-stack repaired specimen delivery, usable payload and fixed-grant bandwidth
remain unestablished. The screen retains the full release demand, assigns the
missing physical evidence to its owners and returns to Q10 before broad laptop
implementation. No supplier was contacted or physical coefficient admitted; Q6b,
R5/R5a and the downstream physical/product joins remain open.

The integrator's Tier A read checked the existing demand/placement/architecture
boundary, dated primary readings, coefficient ownership and the contract's
undecided acceptance arm. Focused document checks passed on the worker's committed
inputs; the settled batch's hosted validation is recorded in its fan-out journal.
The original 4 h estimate, range 2–6, is retained because the initial agent-session
timestamp was not captured and a later partial timer cannot recover total effort.
No elapsed actual or measured physical progress is inferred from that weight.

  * Landed: Tier A.

<a id="q7-qualify-remanence-and-key-lifetime-across-both-memory-classes"></a>

### Q7 · Qualify remanence and key lifetime across both memory classes

**Archived estimate** · Q · 14 h retained estimate, actual n/a

The laptop product declines deployments that require a confidentiality window after uncontrolled power loss. The product decision at `63586378` satisfies Q7's refusal arm. The review reconciled the recorded scope with R-15-199, R-15-200, R-17-058f and R-17-059a. R5 and R5a still owe construction-specific measurements of bulk, first-class and key-state recoverability. Reconsidering a protected deployment requires a declared window and complete all-copy evidence. [Remanence threat decision](../hardware/remanence-threat-decision.md#4-acceptance-and-ownership)

Original range 8–20 h. The original decision's full authoring and review intervals were unrecorded.

Landed: Tier A.

<a id="q10-i-review-the-process-and-macro-delivery-path"></a>

#### Q10-i · Review the process and macro delivery path

**Archived estimate** · Q · 0.09 h actual · agent-parallel

On 2026-12-12 at `924ec330f`, the [provider review](../hardware/memory-supply-screen.md#nanoic-edram-delivery-review) rejected imec's NanoIC eDRAM v0.0 kit as a delivery path. The licence and technical annex cover simulation. The reported cell measurements and macro projections establish no same-stack fabrication, repaired specimen, preparation or laboratory access. The review checked Q5a's placement constraints and R4's measurement boundary, and corrected the screen's attribution of the second-class payload minimum to both classes. Neither class has qualified usable capacity or sustained service evidence.

Supply remains undecided for the unchanged laptop. The [unresolved inputs](../hardware/memory-supply-screen.md#4-unresolved-evidence-and-owners) retain their owners. Q34f/g/h and Q41a/b remain gated. No physical coefficient, procurement, replacement product or Q10-ii verdict follows.

Landed: Tier A.

<a id="q11-bound-the-reach-of-a-run-ahead-fetch-or-record-that-it-is-unbounded"></a>

### Q11 · Bound the reach of a run-ahead fetch, or record that it is unbounded

**Archived estimate** · Q · 0.3 h actual · agent-parallel

R-15-104a bounds complete run-ahead transfers against current PCC/executable regions before issue, with stale-authority handling and drain/timing duties. Optional suppression raises no early architectural exception. Changed pairs were read/blessed and complete host validation covered the settled documents. No independent depth cap, fence-cost bound or boot implementation was accepted.

Landed: Tier A. This is a register decision; no Sail fetch-buffer execution is
claimed.

Related findings: F-318.

<a id="q12-re-derive-the-inference-floor-against-a-ternary-weight-format-and-state-its-prompt-processing-term"></a>

### Q12 · Re-derive the inference floor against a ternary weight format and state its prompt-processing term

**Archived estimate** · Q · 0.6 h actual · agent-parallel

[The ternary record](../performance/ternary-static-demand.md) verifies publisher identity/static demand at `cd244c4869a2fbcb6b46c695060ab292e5bc8589`: 2.251451 tensor bits/parameter and 11.699/8.868 GB/s with declared caches, both above the 8 GB/s minimum. These are not target throughput. [The prompt decision](../performance/prompt-processing-term.md) refuses an unsupported threshold; Q1/Q4b own quality/target measurements. Review and malformed-cache tests passed without supply-floor change.

Landed: Tier A. The review checks measurement predicates, publisher identity, floor arithmetic and the refusal against the item's entry contract; a generated-record equality check cannot decide those claims.

<a id="q13-pin-the-bring-up-wasm-interpreter-and-re-read-its-ranking-against-the-absent-predictors"></a>

### Q13 · Pin the bring-up Wasm interpreter and re-read its ranking against the absent predictors

**Archived estimate** · Q · 0.7 h actual · agent-parallel

Pinned the unverified interim to wasmi v2.0.0 with [terms/use](../../THIRD-PARTY.md#the-bring-up-wasm-interpreter) recorded. The porting guide classifies rankings against absent predictors and takes indirect threading's footprint trade. Register decisions preserve Wasm 2.0 and refuse unqualified validation shortcuts. Source/build comparison and adversarial review passed; no runtime was incorporated and no host ranking supplies target rate or verified-engine qualification.

Landed: Tier A. No rule holds what this item created: the verdict table, the pin's survive-curation split and the threading choice are prose no checker reads, and the two register acts are decisions inside existing Accept clauses rather than a new held fact, so Tier B is unavailable here on K-88's own reading. The porting guide's own restatements of upstream feature-set facts are read at the pin and dated there rather than held by a rule.

<a id="q14-reach-the-third-matrix-track-and-record-what-already-answers-in-memory-compute"></a>

### Q14 · Reach the third matrix track, and record what already answers in-memory compute

**Archived estimate** · Q · 0.5 h actual · agent-parallel

[The comparison](../background/architectural-alternatives.md#x86-acearm-sme-architectural-state-not-imported) records AME/IME/VME constraints and digital/analog in-memory-compute dispositions, correcting gain-cell attribution and M0.8c inventory claims. Focused/integrated document checks passed. No matrix track, instruction surface, pin or physical array was admitted.

Landed: Tier A. The integration read accepts the bounded comparison and citation correction; no matrix surface or pin is admitted.

<a id="q15-weigh-the-contactless-proximity-surface-and-take-an-arm-on-each-of-its-four-uses"></a>

### Q15 · Weigh the contactless proximity surface and take an arm on each of its four uses

**Archived estimate** · Q · 0.5 h actual · agent-parallel

R-17-051b refuses first-release proximity-coupled radio, card emulation and payment/transit/identity roles. Alternatives record costs/portability losses, preserving contact-side smartcard/radio duties. Review, co-reads and document validation support the decision. ISO/IEC 18013-5 was unread and no decision relies on its clauses. No implementation was accepted.

Landed: Tier A. The co-read ledger moved, one checker disposition row was added so that the refusal vocabulary raises its candidate rather than being worded around it, and no named rule holds the fact this item created.

<a id="q16-decide-whether-the-first-release-carries-messaging"></a>

### Q16 · Decide whether the first release carries messaging

**Archived estimate** · Q · 0.3 h actual · agent-parallel

R-17-051a refuses SMS/MMS/RCS and bundled Internet messaging while preserving generic bytes and voice/IMS duties. [The alternatives](../background/architectural-alternatives.md#first-release-messaging-refused) record text-only SMS costs and usability losses. Document validation/paired review passed. This is a roster decision without model, proof or device execution.

Landed: Tier A. The register/prose read covers R-12-041, R-12-042, R-17-051a and R-18-004, including a messaging-service counterexample, generic-byte exceptions and the preserved voice obligation. Future messaging requires the register amendment and composed acceptance the new entry states.

<a id="q17-name-the-display-protocol-decline-at-its-target-and-rule-the-clipboards-grantable-class"></a>

### Q17 · Name the display-protocol decline at its target and rule the clipboard's grantable class

**Archived estimate** · Q · 0.2 h actual · agent-parallel

Specified the display typed-IDL/delegation boundary and clipboard ordinary-object grant. Paste designates immutable snapshot/authenticated recipient, consumes one-shot authority before delivery and retains trusted panel/input transition. Counterexample review/document validation passed. Implementation, measured latency and usability stay with existing owners.

Landed: Tier A. This closes the document decision, with implementation and usability evidence still owed by the existing component owners.

<a id="q18-bind-proof-headers-to-requirement-references-without-copying-normative-text"></a>

### Q18 · Bind proof headers to requirement references without copying normative text

**Archived estimate** · Q · 0.2 h actual · agent-parallel

Confirmed the existing writer/K-108/K-109 citation/fingerprint contract. Focused tests/selected mutants passed; corruption across authored manifests was repaired with original proof/export bytes restored and second pass a no-op. Citation sets/Gallina statements were unchanged. Closing validation over existing implementation supplies no comparable original-effort actual.

Landed: Tier A. The existing holder rules decide manifest equality and exclusion; the attended read also checks the unchanged authored meaning. Final batch evidence is recorded with Q11.

<a id="q19-qualify-existing-proof-tooling-and-one-reusable-component"></a>

### Q19 · Qualify existing proof tooling and one reusable component

**Archived completion**

Closed bounded tooling decisions and canceled the uncommissioned generic trial. Child outcomes distinguish rejected qualification from canceled execution; mandatory compiler/admission/assurance duties retain owners.

Landed: Tier A.

<a id="q19a-qualify-source-oriented-proof-diagnostics-and-rendered-review"></a>

#### Q19a · Qualify source-oriented proof diagnostics and rendered review

**Archived estimate** · Q · 14 h retained estimate, actual n/a · agent-parallel

Rejected the presentation candidate under [the qualification contract](../assurance/proof-qualification-contract.md#q19a-and-q19b). At `cab1edadaeac56313c803ae511b3b76d2886a543`, replay showed stale successful rendering after an import definition was renamed; a fresh cache correctly failed. Source/configuration controls refused bad inputs and proof sources were unchanged. Positive qualification, human review-effort comparison and Q20b's environment prerequisite were not supplied; adoption must reopen the original predicate.

Original estimate: 14 h, range 8–20; actual n/a because earlier qualification/recovery lacked complete item-specific author/setup/review intervals. Machine replay timings cannot reconstruct effort or establish savings.

Landed: Tier A. The read checks the negative-outcome rule, the reproduced failure and the unmet downstream prerequisite separately; no normative entry or co-read pair changes.

The [replay receipt](retained-evidence/root/build/q19a-closeout-20260916-b/receipt.json) binds the commands, inputs, diagnostics and rendered output for the reproduced rejection. Its experiment SHA-256 is `7de444800811063b924313adafc41cffeb3efa6ae605d0235a17e22209976610`. The [replay instructions](../assurance/proof-tooling-qualification.md#reproducing-the-rejected-rendering-candidate) require an unused work directory and describe the exit convention.

The integration validation record is [`out/q19a-closeout-20260916/validation.json`](retained-evidence/out/q19a-closeout-20260916/validation.json.archive.gz): base revision above, the replay script and the three changed documents as the uncommitted scope, `python tools/run.py proofs` over unchanged proof inputs, and `python tools/run.py --fix --tests --summary out/q19a-closeout-20260916/host-gate.json` over the settled batch. The receipts carry the verdicts. Target execution is not claimed.

<a id="q19b-qualify-selective-libraries-and-replayable-automation"></a>

#### Q19b · Qualify selective libraries and replayable automation

**Archived estimate** · Q · 2.2 h actual · agent-parallel

[Selective-library trials](../assurance/proof-tooling-qualification.md) retained handwritten helpers after Stdlib, Equations and standalone sauto comparisons. CopyRing statements/empty assumptions were preserved; clients replayed and concrete/transport trials passed without global UIP. Incorporation was declined and the locked environment unchanged. The 2.2 h is a conservative overlapping upper bound over shared intervals, excluded from calibration. Q19a provides no presentation environment.

Landed: Tier A.

<a id="q19c-test-one-generic-bounded-component-over-proved-cheri-primitives"></a>

#### Q19c · Test one generic bounded component over proved CHERI primitives

**Archived disposition** · struck

Canceled before execution on 2026-09-26: concrete laws/machine connection were unavailable and uncommissioned. Former 21 h, range 12–30 estimate removed without execution credit. Required lowering/correspondence/admission/validation stay with owners. Re-entry needs a current consumer, checked prerequisites, usable environment, finite stop threshold and full reviewed estimate under a new suffixed ID.

Landed: Tier A. This is a scope disposition, not successful execution of the canceled trial.

<a id="q20-test-the-combined-language-and-production-artifact-goal"></a>

### Q20 · Test the combined language and production-artifact goal

**Archived completion**

Retained the reviewed contract and canceled uncommissioned workflow/promotion trials. Mandatory producer duties remain; no experiment is recorded as executed.

Landed: Tier A.

<a id="q20a-author-the-combined-acceptance-and-benchmark-contract"></a>

#### Q20a · Author the combined acceptance and benchmark contract

**Archived estimate** · Q · 0.5 h actual · agent-parallel

[The workflow contract](https://github.com/symbiogenesis/HoldFast/blob/main/docs/assurance/workflow-contract.md) fixes parser client, held-out service, exits/cases, semantic probes, evidence identities and cost thresholds. Independent/integrated review and host document checks passed with proof/model/interfaces unchanged. The contract is authored; trials are unopened and missing copying baselines remain entry conditions.

Landed: Tier A. The independent read covers the intended outputs, every exit, negative-case obligations, semantic invalidation and full-cost comparison; mechanical document checks cannot decide those contracts, and no Tier-B holder is claimed. The absence of copying baselines is an explicit trial-entry condition, per Q20a's permission to prepare its contract before those implementations exist.

<a id="q20b-compare-one-integrated-source-and-proof-workflow-on-a-held-out-client"></a>

#### Q20b · Compare one integrated source and proof workflow on a held-out client

**Archived disposition** · struck

Canceled before execution on 2026-09-26: no qualified presentation environment/generic instance released the trial. Former 14 h, range 8–20 estimate removed without execution credit. Mandatory duties remain; re-entry needs Q19c's conditions and a new suffixed ID.

Landed: Tier A. This is a scope disposition, not successful execution of the canceled trial.

<a id="q20c-join-the-optimized-artifact-to-its-evidence-and-measure-production-promotion"></a>

#### Q20c · Join the optimized artifact to its evidence and measure production promotion

**Archived disposition** · struck

Canceled before execution on 2026-09-26: workflow/production-evidence prerequisites were unavailable. Former 18 h, range 10–26 estimate removed without execution credit. Required correspondence/validation remain with producers; re-entry needs Q19c's conditions and a new suffixed ID.

Landed: Tier A. This is a scope disposition, not successful execution of the canceled trial.

<a id="q21-scope-the-unified-language-core-and-compiler-route-comparison"></a>

### Q21 · Scope the unified language core and compiler-route comparison

**Archived completion**

Children decline core qualification/paired compiler commissioning, retaining contracts/reopening evidence. Q2c's foundation rejection and Q20a protocol stay the common boundary. Existing compiler duties, parser waypoint and checked-law gate are unchanged; the parent has no estimate/actual.

Landed: Tier A. The integrated read distinguishes a commissioning decision from
an implemented trial or production theorem.

<a id="q21a-specify-the-core-design-and-its-qualification-contract"></a>

#### Q21a · Specify the core design and its qualification contract

**Archived estimate** · Q · 0.3 h actual · agent-parallel

[The core contract](https://github.com/symbiogenesis/HoldFast/blob/main/docs/language/core-design.md) rejects at unavailable/unpriced returned-view laws and missing frontend admission. Exit, reborrow, cleanup, source and diagnostic-generation obligations remain. Independent/integrated review accepted corrections; closing review is excluded from calibration. No language refutation or implemented metatheory/frontend qualification is established.

Landed: Tier A. The reasoned rejection closes this decision while preserving
its conditional contract and reopening evidence. No metatheory, frontend
implementation or executed qualification case is claimed.

<a id="q21b-price-the-compiler-alternatives-and-define-their-artifact-trial"></a>

#### Q21b · Price the compiler alternatives and define their artifact trial

**Archived estimate** · Q · 0.2 h actual · agent-parallel

[The route contract](https://github.com/symbiogenesis/HoldFast/blob/main/docs/assurance/compiler-route-contract.md) rejects commissioning without full-endpoint price for contextual foundation, direct producer and maintenance. Independent/integrated review preserves equivalent endpoints/evidence and mandatory duties. Closing review is excluded from calibration; paired budget is conditional/unbooked. Neither route receives a feasibility, performance or production-theorem verdict.

Landed: Tier A. The read accepts this commissioning rejection and reopening
contract. It establishes no performance comparison, route infeasibility, licence
grant or production theorem.

<a id="q22a-qualify-revocation-completion-and-reuse"></a>

### Q22a · Qualify revocation completion and reuse

**Archived estimate** · Q · 1.4 h actual · agent-parallel

The [qualification](../assurance/revocation-qualification.md) connects the bounded host model to Sail's authority and reclamation paths, distinguishing bitmap publication, semantic completion and physical reuse. Its holder map, loan inventory, single-core islands, proxy topology and service-cost assumptions remain explicit. Missing jobs or acknowledgements refuse completion; timeout retains quarantine and supplies no physical-containment evidence.

At authoring revision `e384832bb3e94b7c087aa9341f43b7506e9b9848`, focused tests pass; the integrated revocation assessment covers generated cleanup orders and refusal cases. M4.4 and R2 own implementation and proof connections. The integrated host gate passes; no guest evidence is claimed. Shared integration effort is charged here once, not at Q22b or Q22c.

* **Finding: an exact context restore is not a revocation barrier.** `PartitionContext.v`
  restores saved values and tags and supplies no revocation sanitation. M4.4 must
  connect a sanitized saved image or the defined filtered-load result to that
  relation; R2 must establish the actual proxy and device completion boundary.

Landed: Tier A. The attended read covers the source/model relation, the admission
and scheduling premises and the bounded result's limits; behavioral tests do not
become a universal temporal-safety theorem.

<a id="q22b-qualify-the-witness-policy-and-its-transitions"></a>

### Q22b · Qualify the witness policy and its transitions

**Archived estimate** · Q · 0.6 h actual · agent-parallel

The [qualification](../assurance/witness-policy-qualification.md) fixes the witness policy's fault, authentication, persistence and recovery assumptions. Continuous replacement needs terminal closure under the old policy and acceptance by the new one; authenticated rebootstrap starts a fresh trust scope. Availability and separately valid selective histories remain distinct.

Focused tests pass at `720ab3dcbaca85c795b3e2b2abe774c377b9d7ff`; the integrated assessment checks policies and quorum/fault assignments against the actual acceptance predicate. Independent review accepts the bounded scope. Ideal authentication and protected antirollback state remain assumptions. M5.5, M6.2c and M5.4 own formalization, validation/refinement and consumption. Q22a owns shared integration evidence and effort.

* **Finding: individually safe witness populations do not establish continuity between
  them.** A shared prefix alone fails the disjoint-policy counterexample: ordinary
  certificates at a shared prefix leave both epochs able to grow conflicting
  histories, so the qualified interface requires the terminal closure or
  authenticated rebootstrap with a replaced trust scope stated above.

Landed: Tier A. The read accepts the bounded model, counterexamples and downstream
assignments. CJ-WITNESS's machine-checked model and theorem remain open at M5.5.

<a id="q22c-bind-attestation-to-the-application-session"></a>

### Q22c · Bind attestation to the application session

**Archived estimate** · Q · 0.6 h actual · agent-parallel

The [qualification](../assurance/session-binding-qualification.md) binds completed TLS handshakes to application sessions through an exporter derived from the protected key-owning context. Appraisal includes freshness, origin, role, measured state and unit policy; its connection-owned lifecycle refuses repeated authentication and reconstructed appraisers.

Focused tests pass at `4cda1c21f32c3e02cdc8114bc9bd5dfaeb493f20`; the integrated assessment accepts or refuses the delivery population without an independent observer finding a relation failure. Compromise cases retain their accepted attacks, and a transparent relay to the intended key holder is not endpoint substitution. Ideal cryptography, typed handles and endpoint assumptions remain premises. M6.9a–M6.9c own realization, implementation connection and theorem; M6.3b owns credential handles. Q22a owns shared integration evidence and effort.

* **Finding: a public exporter value is not evidence of local key custody.** A quote issuer
  that accepts a caller-provided exporter can attest a different endpoint's
  connection. Protected local context lookup and its authentication lifetime are
  therefore part of M6.9a/M6.9b's required connection to the model.

Landed: Tier A. This accepts a bounded qualification and its remaining owners;
CJ-ATTEST's formal model, theorem and implementation connection remain open.

<a id="q22d-qualify-the-generated-rtl-correspondence-boundary"></a>

### Q22d · Qualify the generated RTL correspondence boundary

**Archived estimate** · Q · 0.7 h actual · agent-parallel

The [boundary qualification](../assurance/rtl-correspondence-boundary.md) records source semantics, theorem endpoint, emitter identity/revision, emitted bytes, synthesis input and reached tier for the existing capability package and generated address map. Neither is a proved circuit/emitter chain; the candidate DSLs' circuit theorems stop before their emission layers. The licence-based Kami choice is unchanged.

At `9e2b56ab`, Verilator 5.052 cross-checks the model-generated vectors successfully. Three compiling perturbations are detected; an exported `clear_tag` no-op survives because the harness never selects that entry point. All four lint successfully. This establishes the tested correspondence and its uncovered selection seam; lint alone supplies no correspondence evidence.

Accounting: 0.7 h agent-parallel actual, excluding the preceding survey.

* **Finding: no register entry requires this record.** R-15-092's Accept states the fields
  for an elected version, and no entry makes the record a required artifact the way
  R-15-100a makes the absence contract required. Making it one is a register act, a new
  entry or an amendment to that Accept, and belongs to the register's owner. F-359.

* **Finding: R-18-010's rungs are stated per core and no rung admits a package.** Both
  worked examples are packages, so both rung lists are empty rather than short
  and the tier cells read R-01-002b as the ceiling over the unit, not as a reading taken over a block. Extending the ladder to
  non-core blocks, or ruling that it deliberately does not reach them, is the register's. F-360.

* **Finding: the register states no tier below evidence tier.** The predicate's *lower
  evidence tier* is therefore read on R-01-002b's own two-list test, as a shorter rung list
  and a weaker claim, not as a third tier this work would be inventing. A sub-tier
  is a register act. F-361.

* **Finding: no artifact owes the address map a theorem endpoint.** Its meaning is
  agreement with the model's `pmaCheck` in `model/model/sys/mem.sail` and no artifact
  states that relation. Assigning an owner is the plan's act. F-362.

* **Finding: `run.py rtl crosscheck` has no source override.** It reads the format package
  from the checkout unconditionally, so each trial replicated its Verilator invocation by
  hand. Reported and not repaired: this cell prices boundary qualification and a bounded
  experiment, not a tool mode. F-363.

Landed: Tier A. No checker rule was added and no checker artifact is created, so
nothing here is held by a rule of this landing's own making; the qualification adds no
obligation and the two register acts it names are reported, not taken.

<a id="q22f-compare-the-storage-index-under-one-contract"></a>

### Q22f · Compare the storage index under one contract

**Archived estimate** · Q · 0.3 h actual · agent-parallel

The [comparison](comparisons/storage-index.md), frozen at `38cebaa`, tests buffered Bε and CoW B+ candidates under shared capacity, redo, snapshot, device/RAM and persistence accounting. At `130b58c`, independent map replay, exhaustive small-key streams, crash/recovery cases, focused behavior tests and type checks pass. Q14 records integrated validation and shared effort.

The singleton endurance sweep rejects both arms at four programs, admits only the buffered arm at five and both at six; larger transactions admit both. Bε remains provisional because B+ misses the central singleton envelope. This finite fixture chooses no general production index or recovery policy. Integrity, ownership and reservations are assumptions; target costs, geometry, batching, multilevel behavior and refinement remain M5.3 inputs.

Landed: Tier A. Behavioral checks hold the executable comparison; the finite experiment supplies no general index selection.

<a id="q22g-price-the-unassigned-proof-and-specification-work"></a>

### Q22g · Price the unassigned proof and specification work

**Archived estimate** · Q · 0.8 h actual · agent-parallel

The [reviewed map](../assurance/unassigned-proof-map.md) assigns U-01–U-28 next slices with endpoints, gaps, prerequisites, ranges and acceptance predicates. Owner acceptance is still required before proposals become implementation cells; no theorem, inventory status or M8a dependency is advanced.

Source `ca05743df9a568cb728caf15312d31703ea0c405` and correction `e694a548e0c31520814eba0d5d1d981fd0571bb5` pass the integrated host validation, bound by the gate log and input hashes. No guest proof or device measurement is claimed. The 0.8 h actual includes recovered authoring, review and integration; shared ABI review is charged here once, not again at M1.2d.

  * Four findings.
    * **Source qualification is not inferred from metadata.** The review corrects claims about uninspected axiom closures and unverified prover compatibility: unchecked compatibility and axiom closure stay open until their named probes, and absent Islaris acquisition is assigned to the logic-route decision. F-349.
    * **A security subset does not complete a protocol row.** Bluetooth pairing leaves the remaining Bluetooth procedures and the wire-format mapping explicitly unpriced, visible beside the priced slices. F-350.
    * **Required implementations remain outside the proposed allowances.** Missing compiler, TAL and masked-datapath implementation obligations stay visible outside the priced proposals and need their separately named plan or register acts. F-351.
    * **A proof-producing slice is marked as such and an alternative route cannot silently override the register.** U-19 carries both statement and proof scope, and a direct replacement for the mandated Katamaran route stays conditional on a register amendment. F-352.

Landed: Tier A. The accepted artifact is the dependency and cost map with proposed scopes; implementation remains with the named owners.

<a id="q23a-decide-the-ensemble-instantiation-and-wire-it-into-the-register"></a>

### Q23a · Decide the ensemble instantiation and wire it into the register

**Archived estimate** · Q · 7.4 h actual · agent-parallel

The register adopts an ensemble of whole single-die machines with separate memory, address spaces, roots of trust and generations. Links are network boundaries with scheduled authenticated frames, mutually appraised sessions and composition-fixed replay/alignment state. The act reconciles single-die obligations, adds B-10 coverage and A-18–A-21 absences, and records the composed isolation, attestation and non-interference residuals.

The [inspirations](../background/inspirations.md#groqs-tensor-streaming-processor-static-scheduling-carried-across-chips-and-the-shared-address-space-an-ensemble-does-not-take) and [alternatives](../background/architectural-alternatives.md#a-second-die-radio-bifurcation-sram-chiplets-and-bonded-stacking-declined-once-at-the-trust-structure-they-share) own the sourced architectural comparisons. The first release is unchanged; the five admission artifacts and traffic calculation remain separately owned. Authoring `74cec1e` and fixup `6ed2b5b` receive co-reads and integrated host validation. No model, proof or device execution is claimed.

Calibration: no original estimate was recorded; excluded from the fit. Recorded effort uses session wall-clock bounds, including idle gaps and excluding hosted waiting and cleanup; no child receives completion credit.

  * Finding: **R-15-111's acceptance criterion cited R-15-146, the peripheral electronic-enable rule, as the ground for no die-to-die link existing anywhere in the machine.** The owning entry is R-15-162; a citation that resolves and names the wrong owner is the stale-claim shape no citation rule reads, and it is repaired in this act.
  * Finding: **Universal session-tag rules excluded the handshake that establishes the session.** Application traffic remains gated by the session; only bounded verified establishment processing receives scheduled handshake frames, which enable neither application delivery nor an origin leap.
  * Finding: **A valid slot tag does not authenticate the arrival instant within that slot.** Cross-slot replay is refused; delay by an adversarial wire within the accepted slot is booked beside a compromised leader's bounded timing walk.
  * Finding: **The ensemble entries both denied a shared mask set and required copies of one mask set.** Members are distinct physical dies with separate packages, memory and unit identities, each realizing the same mask-set design.

Landed: Tier A. The register/prose read covers every new entry and every amended one, the four absence rows and the seven B-10 cells, including a peer-on-another-unit counterexample at R-12-015d, a routed-fetch-across-a-link counterexample at R-15-171a, the circular-digest case R-13-001d's identity avoids and the unbounded-drift case R-15-196a's leap answers. Independent review at `6ed2b5b` identifies the second to fourth findings' defects; the corrected pairs and coverage cells pass a focused reread before the integrated host gate.

<a id="q23b-author-the-ensemble-link-contract"></a>

### Q23b · Author the ensemble link contract

**Archived estimate** · Q · 1 h actual · agent-parallel

[The ensemble link contract](../hardware/ensemble-link-contract.md) specifies frame grammar, endpoint registers and absences, windows, FIFO/line-rate admission, slot tables, fixed-function conditions and server interfaces. It supplies one of the five ensemble admission artifacts.

Frame size, latency, skew and code-family operands remain unqualified and owner-assigned. Narcissus descriptors, correctness/canonicity theorems and the remaining ensemble artifacts are not supplied. The devicetree declaration and register-offset acts are reported, not taken.

At source `cc321b0` and repair `be28779`, focused document checks pass; corpus-membership refusals confirm the new contract is checked. No guest proof or device measurement is claimed. Accounting: 1.0 h agent-parallel actual, excluding preceding survey and unrelated stalls.

  * Four findings.
    * **A general clause is not a declaration.** Ten of §4's rows name the attested devicetree as carrier on R-02-003a's general clause that every constant of an ensemble is carried there, and on that clause alone, no entry naming any of them and R-09-007's list of what the static devicetree declares reaching none of the link's per-link constants, and the register shows the clause is not read as exhaustive, R-15-228d putting the frame size in a different artifact by name. Whether R-09-007 owes an Accept clause for this class, on the precedent R-15-228h earned, is a register act. F-364.
    * **An inventory row's status is not lifted by a stated grammar.** Crown-jewel row 10 gains this descriptor set as a member and stays `not authored`; the descriptor, its Narcissus correctness pair and its canonicity theorem are all owed, and whether one stated grammar promotes the row is K-95's lift and its repairer's. F-365.
    * **A family chosen without its operand would rest on nothing.** The selection predicate admits both of R-15-119's families and no measurement in this tree separates them, the frame length being unfixed and the reach and raw error rate being physical quantities none of the five gating artifacts buys, so the family is recorded as owed. F-366.
    * **The endpoint's register offsets are declared by no entry.** R-15-002b makes an MMIO aperture's placement a stated constraint on the attested devicetree and no entry assigns an offset inside it to a register of §3.2's table, the same class of gap as the constants, recorded beside them and not filled. F-367.

Landed: Tier A. The item creates a contract whose content no rule in the registry holds: the gates decide id, link, section and glyph resolution and the crown-jewel row's membership, not what it says about frames, registers or R-04-010a's conditions, so the fourth Tier-B condition, a named rule holding a fact the landing created, is unmet and a green `check.py` is not a reading of the text. Independent review at `cc321b0` identifies an epoch register deciding against §5.3's own falsifying column, a §4.2 paragraph declaring closed the gap it had reported two clauses earlier, a frame-size carrier naming the wrong artifact, and five sentences claiming more than their evidence establishes; the repair at `be28779` deletes the epoch register in favour of the equalization freeze's own validity, sorts §4's rows by the authority their carrier rests on, moves the frame size to the attested schedule artifact, and rewrites the five sentences to what their entries decide. Q23c through Q23g remain open and no ensemble is composed.

<a id="q23e-compute-ensemble-traffic-and-frame-demand"></a>

### Q23e · Compute ensemble traffic and frame demand

**Archived estimate** · Q · 0.9 h actual · agent-parallel

[The traffic report](../performance/ensemble-sharding-traffic.md), [instrument](../performance/ensemble-sharding-traffic/shard.py) and [data](../performance/ensemble-sharding-traffic/traffic.json) supply a reproducible static calculation. They measure neither crypto throughput nor an admitted token rate. Q23h owns measured crypto costs and composition admission, consuming Q23d, Q23g and M6.8.

The calculation separates byte volume from serial exchange demand and prices both cycle/ring and fully connected collectives; topology changes the cadence/crypto tradeoff. It supplies symbolic traffic operands while frame size, endpoint costs, crypto throughput, bank grants and schedule periods remain missing. No mixture-of-experts population or floor-model dimensions are invented. Focused checks pass, generated output replays byte-identically and malformed inputs refuse. No guest timing enters the arithmetic.

Accounting: the retained 0.9 h is this calculation's actual, excluding preceding survey and unrelated stalls.

  * Four findings.
    * **A report whose subject is undeclared magnitudes will state a bound on one of them if nobody is counting.** The lead sentence asserted that no plausible link is short of 6.45 MB/s, a lower bound on the one constant the same report says it cannot decide and which R-12-015d bounds above by an undeclared throughput. The repair is conditional phrasing and a named owner; the headline lost nothing, the ordering of the terms being the result and the bandwidth claim decoration on it. F-368.
    * **A refusal derived over two declared parameters reads as a property of the shape unless the alternative is priced.** Above two members tensor-wise was refused on cadence; the refusal was the cycle's and the ring's, and a fully connected collective reverses it at 2.5 times the crypto charge. Pricing the alternative was fourteen lines of the instrument and moved a verdict. F-369.
    * **Three figures sat outside the file the report said every figure came from**, an FFN width no tracked artifact states, a head count owned by another report's section, and a cache constant hand-copied from it. All three are now derived in the instrument with predicates, and the derived cache bytes agree with their source section to the byte. The rule the miss breaks is the item's own Check clause. F-370.
    * **An entry that names three terms and no composition function invites the reader to supply one.** R-15-171a's rate was read as the minimum of three independent ceilings; R-11-017a's own text puts all three into one member's R-11-006 interval arithmetic as ordinary tasks and grants, which is one schedulability analysis and not three independent ceilings, so the independence was asserted against the entry the sentence relied on. Stated as an upper bound now, with the composition named as Q23d's. F-371.

Landed: Tier A. No rule in [the rule registry](../../tools/check-rules.md) holds any fact this landing created: the traffic tables, the exchange counts and the restatement of inference-demand's 12.46 GB/s are all unheld, and a rule over a derived traffic table would hold one script's output against the same script's accounting of it, the pattern S14 and I15 both declined. No rule is added: that costs three edits and a mutant for a table no other document wants.

<a id="q24a-author-the-immutable-module-contract"></a>

### Q24a · Author the immutable module contract

**Archived estimate** · Q · 0.7 h actual · agent-parallel

[The immutable module contract](../hardware/immutable-module-contract.md) specifies the external confidentiality boundary, finite operations, seven-state lifecycle, private-state dispositions and separate arbitrary-card/honest-card claims. The endpoint accepts no host address, capability or DMA request; host destinations come from its outstanding-operation state.

Magnitudes, register layouts, parser/canonicity proofs, electrical steps and envelope values remain owner-assigned. Named cases are acceptance predicates, not executed evidence. Decision-table exhaustiveness is a drafting property; slot-occupancy indistinguishability concerns idle versus loaded established sessions, not module absence.

At authoring `5afea3b` and repairs `7affae9`/`057ec35`, requirement references and co-reads agree; K-24's derived crown-jewel counts await integrator repair. Accounting: 0.7 h agent-parallel actual, excluding preceding survey and unrelated stalls.

* **Finding: the checklist's Owns clause for this item names two glosses as socket states and omits three states.** The cell writes "absent, present, admitted, active, quiescing and isolated"; R-15-228h fixes absent, isolated, detected, reset, authenticated, active and quiescing. *Present* is the condition a card is in from `detected` onward and *admitted* is a property of a unit and design pair, not of the socket; the contract records both as glosses with the state each produces. `detected`, `reset` and `authenticated` are the three the clause drops. F-372.

Landed: Tier A. The read accepts the boundary, the grammar's exhaustiveness at its drafting-property standing, and the claim-scope separation. Every theorem the claim table names stays open at Q24c through Q24f, and the crown-jewel row stays `partial` on its remaining specification parts.

WHY TIER A AND NOT TIER B: the checker is not green at this head (K-24's six counts are outstanding for the integrator), the act edits crown-jewels.md prose, and no rule in the registry holds the fact this landing created, so there is nothing to name in a "Tier B under" line.

<a id="q23c-author-the-ensemble-link-session-reference-model"></a>

### Q23c · Author the ensemble link session reference model

**Archived estimate** · Q · 0.6 h actual · agent-parallel

The [session qualification](../assurance/session-binding-qualification.md) adds the ensemble construction: mutual fresh appraisal binds each unit, ensemble identity, fixed hybrid configuration and both slot-table digests. Keys remain in the crypto core; replay counts come from the schedule. Key derivation binds both accepted identities and challenges, with possession represented by holder sets.

The integrated assessment and 13 focused tests pass, with no independent event-oracle relation failure; substituted units, foreign ensembles and repeated decisions refuse. Device-identity construction is still a register premise. M6.9a–M6.9c own protocol, implementation and theorem, U-20 their foundation, and Q23d the concrete schedule. This is finite host evidence with ideal cryptography and symbolic identities, not frame execution, key exchange, computational reduction or proof. Production adoption and CJ-ATTEST remain open.

Accounting: 0.6 h agent-parallel actual, excluding preceding survey.

* **Finding: a session model can state key ownership and decide nothing about it.** The
  model as first authored derived its session key from the link name and the epoch
  alone, both public composition constants, so the appraisal and the key holder were
  unrelated: an honest establishment and one admitting a substituted die produced the
  same core, and a party that appraised nothing sealed frames the session delivered. The
  relay and key-exposure rows rested on a stipulated string, not a decision. The keying
  above, with possession as a holder set as in the TLS part, makes them decide.

* **Finding: an event-level oracle that reads a verifier's own predicate off the claim is
  not independent along that dimension.** Two of the ensemble oracle's seven conjuncts
  compared the appraiser's freshness and configuration checks against the claim, not
  against ghost state, so a defect in either comparison would have left the
  relation silent. The issuance now records the challenge it was handed and the
  configuration it was asked for as ghost fields beside the die that signed.

Landed: Tier A. This accepts a bounded symbolic qualification and its remaining owners;
CJ-ATTEST's formal model, theorem and implementation connection remain open.

<a id="q23f-state-the-composed-non-interference-obligation-beside-t"></a>

### Q23f · State the composed non-interference obligation beside T

**Archived estimate** · Q · 0.7 h actual · agent-parallel

[ComposedNonInterference.v](../../proofs/ComposedNonInterference.v) states the ensemble target beside [T](../../proofs/ApexTheorem.v), leaving T's vocabulary and closed seam list unchanged. Machine-checked counterexamples show that per-member T and the named link predicates do not imply composition, and that an unsatisfiable session premise can admit the leaking instance vacuously. The target bounds graph-permitted adversaries and treats both endpoints as one wire boundary.

The statement intentionally supplies no unregistered label relation or semantic transfer from sent frames to delivery. Those are owner decisions, not proof-file assumptions. The file and its repair compile at the pinned prover with empty assumption readings. K-106's generated ledger awaits integration repair. The full proof gate was not rerun at the landing revision; repaired constant counts made its earlier totals stale, so integration owes fresh evidence. The composed theorem and R-17-014a remain open.

Accounting: 0.7 h agent-parallel actual, excluding preceding survey and unrelated stalls.

  * Three findings.
    * **The link's named contribution cannot bear on the conclusion, and no entry lets it.** R-17-014a calls R-15-228d's schedule and R-12-015d's session the link's *contribution*, which asserts they do work; as predicates over a link alone they reach nothing the target concludes (fifth bullet), the wire's semantic content sitting in the `delivered` field the entry does not name. What is missing is the transfer: R-15-228b fixes what a frame is, R-15-228d the slot it occupies, R-12-007a the indices it names and R-12-015d the session that authenticates it, and none of the four relates what a link delivers to a member to what the sending member's execution placed on the wire in that slot. Open, and the act is a register act: an Accept clause at R-17-003d, or an entry beside R-12-007a. A field asserting the relation in the proof file would decide by fiat what the register has not, which is decision 8's own ground met a second time.
    * **No entry decides what relation a link's two endpoint labels must stand in.** R-15-228b, R-15-228d, R-12-007a, R-12-015d and R-17-003d state the frame grammar, the slot table, the index-only payload and the session, and none states a label relation across the wire. `endpoints_share_a_label` gives the question a name and two instances, holding at one and failing at the other, and is left out of the target. Open, owed by row 2's compose-time policy model (R-08-028), which is unauthored (R-15-211).
    * **This item's own cell mis-cited the entry it leans on.** The Execute clause asked for the rejected instance "as R-05-157 asks of every claim"; R-05-157 says only that T is the formal reading of *hyper-secure* and of G2, and the entry asking for "a distinguishing instance its specification rejects" is R-05-166, which asks it of a policy statement and which the same cell's Owns clause already names. No rule holds a cited id against what the sentence attributes to it, so every gate stayed green.

Landed: Tier A. No rule holds what this item created: K-109 binds the file's generated header to its requirement owners, K-103 its citations, K-105 its annotations and K-108 its derived region, and `run.py proofs` compiles it and audits its assumptions, but none of them reads what the target *says*, so Tier B's fourth condition has nothing honest to name. Its first condition is unmet besides, `tools/check.py` being red on K-106's generated ledger until the repair path runs. The note books two open register acts, which is a full read's subject in any case.

<a id="q26-price-the-resident-toolchain-against-the-floors-own-comparisons"></a>

### Q26 · Price the resident toolchain against the floor's own comparisons

**Archived estimate** · Q · 4.6 h actual · agent-parallel

The [residency report](../performance/toolchain-residency.md) and [artifacts](../performance/toolchain-residency/) measure working set, store bytes and host turnaround against the release floor. The prover's 725,676,032-byte peak is 1.81 times the pessimistic payload floor and 0.91 times its optimistic end; the working-set shortfall exceeds measured repeatability spread. This is one host activation, not a full roster/device build.

The 678,113,124 unique store bytes are an incomplete floor with no declared supply capacity to score; turnaround has no device ceiling and no accepted host/device conversion. The report leaves the four response arms untaken and preserves the composition boundary. Independent reviews and repairs conclude with integrated host checks passing at `190326d4`.

Accounting: 4.6 h agent-parallel actual is a lower bound because the initial authoring state/interval cannot be recovered; later measured passes do not fill that gap.

  * Finding: the report's preamble relaxes this item's acceptance predicate. The
    Done-when read "each scored against the artifact that owns its supply"; the
    preamble reads "or is declared unscorable with the act that owes the supply
    named", and quantity 2 lands on that disjunct. The disjunct is right and the
    report is not where it belonged: the conventions make an acceptance predicate
    the cell's to author before the lane opens, so that an instrument
    does not arrive with its own acceptance criteria, and this one did.
    Recorded against the landing, not repaired into the cell, the cell being
    closed by this entry. F-383.

  * Finding: after this landing the host-run per-pass peak is owed by no item.
    This item asked for "a per-pass peak the port can be sized against, with the
    passes whose peak grows with roster size named apart from those whose peak
    does not", taken "from a host run of the same act the device will perform".
    The report declines it and names M1.10 as its owner; but M1.10 owns "a
    recorded peak per pass rather than a measurement of a host run", and its Join
    line reads "Q26 prices what they occupy", so the host-run form falls between
    the two. This is recorded as an unowned product, not a handoff: no cell
    carries it, and naming M1.10 would attribute to that item a measurement its
    own text excludes. F-384.

Landed: Tier A. The report states new claims about whether R-18-004e closes on the floors R-18-004b declares, which is a decision for the register's owner and the class the conventions send to a full attended read. No checker rule was added and none holds what this landing created: nothing in [the checker](../../tools/vos/checks/) reads this report's figures against its own JSON artifacts, which is the state [the inference demand](../performance/inference-demand.md) is already in, so the fourth Tier-B condition is unmet and a green wave is not a reading of the report.

<a id="q27-settle-the-certified-search-question-and-record-what-a-qualified-source-survey-supplies"></a>

### Q27 · Settle the certified-search question and record what a qualified-source survey supplies

**Archived completion**

The integrated disposition accepts inconclusive placement-search diagnostics and declines new certificate machinery on present evidence. Reopening requires a concrete composition case and reviewed acceptance contract. The source-bearing audit adds missing consumer notes while incorporating no source or proof and changing no estimates. Children own actuals; this parent duplicates no effort.

Landed: Tier A. The integrated read checks the decision against the current
register and the source-to-consumer assignments against their actual cells.

<a id="q27a-take-the-certified-search-disposition-and-record-its-arms"></a>

#### Q27a · Take the certified-search disposition and record its arms

**Archived estimate** · Q · 0.4 h actual · agent-parallel

[The alternatives record](../background/architectural-alternatives.md#certified-placement-and-infeasibility-no-new-certificate-machinery) retains the asymmetric-trust search route: the host memory-plan checks decide today's candidates, while on-device TAL interference checking remains a hard unbuilt prerequisite. Optimality outside the candidate set, a zero lower-bound gap and a distinction between cutoff and infeasibility are not supplied.

New shipped certificate checkers remain refused by the existing yield, checker-inventory and anchor rules. A repository-authored, kernel-checked infeasibility term remains an unanswered unpriced route requiring R-05-020's demonstrations; [MemoryPlannerCertificates.v](../../proofs/MemoryPlannerCertificates.v) supplies finite one-hot theorems without their placement/anchor bridge. No candidate is installed, incorporated or benchmarked. Focused document checks pass at `a1064aa426ee399d7293a68dde7d8f346fc4711e`. Accounting: 0.4 h agent-parallel actual, excluding preceding survey.

  * Finding: the admitted arm's forfeit list closed on the clause "no lower-bound
    argument existing on either side of the port", which contradicts the clause it
    qualifies and is false on the tree: the scaling experiment carries a proved
    lower-bounds section, R-08-012 states charged peak as a lower bound on legal
    span, R-08-012a defines the reservation above it, and the planner's own
    footprint is a fixed floor. The arm now reports the gap as measured and never
    proved zero, and names the real absence, a machine-checked theorem behind any
    of those bounds.
    F-358.

Landed: Tier A. The act produces non-normative prose disposing of rules the register already carries, creating no declaration whose members a rule would count; K-12, K-13 and K-40 hold the entry's citations and its form, and no checker rule was added.

<a id="q27b-record-which-existing-cell-each-newly-qualified-source-bears-on"></a>

#### Q27b · Record which existing cell each newly qualified source bears on

**Archived estimate** · Q · 0.6 h actual · agent-parallel

The [bearing record](../assurance/proof-reuse-bearing.md) maps newly qualified sources to an existing consumer or a named refusal/non-consumer ground. SYS-REFINEDPROSA, Cogent/Dargent, Peregrine and Diaframe reach M4.4, U-10, M6.2b-i and Q19c. Qualification removes no priced sub-obligation, so estimates do not change; uncelled obligations remain in [the proof map](../assurance/unassigned-proof-map.md).

The added-source partition is a revision-bound measurement, not a permanent property. Integrated consumer notes and focused document/co-read checks resolve. No source incorporation, proof, implementation or guest measurement is supplied. Accounting: 0.6 h agent-parallel actual, excluding preceding survey.

  * Three findings.
    * **The survey's strongest language sources point at obligations no cell prices.** RustCompCert, Lean-MLIR, Tree Borrows, VerusBelt, RustHornBelt and Quiver are the six best-qualified Rust and refinement results the sweep added, and every one resolves to an obligation booked outside the priced total. That is no reason to open a cell: a source aimed at an unpriced obligation is a reading, and the plan refuses to let the survey open a cell.
    * **Two of the four consumers already held their source before this act ran.** R-18-018's fourth sub-deliverable names VerusBelt in the register itself, and Q19c's cell names Diaframe and states its terms at the PLDI 2022 deposit. The conventions give an existing start-from no second discount, so the record adds at those two the qualification behind a name the corpus already carried; it narrows what the cell may reach for and removes nothing.
    * **R-05-119 and R-05-121 are already booked through their trace lines.** They belong to CHERI-TAL soundness in the proof map; the record therefore identifies an unpriced obligation rather than an omitted one.

Landed: Tier A. The record states which open cell each newly qualified source bears on, a new claim per source rather than a derived figure another artifact owns, so it took a full attended read. K-12 holds only that its citations resolve and no rule reaches what it asserts about bearing, so the fourth Tier-B condition is unmet and no checker rule is added or owed.

<a id="q27c-record-which-candidates-terms-decide-which-consumer"></a>

#### Q27c · Record which candidate's terms decide which consumer

**Archived estimate** · Q · 0.3 h actual · agent-parallel

[THIRD-PARTY.md](../../THIRD-PARTY.md) records five candidates whose terms decide existing consumers, distinguishing copyleft dependencies, non-commercial exclusion and absent/unread grants. Reads stay owed at the incorporation milestone; no source is fetched, pinned or incorporated. CakePB and VeriPB remain excluded with the HOL4/Lean class rather than receiving a consumer row.

Authoring `ebcbdfd` and repair `c694468` pass independent review, focused document checks and unchanged co-reads. Accounting: 0.3 h agent-parallel actual, excluding preceding survey.

  * Finding: the record gave CakePB and VeriPB a row deciding Q5b, splitting a
    class its own sources hold together. The plan's Q27a bullet, the static-memory
    research reading and the cited F07 all dispose of CakePB on its HOL4 prover
    before any yield is weighed, the same ground the record's closing
    paragraph uses to exclude the Lean checkers. Both names move to that paragraph
    with the ground named. F-357.

Landed: Tier A. The record states new claims about which upstream's terms reach
which open cell, so it took a full attended read, not a spot read of its
findings.

<a id="q28a-bind-one-cryptographic-claim-to-its-concrete-premise-dossier"></a>

#### Q28a · Bind one cryptographic claim to its concrete premise dossier

**Archived estimate** · Q · 14 h retained estimate, actual n/a

The [AES-GCM dossier](../assurance/aes-gcm-premise-dossier.md) binds one storage-authentication consumer to its selected ideal-permutation theorem, symbolic loss, key/nonce limits and exact correspondence boundary. It records claim invalidation and a creation-based stored-secret horizon; other consumers remain outside this pilot. No upstream code or proof is imported.

[OracleInstantiation.v](../../proofs/OracleInstantiation.v) supplies an axiom-free finite fresh-oracle bound and a constant-oracle refutation of transfer. The integrated proof/kernel and host checks pass against `712afc03624eefbf29539c44d7bab6b8c15b2bf2` plus the document/proof batch. This is a boundary witness, not a GCM security reduction. Production correspondence, resource limits and physical/support evidence remain owed.

Accounting: original estimate 14 h, range 8–20; retained planning estimate, actual n/a, excluded from calibration. Initial candidate survey/source-selection intervals are missing; later timed proof/review does not replace them.

Landed: Tier A. The full read accepts the premise dossier's bounded scope;
it grants no numerical cryptographic margin or release admission.

<a id="q29a-freeze-the-web-application-profile-and-qualification-contract"></a>

#### Q29a · Freeze the web application profile and qualification contract

**Archived estimate** · Q · 12 h retained estimate, actual n/a

The [web profile](contracts/web-application-profile.md) freezes `vos-web-pilot/1`, its two pilots, identity/lifecycle/resource boundaries and paired success/refusal cases before implementation. Review preserves navigation freshness, borrow/reuse gates and pool outcomes, separating native operation cost, target time and compatibility claims.

The prerequisite ledger keeps existing owners and adds conditional browser packages outside totals. U-15/U-16 do not supply the interpreter or required theorems; parser work and the Rust-route opening decision remain separate. Q29b/Q29c stay open behind missing runtime, services, logic and timing. The estimate milestone partition is corrected without moving work into the software MVP. Integrated host checks pass against `fa7bd1722e4af406a7495a4c46b48bb2ec801875` plus the contract batch; no target run is claimed.

Accounting: original estimate 12 h, range 8–16; retained planning estimate, actual n/a, excluded from calibration because reliable exclusive session duration was not captured.

Landed: Tier A. The full read accepts a bounded qualification contract and its
opening assignments; it confers no browser implementation or admission proof.

<a id="q30a-freeze-the-standards-feature-map-and-compute-semantic-contract"></a>

#### Q30a · Freeze the standards feature map and compute semantic contract

**Archived estimate** · Q · 0.5 h actual · agent-parallel

The [feature map](compute-feature-map.md), [semantic contract](contracts/compute-semantic.md) and [source review](compute-upstream-review.md) freeze OpenCL 3.0.19/OpenCL C 1.2, SPIR-V 1.0 and ROCm 6.3.0 pilot targets. They specify finite computation domains, ordering, correspondence, actor/resource lifecycles, refusals and comparators. Q30d–Q30g retain implementation and qualification; no upstream is incorporated or full conformance claimed.

At `503285e5`, focused document, type, lint and compute-audit refusals pass. Membership is complete against OpenCL-Docs `85da0d12c298ffa9eefd2adb1864f2c8193cbe3e`, `xml/cl.xml` SHA-256 `eb5178c428da9e77ede6350bc74ab302890a8e321a44cd84dbf54ea16bdd6946`; semantic completeness remains reviewed judgment. Independent review repairs signed-zero and reduction-sequence ambiguities.

Accounting: original estimate 24 h, range 12–36; 0.5 h agent-parallel actual, excluding shared integration/gates.

Landed: Tier A. The accepted artifact is a reviewed contract and source audit;
admitted execution, runtime resource evidence and standards conformance remain
the open implementation and qualification owners' obligations.

<a id="q32a-formalize-app-lifecycle-and-workflow-transition-admission"></a>

#### Q32a · Formalize app lifecycle and workflow transition admission

**Archived estimate** · Q · 0.6 h actual · agent-parallel

[WorkflowProfiles.v](../../proofs/WorkflowProfiles.v) and [its contract](contracts/workflow-formal.md) formalize two abstract apps with finite arenas and settings. Ownership, resource bounds, transition peaks and conditional non-resurrection are proved; checkpoint/crash, grants, restore and release have explicit outcomes and complete reuse conditions.

At `8e76b43b`, native compilation, kernel checking, zero-assumption audit and quantified witnesses pass. The source-generated accepted/refused event population and named boundary cases agree. All 26 compiling mutants are killed, with zero stillborns, survivors or timeouts. The earlier stopped aggregate audit supplies no passing verdict; the integrator's full native gate supplies integrated evidence. Physical inventory, durable bytes, schedule/refinement, concrete presets and measurements remain Q32b/Q32c and runtime obligations. No production checker or universal allocator is supplied.

Accounting: original estimate 24 h, range 12–36; 0.6 h agent-parallel actual, excluding shared integration/gates.

Landed: Tier A. This accepts the finite formalization and its explicit refinement
interfaces, not the open operational pilot or measured reclamation economics.

<a id="q34a-author-the-elastic-domain-contract"></a>

#### Q34a · Author the elastic-domain contract

**Archived estimate** · Q · 2.4 h actual · agent-parallel

[ElasticDomain.v](../../proofs/ElasticDomain.v) extends the existing partition, executive and memory vocabularies; [its contract](contracts/elastic-domain.md) separates statements, proved contract properties and Q34b–Q34e consumers. It proves eligible-deadline selection, conforming dispatch boundaries, inter-app clearing, conditional share/counter bounds and directional capability confinement, with isolated refutations for every required negative.

Independent review repairs missing exit-block cost, leave-accounting attribution and confinement/yield/time premises. At `625596ea`, the source SHA-256 `979d236d8ba05d841a5dc9ea6042a2e8cd1e003da16499002629779130d50e33` compiles, has empty assumption readings and witnessed records, and passes recursive kernel checking. K-106's generated ledger awaits integrator repair; the full native gate owns integrated evidence. Crown-jewel row 31 is partial, and share-bound register questions remain open.

Accounting: original estimate 12 h, range 8–16; 2.4 h agent-parallel actual, excluding integration/gates.

  * Four findings.
    * **R-07-037g's lag bound omits the sink.** A conforming two-member trace ends with served-time lags of magnitude 22/5 against the register's bound of 4 (`the_register_s_lag_bound_is_refuted`), and over slot time the heavy member reaches 67/5. The trace stays inside a bound of one request plus a call bound plus a yield bound, which is named and not adopted. Standing: a register question, and Q34b's share-bound theorem waits on it.
    * **The share bound's time base is unstated.** Over slot time, intra-slot steps and idle tails accrue shortfall. A single member ends two slots of 12, served 6 of the 24 units, at lag 18 against a bound of 4 (`the_slot_time_reading_is_refuted`). R-11-006c charges the idle tail to the domain without saying whether a member's share is measured over it. Standing: a register question.
    * **Which lag the share bound quantifies, and with it whether the dispatch applies EEVDF's published leave rule, is unstated.** Without the adjustment, a member with work pending is starved slot after slot while its served-time lag stays inside the bound (`a_leave_without_the_published_adjustment_is_not_work_conserving`). With it, the same member is selected at once, but its accounting lag is 0 while its service lag is -13/2 (`the_published_leave_separates_accounting_from_service_lag`). Standing: a register question, and `charge` and `rebalance` follow its answer.
    * **Which members are live for the share bound is unstated.** The bound is taken over every enumerated member, each accruing entitlement only while it competes. Standing: a register question, recorded as the reading taken.

Landed: Tier A. No checker rule was added, and none holds what this item created. The proof gate's compile, exact assumption audit, witness scan and kernel recheck hold the artifact's decisions, and R-05-150's review holds its agreement with the register. The fourth Tier-B condition is therefore unmet.

<a id="q34b-extend-the-kernel-statements-to-elastic-dispatch-and-prove-the-share-bound"></a>

#### Q34b · Extend the kernel statements to elastic dispatch and prove the share bound

**Archived estimate** · Q · 0.7 h actual · agent-parallel

[ElasticDispatch.v](../../proofs/ElasticDispatch.v) and [its proof summary](elastic-dispatch-proof.md) extend [ElasticDomain.v](../../proofs/ElasticDomain.v), [PartitionContext.v](../../proofs/PartitionContext.v), [CyclicExecutive.v](../../proofs/CyclicExecutive.v), and [EndpointIPC.v](../../proofs/EndpointIPC.v) to discharge Q34b's kernel elastic-dispatch obligations and close findings `F-428`, `F-430`, `F-431`, `F-432`, and `F-433` under the R-07-037g register act at `d60d7cd5`. It proves the five-invocation tentative-yield ABI and repeated-tentative backstop without vector save (`R-07-031b`), partition-context-only dispatch state and `Launch | Close | Focus` request cell (`R-07-027a`, `R-07-037i`), inter-application `vmclear` and static-schedule `mstatus.VS`/`XS = Off` elision (`R-07-014c`), boundary `NeverCuts` and `LabelInternalUnwinding` (`R-07-032`), zero-sum lag preservation across charge/join/reweight/published-leave transitions, universal cooperative EEVDF lag and shortfall bounds (`cooperative_eevdf_lag_bounded`, `cooperative_eevdf_shortfall_bounded`) using `eff_coop_request = eff_request + call_bound + dc_yield_bound`, six closed `witness_<Record>` inhabitants, and five mutant refutations including `mutant_omitted_coop_padding_exceeds_lag_bound` (`101/10 > 10`).

Strict Rocq 9.3.0 compilation (`-w +default,-abstract-large-number -set "Default Goal Selector=!" -disallow-sprop`), exhaustive `Print Assumptions` (`142/142` declared symbols `Closed under the global context`, `0` axioms), and `rocqchk -silent -o` (`Axioms: <none>`) passed locally in WSL at worker handoff `fbbdf6fd`; host header derivation (`14` `discharges` claims, `0` audit faults) and markdown validation passed. Limits: M4.4 and R2 own executable C/assembly kernel realization; cold Guest CI and Host CI remain user-managed pending checks.

Calibration: original estimate 36 h, range 24–48; 0.7 h agent-parallel actual (wall-clock execution excluding integration and hosted gates).

Landed: Tier A. Existing checker rules do not verify semantic adequacy of the cooperative padding, unwinding, or EEVDF share proofs; acceptance rests on reading the theorem statements, refutation mutants, and `R-07-037g` closure against the local compiler, `Print Assumptions`, and `rocqchk` evidence.

<a id="q34c-i-prove-pool-size-class-island-barrier-and-descendant-lifetime-refinements-in-gallina"></a>

#### Q34c-i · Prove pool, size-class, island, barrier and descendant-lifetime refinements in Gallina

**Archived estimate** · Q · 24 h retained estimate, actual n/a · agent-parallel

[ElasticPool.v](../../proofs/ElasticPool.v) and [the pool reference](elastic-pool-reference.md) complete the Gallina formalization split out of `Q34c` and close findings `F-782` and `F-783` under the R-08-047b register act at `d60d7cd5`. Beyond universal 5-phase two-generation quarantine refinement (`meta_run_refines_pool_guarantees`, `meta_run_refines_heap_narrows`), it proves the composition-fixed size-class table (`std_size_classes_discharge_r15_007k`, `16`–`65536` bytes), granule-exact narrowed allocation bounds without runtime rounding (`requested_length_granule_exact`, `narrowed_grant_preserves_bounded_exactly`), eager zeroing inside sub-allocation reuse (`HeapZeroedAtHandoff`, `HeapGuarantees`, `meta_run_refines_heap_guarantees`, and `unzeroed_reuse_satisfies_heap_narrows_but_not_zeroed`), per-island byte and 8-byte revocation-granule disjointness with 64-byte revocable-union containment (`island_pools_disjoint_bytes_and_granules`, `member_binds_launch_island_pool`, `shared_granule_pools_refused`), holder-map/revocation-barrier linking (`LinkedMetaState`, `stale_register_copy_blocks_barrier_and_reuse`, `stale_holder_any_kind_blocks_barrier_and_reuse`, `linked_clear_register_enables_barrier_and_reuse`), monotonic-generation parent/child descendant lifetime invalidation (`NestedHeapState`, `nested_run_refines_parent_and_child_guarantees`, `parent_release_invalidates_descendant_forever`), and exhausted-class refusal (`exhausted_class_refuses_allocation`, `exhausted_class_cannot_borrow_witness`), with closed `witness_<Record>` inhabitants.

Strict Rocq 9.3.0 compilation of `ElasticPool.v` and `ElasticPoolCampaign.v`, exhaustive `Print Assumptions` (`185/185` declared checkable symbols `Closed under the global context`, `0` axioms), and `rocqchk -silent -o` (`Axioms: <none>`) passed locally in WSL at `e64c0c33`; `test --only elastic_pool` (`18` cases), `markdown`, and `proofs headers` passed. Limits: `Q34c-ii` retains native C/assembly pool/heap realization, M4.4/R2 barrier/sweep integration, and hosted cold Guest CI acceptance.

Calibration: original parent estimate 40 h partitioned into `Q34c-i` (24 h, range 16–32) and `Q34c-ii` (`16 h`); `Q34c-i` uses `24 h retained estimate, actual n/a · agent-parallel` because initial finite-allocator authoring and earlier verification occurred prior to this session with irrecoverable wall-clock intervals.

Landed: Tier A. Existing checker rules do not verify semantic adequacy of the Gallina refinements or refutations; acceptance rests on reading the theorem statements, refutation witnesses, and local compiler, `Print Assumptions`, and `rocqchk` evidence.

<a id="q34i-i-specify-and-prove-isolated-desktop-domain-composition-admission-and-pool-accounting"></a>

#### Q34i-i · Specify and prove isolated desktop domain composition, admission and pool accounting

**Archived estimate** · Q · 7 h retained estimate, actual n/a · agent-parallel

[Isolated desktop composition](isolated-desktop-composition.md), [desktop_composition.py](../../tools/vos/desktop_composition.py), [IsolatedDesktop.v](../../proofs/IsolatedDesktop.v), and [its focused test suite](../../tools/tests/test_desktop_composition.py) deliver the bounded domain composition rule, admission checks and refusals, reading of [the elastic-domain contract](contracts/elastic-domain.md) confirming arbitrary-domain parameterization (`Domain`, `Decl`, `Global`, `ReadsOnlyItsLabel`, `MovesNothingOutside`, `Distribution`), two-domain Gallina confinement and cross-domain state-read refutations (`decl_admits`, `DesktopState`, `within_the_envelope`), and exact rational additive pool accounting (`compose`, `admit`, `price_pools`) leaving the general domain's floored pool untouched.

Verified at `d60d7cd5`: strict Rocq 9.3.0 compile, `Print Assumptions` (`34/34` declared symbols `Closed under the global context`, `0` axioms), and `rocqchk -silent -o` passed for `IsolatedDesktop.v` and its `Require` closure in WSL, alongside `test --only desktop_composition` (`9/9`) and `markdown` on host. Limits: `Q34i-ii` retains first-release desktop roster capacity pricing against R-18-004b once the accepted roster and capacity operands land; Host CI and cold Guest CI remain user-managed pending checks.

Calibration: original parent estimate 10 h partitioned into `Q34i-i` (7 h, range 5–9) and `Q34i-ii` (`3 h`); `Q34i-i` uses `7 h retained estimate, actual n/a · agent-parallel` because authoring and retained native candidate capture occurred in earlier sessions whose full wall-clock intervals are unavailable.

Landed: Tier A. Completion rests on reading the composition rule, admission refusals, contract reading, and `IsolatedDesktop.v` proof/assumption outputs alongside host tests; hosted Guest CI remains pending.

<a id="q35a-record-the-verified-c-routes-blockers-and-assign-the-authored-c"></a>

#### Q35a · Record the verified-C route's blockers and assign the authored C

**Archived estimate** · Q · 5.5 h actual · agent-parallel

The reviewed record assigns authored C and separates source-level refinement from binary-level verification without changing the register. VST/Iris carriage, exact whole-environment assumptions and stock versus contained Clight semantics remain qualification questions. Installation results are solver simulations, not builds; CHERI/VST searches bound the survey and do not prove absence.

Kernel C takes the route selected by the review-gate acts; firmware retains source-level refinement; supervisor C remains its oracle/producer route; copy-service C stays contained with the safe-Rust obligation deferred. Harness, emulator and tool C do not ship except the target translation unit's included kernel sources. Binary proofs still need emitted machine semantics, support carriage, logic and compiler correctness; host differentials/target runs do not replace them. Independent verifiers repeat command/source readings except the two searches.

Calibration: no original estimate was recorded; excluded from the fit. Recorded agent-parallel actual is 5.5 h, excluding hosted validation.

* Six findings.
  * **No VST configuration is qualified at the locked prover.** The VST/Iris line three register entries name does not install beside the prover, and VST's non-Iris line, which those entries do not name, installs only with a CompCert that bounds the prover below its motivated upgrade. Open: Q35e qualifies a foundation or refuses one with a priced repair. F-462.
  * **Every VST or CompCert Clight development loads axioms and parameters outside R-05-164's empty declared set, and no entry decides whether they enter it.** Open: a register act at the review gate, with Q35e's measured summary as its input. F-463.
  * **Stock VST's theorems are stated over a host-configured stock Clight, not the contained compiler's compartment-annotated Clight over a capability-widened value type.** No entry decides whether VST enters as a program logic under R-05-020, or over which C semantics. Open: a register act at the review gate, with Q35e stating which C semantics each foundation covers and any bridge to the contained compiler's Clight. F-464.
  * **The solver no longer selects the VST release M3.4c-i's reading recorded.** A non-Iris release published after that reading installs beside the prover in simulation, while the Iris line either replaces the prover or finds no solution. Standing: [the VST record](../../THIRD-PARTY.md#vst) holds the current reading, and M3.4c-i's note remains the measurement of its day. F-465.
  * **R-07-050's fast-path proof has no cell, and the slot-boundary timer trap's executive calls are plausibly its scope.** R-07-050 names the trap and context-switch path, and the slot-boundary timer trap, R-07-040's sole asynchronous trap, calls the executive to advance the cursor and to select and release the successor. Open: the proof map places the proof at entry after M1.4 and U-26 decide the instrument, and the scope reading is a register question. F-466.
  * **Neither of Vélus's correctness theorems covers the library-mode product the supervisor trial exchanged.** Both assume a compiled main node, and the assembly-level one also rests on an axiom about builtins. Open: M6.1b-ii's complete producer records which Vélus theorem, if any, and in which mode, covers the Clight AST it generates, and that the printed, normalized text the accepted compiler parses stays outside every theorem. F-467.

Landed: Tier A. The full read covers the six findings against their register entries and the readings' verifier verdicts, the commissioned cells' predicates after the adversarial review's repairs, the proof map's commissioning lines and the work-order dispositions. No checker rule was added; K-12, K-40 and K-82 hold the entry's links, glyphs and finding count, and none holds its readings.

<a id="q35c-state-the-logic-routes-reviewed-breakdown"></a>

#### Q35c · State the logic route's reviewed breakdown

**Archived estimate** · Q · 16 h retained estimate, actual n/a · agent-parallel

[The breakdown](../assurance/machine-logic-breakdown.md) states U-22's route, exact producer/semantic interfaces and the first checkable increments of R-13-017's four theories. It keeps the mandated Katamaran route; alternatives need a register amendment. Q35m's dependency trial and Q35k/Q35l's conditional increments are accepted separate cells; full agreement and remaining logic establishment stay unpriced and must be scoped first.

The retained receipt binds source identities and commands. Islaris `c978e10f50db5c40f0fdf113f5f76a779782c6f9` yields no compiled closure, not an empty assumption set. A separate Iris 4.5.0 probe builds and passes strict import/assumption/kernel checks; it qualifies neither every Iris source nor framework compatibility or a canonical machine. The first build's shell exit status is unretained, but explicit incremental confirmation passes. Before/after switch exports agree; no upstream source or shared lock changes.

Calibration: original estimate 16 h, range 9–23; retained estimate, actual n/a · agent-parallel. Initial discovery/reading and complete author/review intervals were not captured; the partial qualification/finalization interval is not a full actual and is excluded from calibration.

  * Finding: **Pinned Islaris cannot build unchanged at the locked prover, so the selected example's exact assumption closure is unavailable.** The dependency solver refuses for missing coq-lithium; pristine make refuses the removed Dune coq 0.8 extension; strict import and kernel audit refuse the absent compiled example root. Open: Q35m qualifies the required dependency combination or records a bounded refusal and separately scoped port follow-up. F-785.

Retained evidence: [receipt](retained-evidence/root/build/lane-q35c-20261010-logic/q35c/receipt.json.archive.gz), SHA-256 `92c7b48adbae2925f6d13ee8d9e257711c0936f460d72b6dc3dbd7962e2b9905`.

Landed: Tier A. The integrator read the whole route, selected theorem statements, producer/semantic boundaries, receipt and refusal evidence, and the first increments and consumer joins. The foundation ledger and proof map carry the accepted breakdown; third-party readings stay at their exact pins. Worker focused document checks and authored whitespace checks passed. [Initial Host CI](https://github.com/symbiogenesis/FreeHold/actions/runs/38034381487) refused retained copies without external native-path citations; the record now links their exact bytes and hashes, and the focused retained-evidence regression passes. The refreshed settled hosted handoff is recorded by fanout.

<a id="q35b-i-identify-and-reproduce-the-primary-hart-0-sail-emission"></a>

#### Q35b-i · Identify and reproduce the primary hart-0 Sail emission

**Archived estimate** · Q · 4 h retained estimate, actual n/a · agent-parallel

The [canonical-term record](../assurance/canonical-machine-term.md) binds the model sources, configuration, Sail version, command and generated files. At `41fc2086`, emissions 5 and 6 produced byte-identical `rv64d.v` (3,786,165 bytes) and `rv64d_types.v` (506,944 bytes) from the frozen primary configuration in independent checkouts. The earlier CMake-configuration baseline reproduced before a one-line model edit changed the emitted main-file digest. The source/probe inventory classified 54 model-removable, 5 support-removable and 31 irremovable floating-point axioms. Generated terms stay outside Git and their receipts carry their identities. Both retained records agree on the frozen-profile output digests and lengths. [Emission receipt](retained-evidence/root/build/lane-q35b-impl-20260928/q35b/receipt.json), SHA-256 `cfc2431322f1dfe7d3bdd80616500c77c9413e5281de1ba2b56f43ca276f71bb`. [Reference-count receipt](retained-evidence/root/build/lane-q35b-fix-20260928/receipt.json.archive.gz), SHA-256 `9966c970afb638233e4384c8903b327c5c8022015a0e715cf1b406c60f685c93`.

At `1c0709ac`, `test --only test_sail_source_identity` passed all four source-identity controls, including an edit to a source absent from Sail's MD5 map. Q35f owns the model-side removal and frozen profile binding, Q35g the support changes, and Q35o the emitter compatibility. Q35b-ii retains the production-supported compilation, recursive assumption audit, size and fresh digest control on the selected configuration. The existing strict replay used private tag-outcome support.

Calibration. The prior Q35b estimate of 7–17 h assigns 2–6 h to the emission identity, reproducibility, initial findings and tracking decision, and 5–11 h to production-supported consumer qualification. The earlier authoring and emission intervals are unavailable.

Landed: Tier A.

<a id="q35e-qualify-a-source-level-c-refinement-foundation-at-the-locked-prover"></a>

#### Q35e · Qualify a source-level C-refinement foundation at the locked prover

**Archived estimate** · Q · 3.6 h actual · agent-parallel

The [qualification](../assurance/c-refinement-foundation-qualification.md) builds or refuses the named foundations in private switches, binding sources, licences, commands and kernel summaries by receipts. The shared proof switch remains unchanged; no foundation or compiler source is incorporated.

VST 2.17's non-Iris line and a checked client build at Rocq 9.2.0, but recursive Floyd checking aborts without a summary. Admission-based summaries are diagnostic evidence, not acceptance. VST's Iris line fails. RefinedC builds only with Lithium's bound ignored; its checked client passes while the whole closure names one axiom and two test parameters, despite the client's assumption reading being empty. CN-to-Coq's pin refuses at the prover and its `provable` placeholder admits every constraint; the bound-ignored build is not run.

No foundation uses the anchor or contained compiler's C semantics, and no bridge exists. Proposed assumption/carriage acts are untaken; F-462, F-463 and F-464 remain open. VST's repairs are Q35h–Q35j; further ports remain unpriced. This records qualified probes and refusals, not an admitted source-refinement foundation.

Calibration: original estimate 14 h, range 8–20, class X; 3.6 h agent-parallel actual. Restarted sessions reuse inspected outputs; measured effort excludes host standby and hosted validation.

* Ten findings.
  * **The kernel checker aborts on VST's Floyd soundness module, so no Verifiable C client yields a summary.** Open for release adoption and VST requalification: Q35h reduces and reports the anomaly; upstream fixes #22555 in #22556 on 2026-10-08, but no fixed release is published as of 2026-10-10. F-486.
  * **The checker names checked fields of alias-sealed and functor-sealed modules as axioms, and no rule decides whether the gate covers them or an amendment enumerates them.** Open: Q35i, at the proof gate's owner. F-487.
  * **VST's Iris line does not build at the locked prover.** Standing: a port is unpriced, its failure census unmeasured. F-488.
  * **VST's non-Iris libraries build without CompCert's non-commercial package, but no route yet produces a client's input outside it.** Open, owed only if VST is admitted: another producer, a hand-authored AST, or an R-05-020 and containment act, with whether the build's reading of the unlisted `VERSION` engages that term. F-489.
  * **RefinedC builds at the locked prover only with Lithium's Coq bound ignored, on source pins the locks do not carry, and its theories install only with its frontend.** Open: an upstream bound or packages, or the opam guide's acts, if RefinedC is admitted. F-490.
  * **The gate's compile settings refuse both checked foundations' clients, because importing each raises a default warning.** Open: the gate's warning policy or the upstream notations. F-491.
  * **RefinedC's closure loads two Lithium test parameters beside its one axiom, and the gate refuses all three.** Open: the review gate's R-05-164 act, or an upstream removal that reduces it to one name. F-492.
  * **CN-to-Coq is refused at the prover by its own Coq pin, and its `provable` placeholder accepts every solver constraint, so it does not close obligations foundationally as R-10-008's specification text says.** Open: a register question. F-493.
  * **CompCert 3.18's release archive declares version 3.17, so `clightgen`'s banner does not identify the producing release.** Standing. F-494.
  * **Every foundation's theorem is about an input an unverified front end produced, over a C semantics the contained compiler does not consume.** Open: Q35j and the review gate's F-464 act. F-495.

Landed: Tier A. The integrator's read covers the ten findings against their register entries, the proposed amendment's three names and types against the retained summaries and the pinned sources, the refusal of VST against R-06-012, R-10-008 and R-18-026, both receipts for upstream content (which they carry by path, hash, line number and matched token only), the predicates and ranges of Q35h to Q35j, and the proof map's two rows. No checker rule was added; K-12, K-82 and the retained-evidence test hold the entry's links, finding count and receipt hashes, and none holds its readings.

<a id="q35f-remove-the-canonical-terms-model-side-axioms-and-bind-its-target-to-the-frozen-profile"></a>

#### Q35f · Remove the canonical term's model-side axioms and bind its target to the frozen profile

**Archived estimate** · Q · 1.4 h actual · agent-parallel

The model's canonical Rocq emission is bound to the frozen primary composition and removes 54 removable model axioms, leaving exactly F-480's 31 floating-point operations. [The record](../assurance/canonical-machine-term.md) owns the host-hook semantics and finite comparison evidence; Q35b still owns term compilation, closure and compiled size.

[The emission command](../../tools/vos/rocqterm.py) invalidates old output, refuses missing/stale/moving inputs and binds generation identity. Focused command refusals pass. Quotient/remainder checks satisfy round-toward-zero with negative controls; SoftFloat comparison replay agrees over 207,200 vectors. Mutation outcomes remain finite: adapter 1 killed/3 survived/11 stillborn; library 28 killed/6 survived/19 stillborn. Survivors are unreached paths or equivalent rewrites, not established proof coverage. Shipped compositions disable half-width operations, whose internal-error definitions remain in the term.

Both Sail candidates typecheck. Model/CTest/corpus/bundle behavior checks remain pending Guest CI evidence at publication. The retained emission receipt at `04c35541` binds `rv64d.v` `65db6f87…` and unchanged `rv64d_types.v` `d63859df…` to sources and configuration. No standing gate yet holds the axiom list or floating-point differential (F-735); F-479's upstream extern spelling remains unresolved outside this model.

Calibration: 1.4 h agent-parallel actual against 18 h estimate, range 11–25, class I; integration review and hosted validation excluded.

* Six findings.
  * **Guarding the library's emulator-memory file for Rocq is not enough on its own.** Sail typechecks the library's emulator implementation of the memory outcomes for every target, and that implementation calls the primitives. So the model restates the declarations for Rocq under `$sail_internal`, as internal-error definitions. Closed at the item. F-732.
  * **The half-width arms cannot be guarded, so their sixteen names leave the axiom list but not the term.** `$iftarget` works only between top-level definitions, and deleting the arms would remove `Zvfh` and `Zvfhmin` from the emulator's default template. Standing: the term carries them as internal-error definitions behind guards no shipped composition opens. F-733.
  * **The term's persistence choice over-approximates the emulator.** It admits a `true` after a `false`, and a `false` with no host failure, so any property needing a block command to complete `DONE` needs an assumption on the choice. Standing: Q35c's breakdown reads it. F-734.
  * **No CI runs `run.py model rocq` or the comparison differential.** The binding, the 31-axiom list and the SoftFloat agreement are lane evidence, not standing gates. Open: a hosted lane runs the emission and holds the term's digest and axiom list to the record. F-735.
  * **Q35b's record named a stale profile digest.** `verifiedos.json` was reformatted between Q35b's base and this one without moving the term. Closed at the item: the record states both digests. F-736.
  * **F-479 is fixed in this model only.** Upstream `sail-riscv` still spells the `rocq:` keys, which Sail 0.20.3's Rocq backend does not read. Standing: no upstream report is taken. F-737.

Retained evidence: [`/root/build/lane-q35f-axioms-20261002/q35f/quotrem/QuotRem.v`](retained-evidence/root/build/lane-q35f-axioms-20261002/q35f/quotrem/QuotRem.v); [`/root/build/lane-q35f-axioms-20261002/seed/sail-fpcompare.journal`](retained-evidence/root/build/lane-q35f-axioms-20261002/seed/sail-fpcompare.journal); [`/root/build/lane-q35f-axioms-20261002/seed/sail-fpcomparelib.journal`](retained-evidence/root/build/lane-q35f-axioms-20261002/seed/sail-fpcomparelib.journal); [`/root/build/lane-q35f-axioms-20261002/verifiedos-model/rocq/receipt.json`](retained-evidence/root/build/lane-q35f-axioms-20261002/verifiedos-model/rocq/receipt.json), SHA-256 `f50c72d6…`.

* Landed: Tier A. The item takes a new modelling decision, F-485's. The integrator's read covers:
  * every model diff against the cell's **Owns** list;
  * the half-width and emulator-memory definitions against the compositions that reach them;
  * the flag adapter's bit order;
  * the host-hook decision against the record's comparison;
  * the emission command's refusals and documentation;
  * the findings against the register.

  No checker rule was added, and nothing in the checker holds the term's axiom list (F-735). `test_model_rocq`, `test_oracle` and `test_retained_evidence` hold the command, the differential's specification and the retained copies.

<a id="q35g-remove-the-support-librarys-stdlib-axioms-from-the-canonical-terms-closure"></a>

#### Q35g · Remove the support library's Stdlib axioms from the canonical term's closure

**Archived estimate** · Q · 2 h actual · agent-parallel

[The canonical-term record](../assurance/canonical-machine-term.md#the-support-library-change) owns retained support-library/backend changes that remove F-481's five Stdlib axioms from a no-`Real` import closure. Probes and positive controls at locked Rocq 9.3.0 confirm no axioms without `Real`, the four real-number axioms with it and `eq_rect_eq` when explicitly imported. All 30 stdpp modules compile; independent review reproduces the changes and controls. BBV modules remain uncompiled.

The canonical term was neither emitted nor compiled. Sail's existing alternative-import flag removes `Real` without an upstream change (F-777); library carriage needs the opam-guide act (F-778/F-483). The owner moved the canonical-term compile check to Q35b. Retained patches/receipts supply the exact sources and licences; no submission or switch-carriage act is taken. Real-register emission still fails in the probe (F-779).

Calibration: original estimate 5.5 h, range 3–8, class X; 2.0 h agent-parallel actual, excluding provisioning, user decision and hosted validation.

* Three findings.
  * **The model's Rocq target still emits `Require Import SailStdpp.Real`.** Sail 0.20.3's `--rocq-alt-modules` can remove it with no Sail change, as the backend change does on a probe model. Open: a change to the model target, which moves the term's generation identity. F-777.
  * **The changed support library reaches the proof switch only by the opam guide's act.** The guide's rule admits commit pins in QuickChick's recipe alone and returns `rocq-sail-stdpp` only by a release. Open: the guide carries the change with a recorded exception and a hosted re-lock, or awaits an upstream release, whose submission needs the user's approval. F-778.
  * **Sail 0.20.3's Rocq backend emits a model with a real-typed register that does not compile.** Its register encoding requires `Countable` of each register type, and `R` has no instance. Standing: the model declares no real-typed register, and no upstream report is taken; whether `sail2` still fails is unread. F-779.

Retained evidence: [The canonical-term record](../assurance/canonical-machine-term.md#the-support-library-change) states two changes, one to `rocq-sail-stdpp` 0.20.3 and one to Sail's Rocq backend, which together take F-481's five Stdlib axioms out of a term that loads the changed library without `SailStdpp.Real`, and the probe that measures this at the locked prover. The user's direction made an upstream submission a last resort, approved only after the user sees the changes and only if it is essential and generally applicable, and preferably none; no route needs one, so both changes are held as retained evidence, [`/root/build/lane-q35g-20261003/q35g/coq-sail-reals-eqdep.patch`](retained-evidence/root/build/lane-q35g-20261003/q35g/coq-sail-reals-eqdep.patch); [`/root/build/lane-q35g-20261003/q35g/sail-rocq-real-import.patch`](retained-evidence/root/build/lane-q35g-20261003/q35g/sail-rocq-real-import.patch); [`/root/build/lane-q35g-20261003/q35g/receipt.json`](retained-evidence/root/build/lane-q35g-20261003/q35g/receipt.json), SHA-256 `2cbc04a706457a1085e677860e95d90ada83bbf7669ef6103de1e1f5636ff9b1`; [`/root/build/lane-q35g-20261003/onto/Onto.v`](retained-evidence/root/build/lane-q35g-20261003/onto/Onto.v).

Landed: Tier A. The integrator's read covers both diffs against the cell's **Owns**, the user's upstream direction and the generality argument; the probe and its controls against the cell's first **Check**; the owner's act that moved the second **Check** to Q35b's owed compile; the record's routes against the opam guide's rule; the licensing map's and THIRD-PARTY.md's rows for the retained diffs and licence; and the findings against the register. No checker rule was added; K-12, K-82 and the retained-evidence test hold the entry's links, finding count and retained copies, and nothing in the checker holds the probe's axiom lists.

<a id="q35h-reduce-and-report-the-kernel-checkers-anomaly-on-vsts-floyd-closure"></a>

#### Q35h · Reduce and report the kernel checker's anomaly on VST's Floyd closure

**Archived estimate** · Q · 2.2 h actual · agent-parallel

[The anomaly record](../assurance/checker-resolver-anomaly.md) and [standalone reproduction](../../tools/checker-reproductions/resolver-roots/README.md) reduce VST's recursive-checker failure without copying VST source or weakening its proof. Released 9.1.1/9.2.0/9.3.0 binaries and tested master reproduce the resolver-roots anomaly and related alias-typed-field failure, while one-construct controls pass. Receipts retain commands, binaries, sources and verdicts; no switch or upstream source changes.

The user-approved report [#22555](https://github.com/rocq-prover/rocq/issues/22555) is filed. [#22556](https://github.com/rocq-prover/rocq/pull/22556) merges on 2026-10-08 at `33ec1b11dbf2af4be99d53adeb275c5924e37e41`, but no fixed release or post-fix qualification is available at the 2026-10-10 reading. F-486/F-780 stay open for adoption and VST rechecking. Bounded admission leaves the soundness closure unchecked and cannot supply acceptance; source-side transparency changes are unqualified carriage/abstraction decisions.

Calibration: original estimate 6 h, range 3–9, class X; 2.2 h agent-parallel actual, excluding provisioning, user decision, report filing and hosted validation.

* Two findings.
  * **`rocqchk` 9.2, 9.3.0 and master raise `IllFormedConstant` on a constant typed through the alias field of a sealed module inside an applied functor, where 9.1.1 raises the resolver-roots anomaly and the compiler accepts the file.** Open for post-fix qualification: carried in #22555 as a symptom of F-486's defect; upstream closed the report through #22556 on 2026-10-08, but no fixed release or post-fix measurement is available as of 2026-10-10. F-780.
  * **The checker's `-admit M` leaves M's whole closure unchecked except libraries named on the command line, so the smallest admission over VST 2.17's client names 282 constants, 60 of them the soundness module's own sealed fields.** Standing: F-463's input. F-781.

Retained evidence: [The record](../assurance/checker-resolver-anomaly.md) reduces F-486, the anomaly `rocqchk` raises on VST 2.17's `floyd/SeparationLogicAsLogicSoundness.v`, to a standalone reproduction under [tools/checker-reproductions/resolver-roots/](../../tools/checker-reproductions/resolver-roots/README.md) that copies no VST source. It reads every released checker binary the guest holds and rocq master against the reproduction, reads upstream's sources, release line and tracker, files the report, and reads what the gate could obtain around the anomaly by checker flags, by admission and by a change to VST's own sources. It moves no register entry. Its receipt [`/root/build/lane-q35h-20261003/receipts/q35h-record.json`](retained-evidence/root/build/lane-q35h-20261003/receipts/q35h-record.json), SHA-256 `eef79158189f73d514a58d13e66f5217c6ecca93ed61428b6e2bd9dd56e03a33`; [`/root/logs/q35h-review-20261003-rereview-census.log`](retained-evidence/root/logs/q35h-review-20261003-rereview-census.log); [`/root/build/integrator-20261003/rocq-master-probe2.sh`](retained-evidence/root/build/integrator-20261003/rocq-master-probe2.sh.archive.gz); [`/root/logs/integrator-20261003-rocq-master2.log`](retained-evidence/root/logs/integrator-20261003-rocq-master2.log).

Landed: Tier A. The integrator's read covers the reduction table against the receipt's forty-two runs and seven checker identities and the census's seven more; the 9.3 line's backports against the clone; master's verdicts against its retained log; the filed report against the text the user approved and the user's upstream direction; the bounded admission's 282 names against Q35e's 380 and F-487's 204; the source-side route's twelve seals; and the two findings against the register. No checker rule was added; K-12, K-52 and the retained-evidence test hold the entry's links, the reproduction's licence marks and the retained copies, and none holds the readings.

<a id="q35i-decide-the-gates-reading-of-alias-sealed-and-functor-sealed-module-fields"></a>

#### Q35i · Decide the gate's reading of alias-sealed and functor-sealed module fields

**Archived estimate** · Q · 1.8 h actual · agent-parallel

The proof gate covers undeclared installed fields of checked alias/functor-sealed libraries by a framed compiler assumption query over the worker's roots. Admission cover runs first; proof-module names, failed or incomplete queries and undeclared assumptions never qualify. The soundness argument and eight locked-Rocq reductions resolve implementations through seals while preserving hidden-admission/axiom refusals. No register entry changes.

At `23f36e8e`, focused proofcache/proofaudit tests pass; the native sealed-field case and independent adversarial replay pass. All 12 compiling seeded weakenings are killed, with no survivors or stillborns. Retained reductions, queries, summaries and logs bind the evidence. The live corpus has no residue, so the new cover is not exercised there; implementation changes require fresh hosted evidence. F-487 closes as a gate-reading decision, not a qualification of VST's 204 sealed fields. F-486 and F-463 still govern those consumers.

Calibration: original estimate 8 h, range 4–12, class X; 1.8 h agent-parallel actual, excluding provisioning and hosted validation.

* Three findings.
  * **For an assumption a seal hides from the environment, the compiler's reading is the gate's only one.** rocqchk names no constant a functor body or a sealed body hides unless a field it checked under an interactive seal uses it, so the two enumerations are independent for every loaded name and not for a hidden one; before the cover every such field refused outright, and the hidden case still refuses through the compiler. Standing: a residual of the cover's design. F-774.
  * **The assumption parser refuses a `Print Assumptions` entry carrying Rocq's `used in … to prove` lines and an entry printed without a type.** Rocq 9.3.0 prints the first for an axiom eliminated by a bare empty `match` (`printing/printer.ml` 757-768) and the second where printing the type raises a noncritical error (724-726, `safe_pr_ltype`); the parser reads neither as an entry, so a hidden admission or axiom reached in either form refuses as a parse fault rather than by name. Standing: both refuse, and a declared axiom printed in either form would refuse as unframed, which R-05-164's declared set meets when it grows. F-775.
  * **No declared-entry spelling satisfies both of the gate's comparisons.** The gate compares a declared entry with the kernel summary by its fully qualified name (`_kernel_axioms`) and with `Print Assumptions` by the printed entry whole (`_worker_fault` and the assumption audit), whose name is the shortest path unambiguous in the query's environment, `Classical_Prop.classic` for `Stdlib.Logic.Classical_Prop.classic`; a declared entry spelled either way matches one reading and not the other. Open: owed before R-05-164's declared set grows a name, latent while that set is empty, on F-487 and F-463's join path. F-776.

Retained evidence: [`/root/build/lane-q35i-20261003/reduce/receipt.json`](retained-evidence/root/build/lane-q35i-20261003/reduce/receipt.json), SHA-256 `70832feeb22a56dacc34f94e8ade19ea0aada4bad359e7d7a50a438496955b8f`; [`/root/logs/q35i-20261003-reduce.log`](retained-evidence/root/logs/q35i-20261003-reduce.log); [`/root/build/lane-q35i-20261003/reduce/queries.txt`](retained-evidence/root/build/lane-q35i-20261003/reduce/queries.txt); [`/root/build/lane-q35i-20261003/reduce/NestedSealed.v`](retained-evidence/root/build/lane-q35i-20261003/reduce/NestedSealed.v); [test_proofaudit](../../tools/tests/test_proofaudit.py): `sealed-field-queries-are-framed` (the query Requires the roots first and frames each name; unqualified names, invalid roots and empty name lists are refused; answers are read as the audit reads them) and `kernel-verdict-needs-a-clean-summary`, which now reads the installed name through a self-reporting compiler and asks nothing for a proof module's own. [test_proofcache](../../tools/tests/test_proofcache.py): `kernel-reading-covers-checked-sealed-fields` (a closed field is covered and reported; a hidden assumption, an admitted implementation, a genuine axiom and a proof's own name, `Right.a` and the nested `Right.Inner.a` alike, refuse without being read; an omitted name and a failed reading cover nothing; a declared entry matches whole, type included, and every entry must be declared; the admission cover goes first and the compiler is asked exactly its residue, by every worker, over the worker's roots), `sealed-reading-runs-one-framed-query`, `kernel-admission-covers-installed-names` extended with the reading's residue, and the toolchain-lane `native-sealed-fields-read-through-seals`, which compiles four authored libraries, exposes them through `ROCQPATH`, which `rocq c` and `rocqchk` both read as a recursive root (`sysinit/coqloadpath.ml` 38, `checker/coqchk_main.ml` 123-136), and runs the gate: the proved alias and functor pass with four fields covered, the admitted alias refuses `Alias.x_le` and `Impl.x_le`, the admission hidden in a sealing functor refuses exactly `App.x_le`, and the genuine axiom refuses `Alias.x` and `genuine`. On the host, `test --only proofcache` passes 15 cases and `--only proofaudit` 29 at `23f36e8e`; the native case ran once in the guest as a bounded probe and passed in 12.8 s ([`/root/logs/q35i-20261003-native-sealed.log`](retained-evidence/root/logs/q35i-20261003-native-sealed.log).

Landed: Tier A. The integrator's read covers the rule against the cited checker lines and the review's nested probes, the cover's code and its soundness argument against the item's criterion, the tests and the twelve mutant results, the receipt and log against the readings stated here, and the three findings against their register entries. No checker rule was added; K-12, K-82 and the retained-evidence test hold the entry's links, finding count and the retained copies, and none holds its readings.

<a id="q35j-state-the-bridge-from-a-source-level-foundations-c-semantics-to-the-contained-compilers-clight"></a>

#### Q35j · State the bridge from a source-level foundation's C semantics to the contained compiler's Clight

**Archived estimate** · Q · 16 h retained estimate, actual n/a · agent-parallel

[The bridge record](../assurance/c-semantics-bridge.md) and [Bridge.v](../../tools/c-semantics-bridge/Bridge.v) state a forward simulation between imported stock VST 2.17/Clight 3.17 and contained compartment/capability-widened Clight at `1cd36c710967e89db21da08f237ffca78843b883`. Statement, inhabited register-only witness and reached capability-assignment refutation compile privately at Coq 8.20.1; unchanged contained source refuses Rocq 9.3.0 and 9.2.0.

Acceptance closes only the statement, with producer, same-source, structural-correspondence and pointer-width premises. It supplies no frontend/backend correctness, simulation proof or locked-prover port. F-464, F-489, F-495, Q39 and F-522 remain open; no anchor, assumption allowance or foundation is admitted. The owner retains private receipts/logs; hosted gates assess repository deliverables separately.

Calibration: original estimate 16 h, range 9–23, class X; retained planning estimate, actual n/a. Initial reading/acquisition intervals are missing; build durations do not measure complete authoring/review/integration, so calibration is excluded.

Landed: Tier A. The integrator read the statement against both imported interfaces, the explicit frontend and architecture premises, the inhabited witness and reached refusal, the proof plan and anchor argument, and the private compilation evidence. This acceptance closes the statement item only. Host CI and cold Guest CI supply the settled batch's validation handoff; a pending guest verdict supplies no proof acceptance.

<a id="q35m-trial-the-machine-logic-dependencies-at-the-locked-prover"></a>

#### Q35m · Trial the machine-logic dependencies at the locked prover

**Archived estimate** · Q · 8 h retained estimate, actual n/a · agent-parallel

[The dependency trial](../assurance/machine-logic-dependency-trial.md) reaches its bounded refusal endpoint: unchanged Rocq 9.3.0 strict compilation independently reproduces namespace/notation failures in the exact Islaris/Lithium/RecordUpdate and Katamaran chains. Framework closures, elaborated comparisons and exact assumption audits remain unavailable (`null`), not empty or passing. Frozen sources/settings and before/after switch exports are preserved.

The retained receipt and [catalog](../../tools/machine-logic-trial/evidence.json) bind attempts, licences and diagnostics. A separate stock-Iris adequacy import/kernel check passes only its probe. Source compatibility and carriage have an unpriced continuation; F-785 stays open and Q35k closed. No framework combination or canonical machine is qualified.

Calibration: original estimate 8 h, range 4–12, class X; retained planning estimate, actual n/a. Initial reading/acquisition and provisioning-to-dispatch effort are unmeasured, and root review/integration is additional; the non-exclusive bracket/final-probe duration cannot establish a complete actual. Calibration is excluded.

* Finding: **Pinned Katamaran's binary-adequacy source imports `Program.Equality`, whose separate exact probe names an undeclared equality axiom.** Strict compilation and recursive kernel checking of that probe exit 0, while `Print Assumptions` and the whole-environment summary name `Stdlib.Logic.Eqdep.Eq_rect_eq.eq_rect_eq`. This is a dependency-import conflict, not a complete Katamaran audit. Open: the machine-logic foundation and opam carriage owners resolve the import under unchanged statements and exact-set policy before compatible carriage or Q35k; no allowlist expansion is accepted. F-786.

Retained evidence: [`/root/build/lane-solve-20261010-c/q35m/evidence/receipt.json`](retained-evidence/root/build/lane-solve-20261010-c/q35m/evidence/receipt.json.archive.gz), SHA-256 `42f49806a6d30b0e4c0ec04fe0a5770907cf15b7abd1221516ef42609bc326dd`.

Landed: Tier A. The integrator read the frozen source/interface choices and licences, strict diagnostic refusals, separately scoped Iris and equality probes, explicit unavailable closure fields, preserved switch exports, runner and retained evidence, and the continuation against the permitted refusal endpoint. Focused retained-evidence tests, lint and both type-check platforms pass. Host CI and cold Guest CI supply the settled batch's validation handoff; the guest verdict remains pending until supplied externally.

<a id="q35n-i-complete-the-bounded-strict-sail-support-source-trial"></a>

#### Q35n-i · Complete the bounded strict Sail support source trial

**Archived estimate** · Q · 6 h retained estimate, actual n/a · agent-parallel

The receipt at `52a10ade7` records all 29 selected support modules compiling under the locked strict settings with zero diagnostics. The comparison preserves 823 elaborated readings across 21 modules. The term and notation probes have empty kernel assumption contexts, and the Eqdep and Real controls report their expected contexts. The shared switch exports agree. [Source qualification and receipts](../../tools/opam/sail-compatibility.md#focused-strict-source-result) · [Retained trial](retained-evidence/q35n-20261013/manifest.json), SHA256 `ae642cb4d20b7d2d414f8f2f7617007b40ea7cd7aa75c5ae74b34c0357cd7db7`.

The locked-prover trial reached its permitted refusal endpoint. The two cold attempts stopped on native declaration inventory before complete assumption queries or snapshot export. Q35q owns the full hosted native inventory and recursive audit. Q35n-ii owns cold snapshot portability, and Q35b requires the qualified canonical consumer before production carriage. [Hosted refusal and portability contract](../../tools/opam/sail-compatibility.md#standalone-hosted-source-campaign)

The original 4–12 h range allocates 3–9 h to strict syntax, frozen readings, closure controls and review, and 1–3 h to cold export and independent re-import. Complete authoring and verification intervals are unavailable.

Landed: Tier A. The retained manifest's stored and decoded identities, the strict-source and kernel-probe outcomes, and the bounded refusal were reviewed against the trial contract.

<a id="q35o-i-check-the-canonical-rocq-syntax-candidate-on-private-support"></a>

#### Q35o-i · Check the canonical Rocq syntax candidate on private support

**Archived estimate** · Q · 1.5 h retained estimate, actual n/a · agent-parallel

The paired Sail 0.20.3 candidate selects the canonical module set without `Real`. It emits explicit proof openings and strict record-update syntax while preserving the finite probe's four notation expansions. Both minimal candidate outputs repeat byte for byte, and both stock and candidate readings agree for all 347 probe declarations. Historical canonical-types readings agree for the exact emitted type-source bytes reproduced at `305c0750`. The refreshed main comparison at that revision matches all 3,569 declarations and print targets on common private support. Locked Rocq 9.3.0 compiles the refreshed candidate types, main and handwritten support with zero diagnostics. [Syntax and frozen readings](../assurance/sail-rocq-emission.md#immutable-syntax-trial-and-exact-stop) · [Main comparison](retained-evidence/q35o-holdfast-main-20261204/manifest.json), SHA-256 `3889781c0c4915ab855ffc328027a9161add68e949afff3350d711c2c206a4e3` · [Strict candidate replay](retained-evidence/q35-holdfast-canonical-20261204/manifest.json), SHA-256 `dab7d0d6ecc1a9045240f3c99ccbdf179cea1f6aa7273d9aeee1bc772d647158`.

At `5387afb9`, nine focused emitter qualification controls and the live-input preflight passed. The recorded candidate resolves F-484's missing proof openings and implements F-777's omitted import. Q35o-ii owns the hosted immutable patch rebuild and repeated full canonical emission. Q35b-ii owns the final compile and closure on qualified support.

The original 2–4 h range assigns 1–2 h each to local adaptation and comparison, and to independent qualification and review. Complete authoring and verification intervals are unavailable.

Landed: Tier A.

<a id="q35p-i-check-the-v1-tag-binding-and-caller-bridge-on-private-support"></a>

#### Q35p-i · Check the V1 tag binding and caller bridge on private support

**Archived estimate** · Q · 6 h retained estimate, actual n/a · agent-parallel

The paired V1 support binds all seven emitted primitives. The executable interpretation reads and writes raw granule keys, frames other state and proves that tag-free callers preserve the old event order and refusals. Native witnesses check tag-before-data reads, ordered metadata clearing, wraparound, each write result and forwarding. The frozen V1 and 29-module comparisons identify the expected additions and preserve old branch meanings. The private canonical replay records 1,079 closed native assumption queries and two full recursive kernel checks with exactly the 31 classified floating-point axioms. The subsequent HoldFast handoff at `e7a3387` rechecked the historical private caller inputs before reusing those audits. [Tag-binding evidence](../assurance/sail-memory-bindings.md#canonical-caller-replay) · [Native closure](retained-evidence/q35p-canonical-tag-effects-20261127/manifest.json), SHA-256 `b1ec37b27b3c9a176bd49c19181ba9e22c768c3df78d2e98f1ac79a98fed0546`.

At `5387afb9`, all twenty focused tag-outcome controls passed. Q35p-ii retains the final native controls and binding identities on qualified support, the sequential emulator comparison on matching inputs, and the independent semantic handoff. Q35q, Q35n-ii and Q35b-ii retain the production census, cold portability and final consumer acceptance.

The original 6–16 h range assigns 3–9 h to the source extension, executable interpretation and caller agreement and 3–7 h to final distinguishing controls, identity and review. Complete authoring and verification intervals are unavailable.

Landed: Tier A.

<a id="q36-upgrade-the-proof-switch-to-rocq-930"></a>

### Q36 · Upgrade the proof switch to Rocq 9.3.0

**Archived estimate** · Q · 1.6 h actual

The proof switch and [rocq.lock](../../tools/opam/rocq.lock) move to Rocq 9.3.0 with OCaml 5.4.1. The exported switch equals the lock; no package is pinned. Release licence readings are unchanged. Comparisons use the unchanged proof sources at base `6a06a87d` on 2026-09-29 under Rocq 9.2.0 and 9.3.0.

Both proof runs passed compilation, exact assumption audit and kernel recheck: every constant was closed under the global context, with no unsafe assumption or undeclared axiom. Their inventories agree in symbol names, printed types and claims. Rocq 9.3.0 rejects all three #21839/#22382 counterexamples that 9.2.0 accepted. Both compilers still accept #22287's reproducer, and both kernel checkers reject it; that reading does not qualify the defect as fixed.

The kernel-summary parser requires 9.3.0's final section. The CIC exporter fixtures reproduce native output, and corpus reports agree except for dependency closures growing when assumption traversal includes types as well as bodies. No closure shrank. Focused proof-audit, corpus, provisioning and cache tests and type checks passed. The qualification findings retain the unresolved boundaries.

* Four findings.
  * **Every project switch recipe creates its switch empty and imports its lock, and the import records no invariant, so a provisioned switch's export omits the lock's `compiler:` section.** The locked switches in this guest carry an invariant no recipe sets. Open: the recipes set the invariant each lock names, or the opam guide states why the locks keep the section. F-496.
  * **Both editions' `rocqchk` refuse #22287's reproducer while both compilers accept it.** Standing: a reading of one reproducer, not of the defect. F-497.
  * **The CIC corpus exporter's test fixtures differed from what 9.2.0 and 9.3.0 print for probes of their shapes under the exporter's settings.** Closed here by verbatim replacements. F-498.
  * **The CIC qualification's count of symbols reaching no transparent constant rests on 9.2.0's body-only closure, so it includes symbols whose type alone reaches one.** The record's sentence now calls the figure an upper bound. Open: M6.2b-0b re-reads it at the locked prover. F-499.

Calibration: original estimate 6.5 h, range 4–9, class X; actual 1.6 h, attended. Unattended builds and comparisons ran inside the recorded interval; hosted validation is outside it.

Landed: Tier A. The read covers the lock and its export, the counterexample readings, both proof runs' inventories and the empty assumption audit, the kernel-summary parse against the pinned checker's sources, the exporter comparison and its named difference, the restated statements against the grep, and the four findings against their register entries and the qualification record they route to. No checker rule was added; K-12, K-82 and K-96 hold the entry's links, finding count and calibration row, and none holds its readings.

<a id="q37-upgrade-the-sail-switch-to-sail-0203"></a>

### Q37 · Upgrade the Sail switch to Sail 0.20.3

**Archived estimate** · Q · 0.9 h actual

The Sail switch and [sail.lock](../../tools/opam/sail.lock) move to Sail 0.20.3 with OCaml 5.4.1. The switch export equals the lock, no package is pinned, and Sail/support-library licence readings are unchanged. Comparisons use the same sources at base `3184b0ed` on 2026-09-29.

Strict typechecking, the complete model build and its CTest tests passed. Both editions proved all SMT properties with byte-identical emitted SMT files. Generated C++ differs only in enum storage, hoisted temporaries and six tests that now execute calls previously constant-folded. The frozen profile validates against both schemas; 0.20.3 additionally closes option objects. The tracked model bundle reproduces a fresh emission. Existing build trees now bind the environment's Sail binary on every configure, and the bundle reader distinguishes compiler-carried `corelib.sail` from model and library sources.

The [canonical-term record](../assurance/canonical-machine-term.md) owns the emission identity. Normalized terms retain the same axioms/reference counts; types are byte-identical, with only a declaration relocation and two extern-name comments changing. The runs show no memory reduction. The support library's published package still excludes Rocq 9.3.0, and its source build there was not measured. Focused model/tool tests, type checks and selected K-78/K-88 mutations passed.

* Four findings.
  * **Every model build tree kept the Sail binary its first configure found, so a lock change left an existing tree emitting with the earlier compiler while its log and build receipt named the new one, and `emit` configured only a tree without `build.ninja`.** Closed here: the configure binds `SAIL_BIN` to the environment's `sail`, and `emit` configures every tree. F-500.
  * **Sail 0.20.3 hashes its compiler-carried `corelib.sail` under that bare name, which K-88's host half and the Sail context tool read as a model source the checkout lacks.** Closed here by `sailbundle.COMPILER_FILES`. F-501.
  * **At Sail 0.20.2 the constant folder evaluated six `$[test]` functions' calls at compile time, so the emulator's unit tests did not execute `fence_drains`, `setCapAddrChecked` or `capToMemBits` there.** The fence test's assertions compiled to `sail_assert(true, …)`; 0.20.3 emits the calls. Standing. F-502.
  * **Q36's restatement left the canonical-term record calling Rocq 9.2.0 the locked prover, inside both support-library releases' bound.** Closed here by restating it at 9.3.0. F-503.

Calibration: original estimate 7 h, range 4–10, class X; re-priced 7.5 h, range 4.5–10.5, for the configure repair. Actual 0.9 h, attended; hosted validation is outside it.

Landed: Tier A. The read covers the lock and its export, the release-archive reading, the three output comparisons and each named difference, the configure binding and the compiler-file class with their cases and mutants, the canonical-term record's restated identity against the emissions, the support library's re-read, the restated statements against the grep, and the four findings against their register entries. No checker rule was added; K-12, K-82, K-88 and K-96 hold the entry's links, finding count, regenerated bundle and calibration row, and none holds its readings.

<a id="q38-modernize-and-harden-the-proof-corpus-at-rocq-930"></a>

### Q38 · Modernize and harden the proof corpus at Rocq 9.3.0

**Archived completion**

Q38a–Q38l hardened proof-source readers, qualified instrument switches, adopted Rocq 9.3 syntax and reduced proof-checking cost. Their entries below own evidence and estimates; the parent has no estimate or actual.

**Allocation.** Q38a/Q38d close gate settings and lexical bypasses; Q38b hardens other source readers; Q38c supplies elaborated-reading comparison; Q38e moves Stdlib-only instruments; Q38f/Q38g/Q38l settle QuickChick, the Wasm oracle and hosted switch validation; Q38h rewrites sources; Q38i/Q38j reduce evaluation cost and schedule checking; Q38k refuses coinductive forms affected by missing kernel fixes. An edit changing an elaborated statement, transparent body, opacity, assumption or witness returns to the requirement owner under [the portable proof workflow](../assurance/proof-assistance.md).

The finish predicate at `7eac8b19` required Q38f, Q38g, Q38h, Q38j and Q38l to land with no further child; all five landed. Q38i's comparison adds only its literals and lemmas. Q38h's final covering Guest CI run 36937812496 compares `28c26ec8` with `97ecd755` and finds no difference across all rewritten modules. Other children changed tools, harnesses, locks and guides. No existing statement moved.

No finding remains assigned to a Q38 child as its open owner. The [placement exporter repair](#placement-export-coverage) closes F-515 within Q5b. The [Gallina oracle repair](#gallina-oracle-diagnostics-and-walk-completeness) closes F-626 and F-630. F-566 requires a register act, F-596/F-598 remain reported and unclosed, and F-704 shares F-496's act. F-701 and F-713 have no item owner. Child entries retain the instrument, kernel and measurement qualification boundaries.

Landed: Tier A. The parent's closing decides that its finish line held and its allocation was carried out. The integrator's read covers:

* each child's entry and summary line, against the allocation retained above;
* the findings-register dispositions of the findings the children routed to one another;
* the cell's move.

No checker rule was added. K-12, K-82 and K-113 hold the entry's links, its presence for the landed parent and the cell's one summary line. None of them holds the entry's readings.

<a id="q38a-close-the-gates-rocq-93-setting-gaps-and-its-prefix-blind-spots"></a>

#### Q38a · Close the gate's Rocq 9.3 setting gaps and its prefix blind spots

**Archived estimate** · Q · 2.2 h actual · agent-parallel

The gate pins `Kernel Conversion Dep Heuristic` and `Default Proof Using`, reads settings/declarations after Rocq's command prefixes, and refuses `timeout`, `timeoutf` and `alloc_limit` as whole identifiers. Quoted attributes are read whole. Decorated records/statements still require witnesses; a failed witness declaration supplies none.

At `bf387669`, focused reader/cache tests and type checks passed; all changed-reader mutants were killed. Native probes confirmed the accepted bypasses. Live witness, setting, abstraction and dynamic-source readings were byte-identical to base `754969b3`. Five remaining lexical bypasses were routed to Q38d. The implementation changes invalidate proof and corpus reuse.

* Eight findings.
  * **The pinned-setting and `Timeout` readings, anchored at a sentence head, missed a setting after a bullet, brace or focusing selector, which the locked compiler keeps in effect beyond the proof.** Closed here by the shared prefixes. F-504.
  * **The machine-bound tacticals compile silently in forms a numeral-anchored reading passes: an Ltac identifier argument, Ltac2's first-class `Control.timeout` and `Control.timeoutf`, and a comment between the word and its argument.** Closed here by refusing the whole identifiers. F-505.
  * **The attribute prefix stopped at a `]` inside a quoted value, hiding a decorated statement from the witness scan and a `warnings` attribute from the pinned reading, and the base pattern was quadratic in its input.** Closed here by reading quoted values whole. F-506.
  * **`strip_comments` drops a comment that holds no newline and so joins its neighbours: `Set(* c *)Kernel Conversion Dep Heuristic.` compiles with the flag on, and no lexical reading sees it.** Open: Q38d. F-507.
  * **`sentences` splits at a full stop inside a string literal, so an attribute note such as `note="see x. y"` hides the statement it decorates from the witness scan and a `warnings` attribute after it from the pinned reading.** Open: Q38d. F-508.
  * **The witness scan's definer table lacks `Remark` and `Proposition`, which its statement table lists, and `Property`, so a statement under any of them never quantifies.** Open: Q38d. F-509.
  * **`Load` of a file outside `proofs/` runs commands no lexical reading sees, and the gate only withdraws cache reuse for it.** Open: Q38d. F-510.
  * **`Ltac2 @ external` binds a plugin primitive, the timeout tactical among them, under any name, which no lexical refusal can follow.** Open: Q38d. F-511.

Calibration: original estimate 3 h, range 2–4, class I; actual 2.2 h, agent-parallel. Hosted validation is outside it.

Landed: Tier A. The integrator's read covers the whole diff of the two gate modules against the cell, the review's ten findings and the repair's dispositions, the ratified widening of the prefixes, and the five findings routed to Q38d. No checker rule was added; K-12, K-82 and K-96 hold the entry's links, finding count and calibration row, and none holds the readings, which the host tests hold.

<a id="q38b-make-the-proof-source-readers-outside-the-gate-refuse-what-they-cannot-read"></a>

#### Q38b · Make the proof-source readers outside the gate refuse what they cannot read

**Archived estimate** · Q · 3.3 h actual · agent-parallel

The apex, memplan, mutate, consttab and CIC corpus readers read decorated declarations or refuse unsupported shapes by name. Completed-record values and `Fail`/`Succeed` follow each reader's contract. The [placement exporter repair](#placement-export-coverage) subsequently closed F-515.

At `fea51b48` and integrated `d54ff530`, focused reader/consumer tests, type checks and derived-fact checks passed. Selected checker mutants and all review mutants were killed. Compared with base `754969b3`, live facts, memory-plan export, mutants, table values, declaration counts and dated campaign selections were unchanged. Four lexical issues were routed to Q38d; the corpus-reader change invalidates older reports.

* Eight findings.
  * **The memory-plan reader dropped a plan value completed from a base with `with` when its type was not written, or when a comment held a `match` or a full stop, at the base and at the first head.** Closed here by refusing every value completed from a base that assigns a field of `Plan`, read over the file with its comments blanked. F-512.
  * **The first head read a `Fail`, `Succeed` or other decoration on a line of its own above a declaration as absent: apex read the definition as live, memplan and consttab read it as kept, and mutate opened no region at it; the corpus exporter counted declarations under `Fail` and `Succeed`.** Closed here in each reader. F-513.
  * **mutate opened a region at a Rocq line whose first character lies inside a comment or a string, a column-0 `Definition` inside a comment among them, at the base as at the first head.** Closed here; the live tree has no such line. F-514.
  * **The memory-plan export omitted `interior_empty_region_plan`, which applies `build_plan` to two inline `cons` chains, and the alias `witness_Plan`.** Closed by the [placement exporter repair](#placement-export-coverage). F-515.
  * **apex and memplan look back for a decoration over text whose comments are blanked and whose strings are not, so a string holding a full stop between a decoration and its command ends the look-back early and the command reads as undecorated.** Neither `ApexTheorem.v` nor `MemoryPlan.v` holds such a string. Open: Q38d. F-516.
  * **The decoration grammar is spelled once in each of apex, memplan, mutate, consttab and the corpus exporter, beside the gate's `CONTROL_PREFIXES`, where the tool guide's convention writes a parse once; its natural owner, `vos/proofs.py`, is a gate module that Q38b's cell did not own.** Open: Q38d. F-517.
  * **mutate's region keywords omit `Variant`, `CoInductive`, `CoFixpoint`, `Structure` and `Let`, so a line opening with one joins the region above it, and a rewrite of an `Inductive` as a `Variant` would move a region silently.** Open: Q38d. F-518.
  * **K-91's reader in `keccak.py` ends an `Example` at the next column-0 `Proof.`, so a `Proof using` line or a decorated `Example` fails K-91 loudly, but for a wrong stated reason.** Open: Q38d. F-519.

Calibration: original estimate 5 h, range 3–7, class I; actual 3.3 h, agent-parallel. Hosted validation is outside it.

Landed: Tier A. The integrator's read covers the whole diff of the five readers against the cell, the review's findings with their reproductions, and the repair's dispositions. It also covers the one knowingly unread shape, which F-515 routes to Q5b, and the four findings routed to Q38d. K-42, K-43, K-44, K-88 and K-107 hold these readers' outputs over the live tree. The host tests hold each reader's reading or refusal of each form.

<a id="q38c-read-the-whole-corpuss-elaborated-meaning-for-comparison"></a>

#### Q38c · Read the whole corpus's elaborated meaning for comparison

**Archived estimate** · Q · 3.7 h actual · agent-parallel

`run.py proof-reading` records and compares elaborated meaning under the [reading schema](../../tools/proof-reading.schema.json). It reads only receipt-bound staged objects or sources it compiles itself, refuses stale/changed inputs and malformed output, and compares statements, transparent bodies, opacity, universes, inductives and membership. Provenance is recorded separately.

Two whole-corpus reads of base `754969b3` were byte-identical. Native controls detected tested meaning changes and accepted comment edits, opaque-script changes and the three intended syntax rewrites. At `3f403305`/`4223154f`, focused host/guest tests, type checks and derived-fact checks passed; all reader/receipt mutants were killed.

Comparison requires one installed library set. Digest checks at both ends do not exclude a concurrent gate restoring identical bytes mid-read. This whole-corpus comparison implements no part of the [statement freeze](../assurance/proof-assistance.md#statement-freeze).

* Five findings.
  * **The first head's `--objects` route read any directory's objects and recorded the sources beside them as their provenance, so an object older than a changed source was certified as that source's meaning.** Closed here by reading only a compile that passed: the gate's, bound to its receipt's digests, or one the command makes from the sources it is given. F-560.
  * **Rocq 9.3 names the fresh universe levels a query's `Check` gives a universe-polymorphic constant after the query file and a counter over the whole process, so a batched reading must rename them.** The corpus has no universe-polymorphic constant, so only the fixture exercises the renaming. F-561.
  * **Under `Set Printing Universes`, About states template polymorphism as `on <levels> (cannot be instantiated to Prop)`.** 52 corpus symbols carry that sentence. The CIC corpus exporter does not set the flag, and it still reads the shorter sentence. F-562.
  * **The reader's identity binds the prover banner and digest, the query flags and the settings, but not the installed library set that `run.py proofs` binds.** A base and a candidate reading compare only when both are taken against one installed library set. F-563.
  * **Two compiles of the identical 57 sources with identical flags, one under load and one idle, produced different `ElasticDomain.vo` and `MemoryPlan.vo`, while the other 55 objects and both readings were identical.** An object digest is therefore no reproducibility identity for those modules, which is why the reading does not compare provenance. F-564.

The review's remaining nit, holding the gate's workspace lock during a default-route read, is not taken. The digest binding at both ends leaves unguarded only a gate run that rewrites and then restores byte-identical files mid-read.

Calibration: original estimate 8 h, range 5–11, class I; actual 3.7 h, agent-parallel. Hosted validation is outside it.

Landed: Tier A. The integrator's read covers the command's and the reading's whole code against the cell, and the review's findings with the repair's dispositions. It checked that the default route's binding matches what the gate's receipt records: `.vo` outputs and top-level `.v` inputs under `proofs/`. It also covers the documentation rows it added. No checker rule holds the reading; the host tests and native controls hold it.

<a id="q38d-close-the-lexical-bypasses-the-q38a-and-q38b-reviews-routed"></a>

#### Q38d · Close the lexical bypasses the Q38a and Q38b reviews routed

**Archived estimate** · Q · 6.6 h actual · agent-parallel

The gate and proof-source consumers share one [lexer](../../tools/vos/proofs.py) for comments, strings, sentence endings and decoration prefixes. Comments separate tokens; strings and recursive `..` no longer split sentences. The gate refuses unreadable notation tokens and dynamic sources before compilation, and recognizes `Remark`, `Proposition` and `Property` as statements. Consumer look-backs, region keywords, K-91 and proof citations use the same grammar.

Native probes and positive controls established bypass readings/refusals. At integration onto `5857a2d5`, all live consumer readings were unchanged, including memory-plan output, mutants, citations and tables. Focused tests, type checks and selected checker mutations passed. The second round killed all hand mutants; the first had one equivalent mutant. Proof and corpus implementation identities changed.

F-596/F-598 remain reported and unclosed because repair would re-baseline mutant populations. F-597's multiline-string declaration shape is absent from the live tree; advisory `proofsearch` still has its own decoration prefix.

* Twelve findings.
  * **The first round's string-aware split let a declared token holding a quote or `(*` hide a later setting, Load or statement, which the base had refused.** Closed here by the declared-token refusal. F-588.
  * **The control prefixes needed a blank after a control word or a quoted target.** So `Time#[local]Set`, `Redirect"out"Load` and `Profile "a""b" Set` compiled with the setting unread. Closed here. F-589.
  * **The shared split ended a sentence at stdpp's `∀..`, and at a declared token ending in a full stop, `.` and `...` among them, losing the witness demand after it.** Closed here. F-590.
  * **The token refusal reads only a source's own declarations.** Its soundness rests on the audit of the installed switch, and it refuses loudly a declaring string holding a word that ends in a full stop. The audit is recorded, and the over-refusal is loud. F-591.
  * **The shared decorations read a control flag before a bullet, brace or goal selector as the following declaration's.** The locked compiler runs it as the brace's. Closed here. F-592.
  * **The second round's first cases for F-516 and F-518 passed their own regressions.** F-518's iterated the table under test, and F-516's put the flag in the head's own run. Closed here by cases that spell the keywords and pin both call sites. F-593.
  * **mutate's region keywords had no word boundary, and it read heads line by line.** So `Letter` opened a `Let` region, and a decoration reaching its command through a comment or a multi-line attribute was misread. Closed here. F-594.
  * **apex ended a definition's body at a string's full stop before a capital on the next line.** It silently dropped a consumer's read. Closed here. F-595.
  * **mutate's definitional region ends at the next keyword line rather than at its own full stop.** So a definition inside a proof makes the proof's later literals mutable, and so does a following `Compute` line. Ending regions at their sentence would re-baseline every proof's mutant population. Open: reported and not closed. F-596.
  * **apex and memplan read a column-0 declaration spelled inside a multi-line string of a non-Definition sentence as a declaration.** The live tree holds none. F-597.
  * **mutate's tables lag Rocq 9.3's grammar.**
    * Its region keywords omit `SubClass` and other defining vernaculars, among them `Module RingDma.` in RingContract.v, a live instance.
    * Its mutable set omits `Variant`, `CoInductive`, `CoFixpoint`, `Structure` and `Let`.
    * It reads `Export Set` as `Set`.

    Changing either table re-baselines the mutant populations. Open: reported and not closed. F-598.
  * **`proofsearch`, an advisory navigation reader outside the five readers F-517 names, still spells its own decoration prefix.** It validates nothing. F-599.

Calibration: original estimate 6.5 h, range 4–9, class I; actual 6.6 h, agent-parallel, excluding the overnight suspension and hosted validation.

Landed: Tier A. The integrator's read covers both rounds' whole diffs against the cell: the shared lexer and its refusals, the decoration grammar and every reader that now composes it, the keyword tables, the tests and cases, and both reviews' findings with their repairs' dispositions. It also covers the round-1 publication and this integration's merge and consumer comparison. Every consumer of the shared lexer reads the live tree as it did, and each finding the cell names is closed by a reading the host tests hold.

<a id="q38e-compile-the-stdlib-only-gallina-instruments-in-the-proof-switch"></a>

#### Q38e · Compile the Stdlib-only Gallina instruments in the proof switch

**Archived estimate** · Q · 3.4 h actual · agent-parallel

Stdlib-only `quickchick vectors`, `quickchick freeze`, `kernel vectors` and enumerative `seed coq` compile in the proof switch. `quickchick properties` compiles only its harness closure. **K-117** derives instrument switches/source reach from their owners and refuses newer syntax in sources compiled by older provers.

Against base `59cc31c3`, vectors and selected mutant verdicts were byte-identical; kernel/freeze checks passed. The property harness passed in its then-current Rocq 9.1.1 switch. Focused host/guest tests, type checks, derived-fact checks and selected K-100/K-117 mutants passed at integrated `ab90626a`.

K-117 deliberately over-refuses three older-compatible `&` forms absent from the live tree. QuickChick fallback/header issues went to Q38f and the undeclared oracle release to Q38g. Generated vectors establish their comparison predicates; instrument compatibility remains a separate boundary.

* Six findings.
  * **K-117's first head passed 16 `&` binders that Rocq 9.3.0 compiles and 9.1.1 rejects, inside record, class and instance braces and sigma bodies, and paired each rig module with its switch by hand.** Closed here by the brace and binder-list reading, checked against 63 probes compiled under both releases, and by reading each module's prover calls. F-567.
  * **K-117 opened a sentence at the second dot of `..`, so an `if` before a recursive notation's `..` left its `is` unrefused.** Closed at integration. F-568.
  * **`compare_component.py` names its switch but states no Rocq release, so K-117 holds its row older than 9.3.0 by its fail-closed default rather than by a release it reads.** Open: Q38g, whose declared switch gives it one. F-569.
  * **`quickchick properties` and `quickchick check` fall back to the CertiRocq switch at Rocq 9.1.1, so K-117 carries a second 9.1.1 row over Properties.v's closure, and `seed coq --quickchick` still compiles every proof source at 9.1.1.** Q38f's Check expects no row below 9.3.0 but the Wasm recipes and the lowering, which holds only once the fallback and its row go. Open: Q38f. F-570.
  * **Vectors.v's header still says Properties.v needs an install this repository has not made, and Properties.v's header names the undeclared switch `quickchick-9.1.1`.** Open: Q38f, which owns those headers' QuickChick claims. F-571.
  * **K-117's lexical reading refuses the intro patterns `(H & H')` and `as (a & b)` and a `&=` notation token, which Rocq 9.1.1 and 9.3.0 both compile.** The live set holds none, and the rule's docstring and registry row state them. F-572.

Calibration: original estimate 6 h, range 4–8, class I; actual 3.4 h, agent-parallel. Hosted validation is outside it.

Landed: Tier A. The integrator's read covers the whole diff against the cell: the switch move, the narrowed closure, K-117's module, registry row, selftest cases and tests, the restatements, the review's findings with the repair's dispositions, and the merge's resolution and repair. K-117 holds what the instruments older than Rocq 9.3.0 compile, and the host tests hold the switch each instrument asks for.

<a id="q38f-run-the-property-harness-at-rocq-930"></a>

#### Q38f · Run the property harness at Rocq 9.3.0

**Archived estimate** · Q · 10.6 h actual · agent-parallel

[quickchick.lock](../../tools/opam/quickchick.lock) records the hosted export for `verifiedos-quickchick-9.3.0-ocaml-5.4.1`, with the three commits selected by Rocq V9.3.0's overlay. The harness walks small finite domains, uses truncating `Nat.sub`, fixes seed 20260930 and makes no shrinking claim. Seed journals compiles and leaves resource-limited/signalled runs undecided under the owner's scoring rule.

The three closing runs tested `a00a5538`:

* [36931493979](https://github.com/symbiogenesis/FreeHold/actions/runs/36931493979) built the recipe, passed all drawn/walked sets, and re-imported its export on a second runner with equal packages and pins.
* [36931499615](https://github.com/symbiogenesis/FreeHold/actions/runs/36931499615) confirmed each of the base's 33 verdicts under truncating subtraction.
* [36931504555](https://github.com/symbiogenesis/FreeHold/actions/runs/36931504555) compared base `b22f44a1` with two candidates: every sampled verdict agreed, with 12 killed and 8 survived, none stillborn, unseeded or undecided. The comparison qualifies that sample and records its survivors.

`instrument-ci read` accepted all three as closing evidence with unchanged route inputs. Focused tests, type checks, derived-fact checks and selected rule mutants passed; Host CI passed on Windows/Ubuntu through closing merge `384e19a8` (36936375737). The hosted recipe condition was met. Rocq 9.1.1 QuickChick is absent from current recipes/statements; dated reports remain verbatim under the [retained-evidence guide](retained-evidence/README.md). The owner accepted that evidence exception to the literal retirement clause. K-117 still protects the older Wasm oracle and Rupicola source sets.

* Retained: [`out/instrument-ci/36931493979/artifacts/instrument-join-a00a5538733b989690b18ec4f3a7dda34569b0ef/report.json`](retained-evidence/out/instrument-ci/36931493979/artifacts/instrument-join-a00a5538733b989690b18ec4f3a7dda34569b0ef/report.json), SHA-256 `b6e9b346b1c67592875fa257fe375feadde1d3cf7532e2ef1160d9484615da3b`.
* Retained: [`out/instrument-ci/36931499615/artifacts/instrument-join-a00a5538733b989690b18ec4f3a7dda34569b0ef/report.json`](retained-evidence/out/instrument-ci/36931499615/artifacts/instrument-join-a00a5538733b989690b18ec4f3a7dda34569b0ef/report.json), SHA-256 `9f2073a643409a09e6b85c844b5dbd07b86eb8a3cee2987f2adeb7acb87b1f98`.
* Retained: [`out/instrument-ci/36931504555/artifacts/instrument-join-a00a5538733b989690b18ec4f3a7dda34569b0ef/report.json`](retained-evidence/out/instrument-ci/36931504555/artifacts/instrument-join-a00a5538733b989690b18ec4f3a7dda34569b0ef/report.json), SHA-256 `2a34d0efcddf6c0debec47210dd4c9a4217e69c5c2e6764f79a2717da43d0162`.

* Eighteen findings.
  * **Q38l's join read seed's `-- ` notes as part of the verdict before them, and its closing-line pattern and shortfall count missed the undecided mutants the closing line counts.** `51c65691` skips the notes and completes a step when its decided and undecided mutants count every one its head picked. F-623.
  * **No contract stated what a run with an undecided mutant exits.** It exits 1, as a run with a survivor or an unseeded mutant does, and Q38l's route reads the journal rather than the exit. F-624.
  * **`seed coq`'s enumerative mode shares the journalling, so it also journals each compile and leaves a stopped compile's mutant undecided, beyond the Owns' `--quickchick`.** Its verdicts are otherwise unchanged. F-625.
  * **`quickchick properties`, `vectors` and `freeze` and `kernel vectors` stopped with a traceback on a per-file timeout or a signal.** Closed by the [Gallina oracle repair](#gallina-oracle-diagnostics-and-walk-completeness). F-626.
  * **`RECIPE` and `INSTALL` pass `-y`, which also answers opam's root-format question.** Q38l's route runs them only over the fresh root its bootstrap creates, and the guides keep `provision --apply`'s import out of the local guest. F-627.
  * **A stopped Gallina compile left QuickChick's extracted program running, which loaded every later compile's timing.** `67472e21` ends the compile's whole process group. F-628.
  * **A drawn set whose program built and then crashed scored its mutant stillborn.** Under the owner's ruling, an ordinary exception kills the mutant; resource exhaustion, a signal or a status the reader cannot classify leaves it undecided; a program that did not build stays stillborn; and a prover a signal ended leaves its mutant undecided. `176015d5` and `7e41851b` implement it. F-629.
  * **A walk could omit points and still pass because the reader checked only the emitted row's internal counts.** Closed by the [Gallina oracle repair](#gallina-oracle-diagnostics-and-walk-completeness). F-630.
  * **A proof refusal earlier in a run's compile waves is dropped when a later compile is ended by a signal or the per-file limit, leaving the mutant undecided rather than killed.** It errs toward undecided, the ruling treating a signal as the limit is treated. F-708.
  * **seed.py's comment said a refuted set kills the mutant however the run ends, while a drawn compile stopped at the per-file limit is undecided before its output is read.** `23d80862` narrows it. F-709.
  * **No test held gallina's reading of GNU time's signal line, both signal cases using a status above 128.** `f0e87ba8` holds it with a status below 128. F-710.
  * **The drawn-set reader's message shapes, read from QuickChick 2.2.0's plugin source, are held only by tests on synthetic output.** Each seed job of run 36931504555 met its refutation shape, reading `plus-to-minus` at line 215 as killed on QuickChick's `*** Failed after 3 tests`; no crash, signal or unfinished program has met a run. F-711.
  * **The route's join keys a mutant by its file, line and rewrite, so two sampled mutants on one line with the same rewrite would collapse into one identity.** The sample of `CyclicExecutive.v` held no such pair. F-712.
  * **A seed step whose baseline compile reaches gallina's per-file limit reads as failed rather than undecided, seed journalling the stopped baseline as no baseline and closing on none.** The subject's baselines compiled far below the limit. Open, owned by no item. F-713.
  * **S13a's note says the randomized half runs under QuickChick "with the counterexample shrinking no enumeration has", while `forAll` never shrinks.** S13a's note stays as recorded, and `a269146c` removed every current-state claim that the harness shrinks. F-714.
  * **The Check required that no tracked file outside the completion log name the retired switch, while the route's landing rule retains report copies that record the switch each run found, among them Q38l's control and this item's install and seed-base runs.** The clause is unmet as written; the integrator, as Q38f's owner, reads it as excepting retained evidence, every tracked recipe, constant, lock, test fixture and current-state statement naming the 9.3.0 switch. F-715.
  * **The closing diff may not touch seed.py, a route input, so seed.py's `--recipe` help still describes the recipe's switch as other than the provisioned one.** `e4a71a14` restates it after the closing landing. F-716.
  * **The replayed conditional commits carry the guest-built candidate lock until `73329e78` replaces it with the hosted export, so a guest lock sits in the closing merge's second-parent history, which the Owns' never-tracked rule did not foresee.** No revision on `main`'s first-parent line carries it, and the two locks differ only by `dune.3.23.1` among the roots. F-717.

Calibration: original estimate 10 h, range 7–13, class I; re-priced 11.5 h, range 8–15, for hosted builds. Actual 10.6 h, agent-parallel; integrating orchestration and runner time are outside it.

Landed: Tier A. The lock guide's amendment admitting commit pins is a new normative claim. The integrator's read covers the whole diff against the cell: the recipe, the lock bytes against the run's artifact, the walks, seed and journalling, the scoring under the owner's ruling, the conditional commits as replayed and the seed.py hunk they leave out, the restated guides, rows and tests, each review's findings with its repair's dispositions, the route's repairs, and every artifact of the four runs against their receipts and `report.json`.

<a id="q38g-settle-the-switch-the-wasm-oracle-keeps"></a>

#### Q38g · Settle the switch the Wasm oracle keeps

**Archived estimate** · Q · 4.5 h actual · agent-parallel

[certirocq.lock](../../tools/opam/certirocq.lock) declares unpatched CertiRocq 0.9.1+9.1 over Rocq 9.1.1 with OCaml 4.14.4. The local-built switch export equals the snapshot. A fresh-root import installed the same closure; setting its compiler invariant restored a byte-identical re-export.

Demo/IPC Wasm checks passed in the built and imported switches, and the seeded twin failed in both; all modules were byte-identical between switches. `provision` accepted the oracle fact; its overall fresh-root check failed only for the three other absent switches. `compare_component.py` checks the release exactly and labels a switch declared only against the snapshot's package closure.

Checks ran once locally under the user's 2026-10-01 ruling; no hosted runner built/checked CertiRocq. Licence incorporation is bounded by [THIRD-PARTY.md](../../THIRD-PARTY.md), including research-use-only local builds. The Docker build was unexercised on aarch64, and `provision --apply` plans no oracle installation. Focused tests, type checks, derived-fact checks and K-117/K-118 mutations passed at `a6c81a4a`.

* Sixteen findings.
  * **CertiRocq's `plugin/static/camlrocq.ml`, the copy `certirocq_plugin.cmxs` packs, offers `GPL-2.0-or-later` or the INRIA Non-Commercial License Agreement, not the `LGPL-2.1-or-later` the first reading gave every printer file.** THIRD-PARTY.md names each file's GNU option, and running them carries no condition under either. F-601.
  * **The host case for the oracle's candidate recipes passed ten mutants its docstring excludes.** A development repository, an `opam install .` or `opam switch import` step, a pin spelled after a global option and an install into another switch each passed. The case now holds each recipe to the released repository and the default alone and to installs of released versions into its own switch, killing all ten and the lane's six. F-602.
  * **The conditional CertiRocq licence row repeated the LGPL reading of `camlrocq.ml` and named neither Coq's `theories/ExtractionVanilla/` files nor Rocq's `benchmarks/lib/Makefile`, both `LGPL-2.1`, beside the OCaml runtime headers it named.** `ec052b59` names every non-MIT file group in the archive with how each reaches the build. F-603.
  * **The messages of the lane's `e4c0a26b` and `6312d09c` describe a hosted run of the oracle's checks, a route the user's ruling withdrew before their merge.** The merge's message records the withdrawal, and `796744cd` states the ruling. F-604.
  * **CertiRocq's package compiles and installs `libraries/CpdtTactics.v` under `CC-BY-NC-ND-3.0`, whose text does not say whether a compilation to `.vo` is an Adaptation.** Every CertiRocq build in the guest since M1.5 has reproduced and compiled it. The user's ruling of 2026-09-30 accepts local builds for research use with nothing distributed, and none runs on a hosted runner. F-605.
  * **The guest's wall clock read about 20 h 06 m behind until about 21:10 on 2026-09-30 and then jumped forward.** A guest timestamp before then, and a wall-clock duration across the jump, are wrong; the 4.14.4 candidate's 7,463 s is the progress log's 79,856 s corrected for the jump. F-606.
  * **The 5.1.1 candidate's switch name was `ORACLE_SWITCH`'s own and is an existing switch's in the guest's default root, so that candidate's recipe cannot create its switch there.** gallina.py's comment requires a root that does not already hold the switch, and `ORACLE_SWITCH` names the 4.14.4 switch. F-607.
  * **The default root's `verifiedos-certirocq-0.9.1-ocaml-5.1.1`, which `ORACLE_SWITCH` named, carries no `rocq-certirocq`, so `provision`'s CertiRocq fact could not hold there.** `ORACLE_SWITCH` names the 4.14.4 switch, whose fact `provision` read as holding over the fresh root; the default root holds no switch of that name, and `provision --apply` plans nothing for it. F-608.
  * **The Check's Wasm checks, fresh-root import and `provision` reading could not be decided under the user's rulings of 2026-09-30.** The user's ruling of 2026-10-01 ran them once in the local guest, where each passed. F-609.
  * **MetaRocq's archive carries five files under terms other than its MIT licence: `bytestring.v` under `LGPL-2.1` with BedRock Systems' exception, whose text it does not carry, `LibHypsNaming.v` under the LGPL version 3, `MR_ExtrOCamlInt63.v` and `MR_ExtrOCamlNatInt.v` under `LGPL-2.1` and `CanonicalTries.v` under `BSD-3-Clause`.** `bytestring.v`'s extraction is packed into the plugins every oracle run loads. `464ec037` names each in the MetaRocq row with how it reaches the build. F-634.
  * **The snapshot's other new archives compile, run or install files under terms their top-level licences do not state, in ppxlib, base, elpi, re, linenoise, mdx, ocamlbuild, yojson and Flocq.** `bf681e77` names the built groups in their rows and, for completeness, the files no package target builds. F-700.
  * **The rows this item only restated, OCaml's compiler, the Rocq prover, dune, Zarith, Menhir and CompCert, rest on their archives' top-level licence files, while those archives carry other in-file terms.** Their census is owed and owned by no item. F-701.
  * **CertiRocq's release archive carries `benchmarks/lib/SqlQueries3.v`, whose header says it is not open source and grants its use as a benchmark to the CertiRocq project alone.** Nothing builds or installs it, while every CertiRocq build downloads and unpacks it, each a local build under the user's ruling of 2026-09-30, and the CertiRocq row records it. F-702.
  * **`compare_component.py` accepted `9.1.1.1`, `9.1.1+dev` and `9.1.1~rc1` as Rocq 9.1.1 and labelled a run's switch declared by its name alone.** `a6c81a4a` reads the release exactly and labels a switch declared only when its export installs the snapshot's packages, and `test_compiler_component` holds both. F-703.
  * **The imported switch's own export omits the lock's `compiler:` section until `opam switch set-invariant` sets the built switch's invariant, after which it reproduces the lock byte for byte.** F-496 met on this lock; the lock guide states the form. F-704.
  * **`fd46e3a7`'s message makes its merge conditional on a hosted run and a lock taken from that run's artifact, a route the user's rulings withdrew.** The tracked lock is the local export, no hosted runner built or checked CertiRocq, and the records commit's message says so. F-705.

Calibration: original estimate 5 h, range 2.5–7.5, class I; actual 4.5 h, agent-parallel. The suspended candidate build and hosted validation are outside it.

Landed: Tier A. The item declares a new project switch and tracks its lock, which THIRD-PARTY.md, K-117, K-118, `provision` and `compare_component.py` read, and its Check rests on measured guest runs rather than a rule. The integrator's read covers the whole diff against the cell: the lock bytes, the restated guides, the licence rows and their census, the registry rows, `compare_component.py`'s release and scope readings and their tests, the review's findings with the repair's dispositions, and both merges' resolutions.

<a id="q38h-write-the-proof-sources-in-rocq-93s-syntax"></a>

#### Q38h · Write the proof sources in Rocq 9.3's syntax

**Archived estimate** · Q · 16.4 h actual · agent-parallel

The rewrite adopts Rocq 9.3 source forms across 40 authored modules while preserving elaborated meaning. `seed coq --quickchick` compiles only the harness closure. Guest CI/fanout accept a validated ancestor `reading_base` and compare elaboration under one proof environment. Workflow guards prevent checked-out commands after refused dispatches; step limits leave reporting margin.

Final covering [Guest CI 36937812496](https://github.com/symbiogenesis/FreeHold/actions/runs/36937812496) passed both lanes at `97ecd755`, comparing all rewritten modules with `28c26ec8` with no elaborated difference. Earlier covering runs 36884798806, 36907415013, 36924383823 and 36926000222 also passed/found no difference; 36884798806 was cold/fresh. Host CI passed on Windows/Ubuntu for every batch through 36937517740 at `97ecd755`. Instrument run 36938124707 passed the rewritten property closure in locked QuickChick and reproduced packages/pins on import. No proof gate, reading or instruction measurement ran locally.

Final host readings, dependency graph and mutable-region identities agree with base `feb70969`; the memory-plan export changes only its source digest. `ObjectRouter.v` loses eight boolean-pattern mutants when matches become `if`; other modules retain their populations. Q38i's literals, lemmas and VM-cast definitions are unchanged. Focused tests and selected mutants passed after integration; the earlier closure-lane baseline was undecided because newer syntax still reached the older QuickChick prover.

Scope preserves `EndpointIPC.v`, generated proof sources and dated anchors. `AttestedSession.v`, `MlDsa.v`, `StorageRecovery.v` and `SupervisionTree.v` remain whole because retained records bind their digests. `MemoryPlan.v` keeps its exporter-read match. `CopyRingService.v` keeps its Rocq 9.2 campaign prefix. Completed-record updates include projection, constant and application bases; or-pattern matches are admitted; collapsed tactics bind every hypothesis they read.

The six unexpressible forms remain: `(_ : nat)` binders in `charged_at_the_arrival`/`toggle_ops`, and repeated tactic windows across pre-focused goals in RotFirmware, InferenceAdmission and AdmissionPath. The Fixpoint exception preserves only the decreasing argument or the argument a recursive call receives as decreasing. A broader exception would restore 28 rewritten matches. These are recorded scope decisions. The syntax rewrite makes no measured performance claim.

Retained digest anchor: `AttestedSession.v` (`5de4430d…`) is bound by [`out/evidence/prereq-proof-evidence.json`](retained-evidence/out/evidence/prereq-proof-evidence.json) and the dated `mutate-results.json`.

* Fourteen findings.
  * **K-117 held every proof source while `seed coq --quickchick` compiled every one in QuickChick's Rocq 9.1.1 switch, so no authored source could take Rocq 9.3's syntax until that compile narrowed or QuickChick's switch moved.** Holding that compile to `Properties.v`'s `Require` closure left `PartitionContext.v`, `BoundaryCost.v`, `CyclicExecutive.v`, `EndpointIPC.v` and `RingContract.v` in the rule's set until Q38f's closing landing, and took out of that mode the nine sources outside the closure that depend on one of its members, which `seed coq`'s enumerative mode still compiles, at Rocq 9.3.0. Closed here: after Q38f's switch move the set holds no proof source but `EndpointIPC.v` and `RingContract.v`, and the three closure sources took the syntax. F-610.
  * **Q38i's retired-instruction procedure has no permitted site while guest runs are excluded, and Guest CI's wall times over the same sources vary by up to 71% between runs (F-612).** A cost claim about a rewrite that leaves every statement and transparent body as the base elaborated it, and Q38i's evaluation sites untouched, rests on that identity rather than on a figure. Standing. F-611.
  * **Guest CI's report step and Host CI's analysis, hook and report steps ran checked-out code under `!cancelled()` after the dispatch check refused a revision.** `5ec22789` runs each such step only when that check did not fail, and the checkout-guard test reads the condition in both workflows. Closed. F-637.
  * **Guest CI's model lane stated step limits summing to 365 minutes under a 360-minute job limit, so a run near them would be cancelled before its report and upload.** `e32755d8` restates the limits from the lane's measured durations with a margin for the report. Closed. F-638.
  * **The enumerative `seed coq` accepts a `--file` outside `proofs/` and fails at its first mutant, since its stage holds no copy of that file.** No current-state statement offers such a subject, and `--quickchick` refuses every subject outside `Properties.v`'s closure. Standing. F-639.
  * **The boot signature campaign's report step ran checked-out code under `!cancelled()` after its dispatch check refused a revision.** `42b1476f` makes each of its two checking jobs identify its check and runs the report step only when that check did not fail, and the checkout-guard test reads both jobs; the change to that workflow started its five-runner campaign once on push. Closed at `9c817113`. F-640.
  * **Rocq 9.3 checks an `Ltac` definition's hypothesis names when it reads the definition, so a body that names a hypothesis it does not bind, such as one `injection … as` introduces, is refused.** Each `Local Ltac` the rewrite adds binds the names it reads by its own intro patterns or takes them as parameters. Standing. F-641.
  * **The Owns let a lane rewrite `MemoryPlan.v` by regenerating the memory-plan export, while the Check held that export byte for byte, although the export records the source's MD5.** The Check excepts that `source_md5`. Closed. F-642.
  * **K-117's table does not read the dated Q19a review replay, `proofs/campaigns/q19a-render-cache.py`, which compiles `CopyRingService.v`'s prefix through `the_invariant_survives_every_interleaving` in a Rocq 9.2.0 switch it names at run time.** That prefix is a campaign anchor and stays as the base writes it. Standing. F-643.
  * **In `Keccak.v`'s `squeeze`, the constant-increment mutant of the `0` pattern, `if d - rate is 1`, compiles where the explicit match's mutant did not.** The population is unchanged; a later mutation run decides that mutant instead of counting it stillborn. Standing. F-644.
  * **In `MemoryPlan.v`'s `aggregate_demo_plan`, the constant-increment mutant of `slot_of`'s `0` pattern, `if r is 1`, compiles where the explicit match's mutant did not.** The population is unchanged at 679. Standing. F-645.
  * **Six forms meet a clause's letter that its target cannot hold in place: two `(_ : nat)` binders a named binder follows, which `&` would read as an application, and four repeated sequences reaching a goal a bullet or brace focused before they began, which no `Local Ltac` called where they start can reach.** The retained scope above names their owners. Standing. F-646.
  * **The rewrite lanes left twenty sites that met a clause by its letter for reasons the Owns does not give: bases that are projections, constants or applications, or-pattern first branches, and sequences whose bullet focuses the first goal their own tactic creates.** The read-only listing of the sources as of `5b4dafe0` found them; `q38h-rw9-20261001` wrote nineteen and `q38h-rw8-20261001` the twentieth, under the recorded scope decisions. Closed. F-647.
  * **The Fixpoint exception's "recurses on its scrutinee" admits a narrower and a broader reading.** The batch reads it as leaving only a match whose scrutinee is the enclosing Fixpoint's decreasing argument or what a recursive call receives as that argument. A broader reading, such as group 5's review's "any recursion on a part of the scrutinee", would return to `match` 28 matches inside a Fixpoint that the batch rewrote. Standing, the batch's reading stated. F-648.
* **Dispositions.** F-583 closes here: every literal, literal lemma and `vm_reflexivity` definition Q38i wrote is byte-identical to the base's, each lemma keeping its unfolded form. F-610's disposition is restated for the landed state, and F-646 to F-648 take theirs above.

Calibration: original estimate 15 h, range 10–20, class I; re-priced 19 h, range 13–25, for GitHub-only checks. Actual 16.4 h, agent-parallel. Contract restatement, parent records, integrating orchestration and hosted validation are outside it.

Landed: Tier A. Its Guest CI input and step and its `fanout` option are new normative claims. The integrator's read covers the whole diff against the cell: the narrowed compile, K-117's row and the `test_instruments` case; the dispatch check, the reading step, the report and `fanout`'s option, with their tests and restated contracts; the guard and limit repairs; every rewrite against its clause and the rulings above; each unwritten rewrite and left-whole source against its reason and the final grep; the host readings and mutant populations against the base; each review's findings with its repair's dispositions; and each covering run's comparison and digests against its log. No checker rule was added. K-12, K-82, K-96 and K-117 hold the entry's links, its finding count, its calibration row and the instruments' reach, and none holds its readings.

<a id="q38i-make-the-proofs-cheaper-to-compile-and-recheck-without-moving-a-statement"></a>

#### Q38i · Make the proofs cheaper to compile and recheck without moving a statement

**Archived estimate** · Q · 5.3 h actual · agent-parallel

Shared evaluated literals, single-evaluation VM casts and two tactic-context clears reduce checking cost. Against base `59cc31c3`, candidate `c559db3c` cut whole-corpus retired instructions 28.56% for compilation and 39.04% for kernel recheck. Every kernel summary was byte-identical; elaborated comparison names only the 14 added literals and their lemmas. No existing statement, transparent body, opacity or assumption moved.

The lane's proof gate passed without reuse, with every constant closed under the global context and no undeclared axiom. Live readers/campaign selections retained outputs; selected checker mutants passed. Source inputs match integrated sources apart from comments, with the settled revision rechecked by Guest CI.

Cast/literal clauses were narrowed where benefit was unmeasured, below noise, or regressive; dispositions are counted below. Literal lemmas must unfold before casting. Dated records stay unchanged. Small-module single-run instruction/peak variation cannot establish narrow thresholds; Q38j owns repeated peak sizing and Q38h preserves accepted evaluation forms.

* Ten findings.
  * **The cast clause and the Check's compile fall of more than 0.1% cannot both hold for ArithmeticComposition.v, CredentialHandles.v, InferenceAdmission.v and TwoSourceExtractor.v.** Their 16 such proofs evaluate goals too small for a fall beyond single-run noise. The cast also raised ArithmeticComposition.v's recheck by 2.78% and 2.80% in two single runs, past the 1% bound. The four modules keep their scripts. F-578.
  * **Q38i left three MlDsa.v proofs unchanged.** At `59cc31c3`, two retained copies and the September 26 mutation benchmark bound the source digest. The cast clause exempted these proofs because no command could regenerate those dated records. F-579.
  * **Three proofs whose goals unfold to equalities keep their scripts.** These are `Disciplined demo`, `Disciplined demo_pr` and `Admissible demo`; the cast reads a goal's equality syntactically. F-580.
  * **HmacDrbg.v's `pr_true_run` and `first_draw` keep no literal.** With literals, the module's recheck counted 2,042.8e9 retired instructions against 2,019.9e9, but its one-run peak was 8,125,480 KB against 9,312,124 KB. Open: Q38j weighs the peak. F-581.
  * **Values that two Examples evaluate inside a `forallb` over a family keep no literal.** These are PqArith.v's ML-DSA-ring transforms of both probes, and StorageBridge.v's decode and walk of the medium flipped at offsets 272 and 144. Three round-trip Examples over the probes are not rewritten through the lemmas. Their benefit is unmeasured, beside the two modules' recheck falls of 20.44% and 28.77%. F-582.
  * **A literal lemma closed by a cast of `eq_refl` of its folded constant cost the recheck 2.5 and 6.2 times what unfolding it first costs.** Open: Q38h keeps the unfolded form. F-583.
  * **The 0.1% and 1% thresholds are decidable for modules under about 10e9 instructions only by repeated interleaved runs.** Single-run figures of unchanged small modules moved by up to 0.75% in compile and 0.62% in recheck between two sets. Open: Q38h and Q38j. F-584.
  * **A rerun of the dated ML-KEM mutation campaign's definitions-only compile would evaluate the seven literals under every mutant.** PqArith's proof oracle would then kill through the literal lemmas, although all 17 recorded selections name the same mutants. The campaign stays as recorded. F-585.
  * **The dated q19a render-cache campaign's review prefix of CopyRingService.v now carries the module's tactic and the cast.** Both of its anchors still resolve, and the campaign stays as recorded. F-586.
  * **`wait4` peaks of small `rocqchk` processes are unstable.** They read 129 to 131 MiB in two sets and 46 MiB in a third for the same modules. Sha256.v's rose from 1,458,428 KB to 1,626,180 KB at equal instructions. Open: Q38j repeats peaks before sizing workers. F-587.

Calibration: original estimate 10 h, range 7–13, class I; actual 5.3 h, agent-parallel, excluding the overnight suspension and hosted validation.

Landed: Tier A. The integrator's read covers the whole diff against the cell: every rewritten proof against the clause's shape, the literals and their lemmas, the clears, the reading comparison, the gate run, the reader invariants and the figures. It also covers the review's findings with their corrections, and the integration's prose repair. The narrowings this note names leave the cast and literal clauses partly met. Each is a finding with its disposition, and nothing here claims the cell's unnarrowed Owns. No statement, body, opacity or assumption moved.

<a id="q38j-schedule-the-proof-gate-by-dependency-and-size-its-kernel-workers-from-measured-peaks"></a>

#### Q38j · Schedule the proof gate by dependency and size its kernel workers from measured peaks

**Archived estimate** · Q · 0.8 h actual · agent-parallel

The proof gate schedules compile/audit work when dependencies finish, prioritizing the longest dependent chain. Unreadable dependencies retain the wave schedule; failed dependencies block consumers and remove stale objects. Each run logs its spans replayed under the prior schedule. The 10 GiB kernel budget rests on repeated runner peaks; a 16 GB runner admits one kernel/four compile workers. F-581's proposed literals buy no second kernel worker.

At `28c26ec8`, Host CI 36882333097 passed on Windows/Ubuntu and Guest CI 36883131989 passed both lanes. Compile/audit took 174.42 s against its own wave replay of 308.58 s. Cold/fresh Guest CI 36884798806 at `cb5a386e` passed both lanes and took 170.21 s against 303.29 s. Both peaks stayed under budget. The landed receipt and prior passing `8ef1da0b` receipt agree on inventories, dependencies, witnesses and empty declared assumptions. Focused tests/type checks passed.

Cross-dispatch wall times do not qualify scheduling benefit; the replay has the two biases recorded below. F-584/F-587 close through per-run replay and repeated peaks. The implementation change invalidates older reuse.

* Five findings.
  * **Three full rechecks of the same 57 sources on Guest CI's proofs runner, runs 36812890026, 36814984495 and 36819172207 at `1045acb9`, `2728d4a6` and `ae25ee8f`, took 152.67 to 246.83 s to compile and audit, 725.79 to 1,242.86 s to recheck and 1,032 to 1,745 s of user time.** A wall-time comparison between dispatches cannot decide a schedule change of about a tenth of a phase, so the Check holds each run to its own replay. Standing. F-612.
  * **On that runner the kernel checks every module in one worker, whose GNU time peak read 10,029,668, 10,030,124 and 10,029,820 KiB in those runs, 4.3% under the 10 GiB budget.** A uniform budget at or above that peak admits one worker on 16 GB, and only a per-component budget, which no item owns, could run two. Standing. F-613.
  * **A model weighting each module by Q38i's compile retired instructions puts a dependency schedule's compile phase 11.3% below the wave schedule's at the runner's 4 compile workers, and 22.1% below at the profiling guest's 12.** The compile and audit phase is 16 to 17% of a full recheck's wall time on the runner. Standing. F-614.
  * **The comparison of each run's compile and audit phase with the wave schedule replayed over its own spans leans both ways.** The phase carries the source analysis the replay leaves out, under a second, which disfavours the dependency schedule, while each span is measured with the workers more fully occupied than at a wave's end, which lengthens the replay and favours it. Standing, both leanings stated in `wave_makespan`'s docstring. F-635.
  * **With the priority this item ships, the longest chain of dependents first, the same model puts the dependency schedule at the 923.3e9 longest weighted chain, 28.9% below the wave schedule at 4 compile workers and 24.1% below at 12.** F-614's figures are a wave-then-name priority's. Standing. F-636.

Calibration: original estimate 5 h, range 3.5–6.5, class I; actual 0.8 h, agent-parallel. Contract restatement and hosted validation are outside it.

Landed: Tier A. The integrator's read covers the whole diff against the cell: the schedule and its fallback to waves, the timing lines and the replay, env.py's peaks, margin, worker counts and F-581's arithmetic, the restated statements, the tests, the review's findings with the repair's dispositions, and the two Guest CI runs and the receipt comparison. The schedule holds the wave schedule's verdicts and receipt fields with a shorter compile phase in both runs, and the budget holds every recorded peak.

<a id="q38k-refuse-coinductive-definitions-while-the-locked-kernel-lacks-the-cofixpoint-guard-fixes"></a>

#### Q38k · Refuse coinductive definitions while the locked kernel lacks the cofixpoint guard fixes

**Archived estimate** · Q · 2.2 h actual · agent-parallel

The gate refuses authored coinductive forms and notation declarations that could hide them before compilation while Rocq 9.3.0 lacks #22386/#22389 fixes. The same lexer protects machine-bound tacticals, and `proof-reading` repeats all source refusals. The [lock guide](../../tools/opam/README.md) owns retirement/residue through dependency sources, definitions, notations, tactics/hints and dependency-declared tokens.

Native guarded probes established refused spellings; no inconsistency reproducer was compiled. Live sources/campaign templates trigger no refusal. At integrated `82bf994d`, focused tests, type checks and derived-fact checks passed. Of 40 reader mutants, 38 were killed; two survivors had no distinguishing text in the bounded exhaustive differential. These results remove neither dependency-token residue nor the upstream defects. F-566 still requires a register-owned kernel-inconsistency response.

* Six findings.
  * **No requirements-register entry owns the response to a known inconsistency of the locked prover.** The audit's lexical refusals covering #22287, #22387 and #22510, and this item's for #22386 and #22389, stand on the lock guide's prose and the audit's code. R-05-018a's acceptance rests on the compile, the R-05-163 audit and `rocqchk`, which R-05-016a records as sharing the kernel's defects. Open: a register act at R-05-016a and R-05-018a rerunning the review gate. F-566.
  * **The first head passed a cofixpoint word joined to a token the source declares.** The locked compiler compiles `#_cofix`, `²cofix`, `٣cofix`, `₀cofix`, `#a1cofix`, `#a'cofix` and Ltac2's `Std.cofix_²sevens` to guarded cofixpoints, and Python's word boundaries read each as one identifier. Closed here by the ASCII word reading and the refusal of hiding declarations. F-573.
  * **The first head's numeral reading was held by no case.** 13 of the review's 14 mutants survived, and the reading missed `#00x1p5cofix` once a notation declares `#0`. Closed here by 15 probe-backed numeral cases and a decimal reading that stops before `0x`. F-574.
  * **A word joined to a token a dependency declares stays outside the reading.** After Stdlib's `+c`, the locked compiler reads `+c1cofix` as `+c`, `1` and `cofix`. The locked libraries declare 21 such tokens. The lock guide states it as the refusal's residue. F-575.
  * **The machine-bound tactical refusal passed `do 1timeout 5 (exact I)`, and `#_timeout 5 (exact I)` once a notation declares `#_`.** The locked compiler compiles both silently, so F-505's whole-identifier reading missed where the lexer ends a token. Closed at integration by `e554c96e`. F-576.
  * **`run.py proof-reading` repeated only the abstraction and pinned-setting refusals before compiling.** It would compile a copy holding an unreadable token, a coinductive form or a hiding token, or a loaded file, plugin or Ltac2 external. Closed at integration by `82bf994d`. F-577.

Calibration: original estimate 3 h, range 2–4, class I; actual 2.2 h, agent-parallel, excluding the overnight suspension and hosted validation.

Landed: Tier A. The integrator's read covers the whole diff against the cell: the refusal and its call site, the lexer model and the hiding-declaration reading, the tests and their cases, the lock guide's restated sentences, the review's findings with the repair's dispositions, and the integration's two repairs. The refusal holds every coinductive form an authored source writes or lets a declared token hide, the host tests hold each spelling the locked compiler was probed to accept, and the lock guide holds the residue and the retirement condition.

<a id="q38l-build-and-check-the-quickchick-switch-on-github-hosted-runners"></a>

#### Q38l · Build and check the QuickChick switch on GitHub-hosted runners

**Archived estimate** · Q · 4.8 h actual · agent-parallel

The [instrument switch route](../../tools/ci/README.md#instrument-switch-route) builds, checks, exports and re-imports QuickChick on hosted runners, with validated inputs and retained receipts. It builds no CertiRocq input and performs no local QuickChick build/check.

Control [36900954975](https://github.com/symbiogenesis/FreeHold/actions/runs/36900954975) passed at `5b4dafe0`: the then-locked Rocq 9.1.1 import passed all property sets, and a second runner reproduced package closure and byte-identical export. Seed jobs were skipped without a comparison base. `instrument-ci read` accepted unchanged route inputs as closing evidence.

Six plan-refusal runs started no later job: 36900981681 (short revision), 36900989559 (unreachable revision), 36900996043 (base equals revision), 36901002784 (non-ancestor base), 36901010152 (sample 21) and 36901017248 (missing recipe). Host tests held ref/build-choice refusals. Focused tests, type checks and derived-fact checks passed; K-75 killed all selected mutants. At `5b4dafe0`, Host CI 36899986247 passed on Windows/Ubuntu and Guest CI 36900715918 passed both lanes.

Recipe build, seed jobs, population listing and mutant join remained unexercised at this landing until Q38f. The sampler missed sub-minute peaks; F-706 routes repair to Q38f. Cross-host durations do not establish a performance comparison.

* **Retained.** [`out/instrument-ci/36900954975/artifacts/instrument-join-5b4dafe0404367b55f5d8a4968d8b35cf03acf4d/report.json`](retained-evidence/out/instrument-ci/36900954975/artifacts/instrument-join-5b4dafe0404367b55f5d8a4968d8b35cf03acf4d/report.json), SHA-256 `cf8d3f730ca665fafa9eccfc7082b452e3eea3f118e066b44f07799735d8de9b`. No step failed, so no failing step's log is retained.

* Fourteen findings.
  * **Q38f's conditional commits restate two inputs of this route, a comment in tools/vos/env.py and the header of tools/quickchick/Properties.v, which Q38f's closing landing may not touch beyond its lock, gallina.py, quickchick.py and provision.py.** Open: Q38f rewords both to hold before and after its switch moves and lands them with its unconditional commits. F-600.
  * **Seed's journal records no mutant's operator, so the join reads each one from the seed job's `seed list` listing of the same sample at the same revision.** The Owns names the listing. F-615.
  * **`run.py provision --apply` imports the QuickChick snapshot wherever its switch is missing, the local guest among them, where this route's Start builds and checks no QuickChick switch, and provision.py lies outside this item's Owns.** The tool guide, the route's contract and the lock guide state the import's exclusion from the local guest as the user's ruling. Open: Q38f, which restates `provision`'s QuickChick recipe. F-616.
  * **K-75 reads a job's interpreter only where the job installs one, so a job that installs none lies outside its sites.** Its registry row states the residue. F-617.
  * **The plan refuses more than the Owns first listed: a sample written with a sign or a leading zero, a recipe or `INSTALL` not declared as a non-empty literal, a base that is not a full commit, and a checkout other than the dispatching commit.** The Owns' plan clause names each. F-618.
  * **The import job's comparison and the seed jobs' population listing are steps the Owns did not name, each under an unmeasured 300 s limit, which the seed step's 10,500 s subtracts.** The Owns' limit clause names both. F-619.
  * **The reader refuses as closing evidence more than the Owns first listed: a run not completed or not passed, a build artifact with no export, a closing parent that is not the closing commit's first parent, and a route input that only the closing commit's own tree reaches.** The Owns' reader clause names each. F-620.
  * **GitHub may answer a dispatch whose `build` lies outside the input's choice before the plan runs.** The plan's build refusal is held by its host test, as its ref refusal is. F-621.
  * **The build job exports its switch with a plain `opam switch export`, so whether a `RECIPE` switch's export keeps the pins the import job compares is undecided.** Open: Q38f's first `recipe` dispatch decides it, and an export that loses them moves to `--freeze` under this route's contract. F-622.
  * **The Check's control precondition named gallina.py's later edits as the oracle's candidate switches and its opam environment alone, while `34c6595c` changed the closure readers `seed coq --quickchick` compiles through and Q38g moves the oracle's own switch.** Neither changes what the control runs, since `closure` reads the directory `quickchick properties` stages as `harness/`, and the Check names both. F-631.
  * **The route's import comparison ran under `!cancelled()` without its side guard as a conjunct, which F-637's rule, landed beside it, refuses.** The comparison carries the guard, and staging alone runs after a refused guard, reading the job's private root and no file of the side's checkout. `test_fanout_ci`'s refused-dispatch reading holds the route. F-632.
  * **The route also records a step undecided for its log's no-space report or gallina's per-file timeout, bounds each staged file and each artifact, refuses a non-regular file, records a job failed outside its wrapped steps, passes over an earlier attempt's artifact and refuses a receipt that disagrees with the plan, none of which the Owns named.** The Owns names each. F-633.
  * **The join's report and summary and the reader give a step's peak as the sampler's figure, which reads 0 KB for a step that ends before the sampler's first minute.** The control's `quickchick properties` read 0 there and 543,612 KB by GNU time, while the Owns makes that step's recorded peak the basis for raising seed's `--jobs`. Open: Q38f, which routes it, repairs the report under this route's contract before its first comparison dispatch. F-706.
  * **The plan accepts a `base_revision` dispatch whose side's seed.py binds no subject it can read.** That side's seed job builds its switch before its population listing refuses for want of a subject, so the run decides no verdict and costs only runner time. F-707.

Calibration: original estimate 9.5 h, range 7–12, class I; actual 4.8 h, agent-parallel. Shared integration is counted in Q38g; integrating orchestration, runner time and hosted validation are outside it.

Landed: Tier A. The route's contract is a new normative claim. The integrator's read covers the whole diff against the cell: the workflow and its guards, the plan, staging and join module, `bootstrap_instrument.py`, `instrument-ci` and their tests, K-75's sites and mutants, the route's contract and the restated guides and rows, both reviews' findings with their repairs' dispositions, the merges' resolutions, and every artifact of the seven runs against the receipts and `report.json`.

<a id="q39-i-qualify-the-locked-compiler-pair-and-target-consumers"></a>

### Q39-i · Qualify the locked compiler pair and target consumers

**Archived estimate** · Q · 5.5 h retained estimate, actual n/a · agent-parallel

On private compiler revision `916797e3`, two independently imported Rocq 9.3.0 and OCaml 4.14.4 switches produced sealed builds. Each complete kernel audit covered 215 roots with the same 171 classified axioms, including 62 admits, and no unsafe summary entries or `ec_public_first_order`. The frozen readings agree and 334 extracted files match across the builds and baseline. Both compiler provenance reads passed. [Sealed qualification](contained-compiler-port-decisions.md#qualification-and-reuse-verdict) · [Retained qualification](retained-evidence/q39/validator-repair-qualification-20261203/manifest.json), SHA256 `11c6b271505f330f6ab3576c557edc8acacf8e8ed222c32b1a9c259f9ef016e9`.

The consumer handoff at `4cf8b837` passed the typed and untyped 270-argument control, the paired generated campaigns and their perturbations, purecap IPC, dual-checkout HELLO, and all 16 focused suites. Firmware restaging supplied the qualified identity and preserved all six signed images. Private commit `63819df` removes the extra axiom from `common/Events.v` and restores the stack-argument printer. Direct inspection of the qualified revision and both whole-environment audits confirm F-522's absence check. The printer inspection and replay close F-523. Q39-ii owns Host CI and cold Guest CI. The user retains F-521's private copy decision. [Consumer checks and image restaging](contained-compiler-port-decisions.md#consumer-qualification-and-restaging-verdict) · [Retained consumer report](retained-evidence/q39/consumer-qualification-20261203/manifest.json), SHA256 `40bb52c296d7b3f896d8f97680219fbac6c9ba5a0e2f93718596d28b2cc9c688`.

The original 19 h allowance (11–27 h) predates the bounded port and audit replans. The subsequent 3–10 h range allocates 2.5–8.5 h to the local qualification and consumer work and 0.5–1.5 h to shared closure and hosted review. The complete qualification and integration intervals are unavailable.

Landed: Tier A.

<a id="q40-re-derive-the-fiat-crypto-field-headers-with-the-generator-checked-by-the-locked-kernel"></a>

### Q40 · Re-derive the Fiat-Crypto field headers with the generator checked by the locked kernel

**Archived estimate** · Q · 5.5 h retained estimate, actual n/a · agent-parallel

The [emission record](fiat-crypto-emission.md) binds the upstream pin, nested archives/licences, cold generator build under the locked kernel and reproducible field headers. Option A succeeded. Raw arithmetic bytes match the prior emission; only provenance wrappers move. No arithmetic byte was manually edited.

The Rocq 9.3.0/OCaml 5.4.1 build passed, switch exports were unchanged, repeated emissions/checks matched, and a second lane reproduced all header bytes from the same generator digest. That lane supplies no independent generator rebuild. The independent integer campaign passed all checks. Focused tests, type checks and selected K-88/K-81 live mutants passed, including refusal/repair paths. Final hosted handoff/retirement belong to fanout; pending Guest CI supplies no passing evidence.

Calibration: original estimate 5.5 h, range 3–8; retained planning weight, actual n/a. Complete session intervals are missing and cannot be reconstructed from build duration; calibration excludes estimate and actual. No product or repair remains identified. The shared closing allowance is counted once in Q39 and does not reconstruct Q40 actuals.

Landed: Tier A. The integrator read the driver and refusal tests against the
locked environment, source and output receipts; executed the independent lane's
real generator comparison; and read the incorporation, licensing and historical
pin scopes. The worker independently reviewed the shared license record and its
historical-manifest wording was corrected. Kernel-checked generator proofs do
not establish a proof of printed C, target refinement, timing or curve security.

<a id="q41-specify-the-environmental-fault-sensors-and-plan-their-characterization"></a>

### Q41 · Specify the environmental fault sensors and plan their characterization

**Archived estimate** · Q · 14 h retained estimate, actual n/a · agent-parallel

[The environmental sensor contract](../hardware/environmental-fault-sensors.md) specifies supply-window, clock, replica/canary timing and direct optical families, a total instance map, immutable field ownership and one fail-stop boundary. Q41a owns implementation; Q41b owns process characterization. The contract adds no ISA/model state and preserves protected-model limits.

Campaigns require genuine negative controls, disabling/self-fault cases, refutation records and false-trip exposure. The source/licence reading binds OpenTitan `ae79548c0fb30c708ec3f870d4b462611ed87b4f` and Apache-2.0 headers; no source/physical result is incorporated. Process qualification remains open.

Focused document/whitespace checks passed at handoff `c9b043f638eb51204130a60495ed4dda5bfbd521`.

  * Finding: **The pinned OpenTitan structure supplies no FreeHold physical detector or immutable fail-stop qualification.** AST's secondary partition ties detector pairs inactive; software-selected sensor/alert policy does not establish this contract's boundary. Standing: source reuse is structural only, with actual cells and fail-stop implementation at Q41a and process-specific measurement at Q41b. F-784.

Calibration: original estimate 14 h, range 8–20; retained estimate, actual n/a · agent-parallel. Discovery and complete author/review intervals are missing; the partial interval is not a full actual and is excluded from measured calibration.

Landed: Tier A. The integrator read the entire contract, source-family and coverage limits, inventory/field ownership, fail-stop and no-architectural-state clauses, campaign controls and both implementation predicates. The process qualification remains open; the settled hosted handoff is recorded by fanout.

<a id="q42-author-the-backup-and-device-migration-contract"></a>

### Q42 · Author the backup and device-migration contract

**Archived estimate** · Q · 12 h retained estimate, actual n/a · agent-parallel

[The backup and migration contract](contracts/backup-migration.md) maps all requirement criteria to acceptance cases. Export reaches only recursively rollbackable DataOnly state; Fresh regions, keys and credential/sealed authority remain excluded. Restore authenticates/plans the whole object before writes, stages beside old state and publishes atomically. Fresh initialization/counters prevent authority revival.

Migration binds mutual appraisal, channel credentials, receiver roots and source confirmation under explicit relay/compromise premises. It permits no persistent migration object or recovery display and retains surrendered-freshness residue. Q42a/Q42b/Q42c own realization/proof. Inventories record absent wire descriptors and owed crown-jewel members. No codec, implementation or mechanized migration theorem is claimed. Focused document/whitespace checks passed; no register/specification pair changed.

Calibration: original estimate 12 h, range 8–16; retained estimate, actual n/a · agent-parallel. Discovery and complete author/review intervals are missing; the partial interval is not a full actual and is excluded from measured calibration.

Landed: Tier A. The integrator read the whole contract against its requirement criteria, particularly export authority, consent-record freshness, authentication/schema zero-write outcomes, crash publication, trusted holder operations, mutual session binding and all three implementation predicates. Focused document and authored whitespace checks passed at handoff `3143a2c620fff3e60065ec95e0f9ca5138d35cf4`, based on `b238c3c5f8c216efa85ec0f413868e810a6aeeb8`; the settled hosted handoff is recorded by fanout. No backup implementation or physical/proof gate result is claimed by this contract landing.

<a id="q43-i-qualify-complete-tier-compiler-reuse-by-default"></a>

### Q43-i · Qualify complete-tier compiler reuse by default

**Archived estimate** · Q · 0.7 h retained estimate, actual n/a · agent-parallel

Two default `status` calls reported complete reuse and created no output directories. The default-index `build` used the sealed Q39-i basis and reported zero seconds of execution for compilation, queries, kernel checking and classification. The original timings and basis digest survived, and the prior compiler and receipts remained byte-identical. Focused controller and private validator controls exercised stale, poisoned or overlapping evidence, explicit cold bypass and interrupted-audit refusal. The complete hit and controls are bound to the [reuse contract and evidence](contracts/contained-compiler-reuse.md#complete-tier-default-reuse-checkpoint). Q43-ii owns the hosted verdicts.

The original 5.5 h allowance (3–8 h) predates the integrated reuse implementation. The subsequent 1–2 h range allocates 0.4–1 h to warm qualification and 0.6–1 h to closeout review. Complete authoring and verification intervals are unavailable.

Landed: Tier A.

<a id="q46a-key-dictionary-placement-by-canonical-instruction-words"></a>

### Q46a · Key dictionary placement by canonical instruction words

**Archived estimate** · Q · 2 h retained estimate, actual n/a · agent-parallel

[asm.py](../../tools/vos/asm.py) and [compose.py](../../tools/vos/compose.py) implement [the dictionary-word repair contract](contracts/dictionary-word-repair.md): every assembler instruction site carries its exact canonical 32-bit unsigned word identity, dictionary placement keys strictly on canonical word equality rather than mnemonics, malformed or ambiguous dictionaries refuse before placement, and the default empty dictionary preserves canonical ELF output unchanged.

Verified at `d60d7cd5`: `typecheck`, `test --only asm` (`11/11`), and `13/13` non-corpus cases in [test_compose.py](../../tools/tests/test_compose.py) passed. The pre-existing `corpus-images-have-not-moved` check fails solely on `block-authority`'s `source_sha256` comment drift from commit `e3ecc019` (`# Input`), while `image_sha256` (`bda0f67559eb3f0a656e2d60cd2ca34a346d072825c9950791b3b24bda86b64a`, `54416` bytes) matches [corpus-image-baseline.json](../../tools/corpus-image-baseline.json) byte for byte. Limits: dictionary placement metadata does not implement encoded bundles or a Sail/RTL decoder, and Host CI remains a user-managed pending check.

Calibration: original estimate 2 h, range 1–3; retained estimate, actual n/a · agent-parallel. Implementation occurred across an earlier session whose full wall-clock timing is unavailable.

Landed: Tier A. Completion rests on reading the assembler/composer implementation against the contract alongside `typecheck` and focused host controls.

<a id="q45-i-separate-the-quickchick-candidate-recipe-from-the-qualified-lock"></a>

### Q45-i · Separate the QuickChick candidate recipe from the qualified lock

**Archived estimate** · Q · 2 h retained estimate, actual n/a · agent-parallel

The qualified QuickChick lock and the candidate recipe select separate immutable QuickChick and simple-io sources. Candidate Dune and intrinsics selections live with the recipe. The dependency refresh ledger records the reviewed metadata and license identities. Its isolated Dune 3.25.0 trials at `1fee373b` strictly compile and check `ProofSupport.v` with zero axioms and report Sail 0.20.3 from the candidate Sail switch. [Refresh contract](../../tools/opam/README.md#rocq-dependency-refresh) · [Candidate ledger](evidence/rocq-dependency-refresh-20261127.json), SHA-256 `6d7657449fc78b8cf298d8c498e4576a87d84951cc28659a24d6444cf8881410`.

At `5387afb9`, the focused Gallina, seed, seeded and provisioning host suites passed. The source controls accept the qualified and recipe pins in their own modes and refuse crossed sources before staging. Three guest-only cases were skipped. Q45-ii retains native consumer checks, the hosted verdicts and adoption of actual qualified exports.

The original 2–6 h range assigns 1–3 h each to candidate source separation and controls, and to native qualification and adoption. Complete authoring and verification intervals are unavailable.

Landed: Tier A.

<a id="q46b-i-qualify-the-executive-clock-horizon-on-the-scalar-target"></a>

### Q46b-i · Qualify the executive clock horizon on the scalar target

**Archived estimate** · Q · 1.5 h retained estimate, actual n/a · agent-parallel

The [clock repair](contracts/executive-clock-repair.md) preserves releases at zero and `UINT64_MAX` and refuses unrepresentable release or deadline arithmetic without changing caller outputs. On base `fdec3157`, the sealed Q39 compiler and source-bound Sail simulator passed the standalone and signed two-slot purecap replays. All four compiled C mutants, fourteen kernel controls and two composed clock controls reached their expected outcomes. Epoch overflow returned HTIF 22 before any `mtimecmp` write or partition entry. The report binds the inputs and preserves the replay driver's hosted-acceptance refusal. Both offline `test --only kernel_clock_target` controls passed. Q46b-ii owns the hosted verdicts. [Qualified clock replay](retained-evidence/q46b-qualified-target-20261204/manifest.json), SHA256 `5cce11cddbe869b6b693d0e2b07115446e3b41917c26f7f7da7b0bafb41d3984`.

Calibration. The prior Q46b range of 1–3 h assigns 1–2 h to the arithmetic repair and qualified scalar replay and 0–1 h to the hosted evidence review. The earlier implementation and replay authoring intervals are unavailable.

Landed: Tier A.

<a id="q46c-bind-apex-transport-to-executable-observations"></a>

### Q46c · Bind apex transport to executable observations

**Archived estimate** · Q · 4 h retained estimate, actual n/a · agent-parallel

[ApexTheorem.v](../../proofs/ApexTheorem.v) and [SeamWitnesses.v](../../proofs/SeamWitnesses.v) implement [the apex semantic-binding repair contract](contracts/apex-semantic-binding-repair.md): generic semantic transport carries fixed input, adversary-context, assumption-ledger, and three-channel observation mappings proving `T source` and transport imply `T target`, supports adjacent transport composition, makes `composition_meta_lemma` require both transport and source theorem, retains positive source/target witnesses and closed `witness_<Record>` inhabitants, and refutes omitted timing and all-True leaking targets while leaving the frozen `T`, `Ax`, `admissible`, and `observation_equal_modulo_D` definitions unchanged.

Verified at `d60d7cd5` in WSL: strict Rocq 9.3.0 compilation, `Print Assumptions` (`104/104` closed symbols in `ApexTheorem.v`, `49/49` in `SeamWitnesses.v`, `0` axioms), and `rocqchk -silent -o` (`Axioms: <none>`) passed; elaborated reading comparison (`Set Printing All` + `Set Printing Universes`) of `T`, `Ax`, `admissible`, and `observation_equal_modulo_D` against `7cb17eab~1` matched byte-for-byte (SHA-256 `975b8f79bc3eb53e537952f50f441c89076b5500898105a545d6b0cf760b0b45`); host `blast`, `apex` (`15/15`), `proofreading` (`16` ok, `1` Windows-skipped), `blastradius` (`14/14`), `prooflex` (`3/3`), and `witness` (`13/13`) passed. Limits: generic transport does not instantiate the concrete hardware fields under R-18-031; Host CI and cold Guest CI remain user-managed pending checks.

Calibration: original estimate 4 h, range 2–6; retained estimate, actual n/a · agent-parallel. Authoring and initial transport checks occurred across earlier sessions with unavailable wall-clock totals.

Landed: Tier A. Completion rests on inspecting the elaborated apex semantics comparison, transport theorems, refuting witnesses, and local assumption/kernel-check outputs.

<a id="q48a-share-the-rtl-block-pio-payload-registers"></a>

### Q48a · Share the RTL block PIO payload registers

**Archived estimate** · Q · 3 h retained estimate, actual n/a · agent-parallel

`b2937a49` shares payload registers between idle staging and the in-flight write. At `0b436aed`, pinned Verilator 5.054 passed 255 standalone assertions and agreed with baseline `af690557` on all block MMIO and backend outputs at 356 settled samples, including the reset/tear tie. Clocked payload storage fell from 1,024 to 512 bits at 64-byte blocks and from 2,048 to 1,024 bits at 128-byte blocks. R1c-ii owns integrated device validation. [Pinned device comparison](retained-evidence/q48a-pinned-verilator-20261130/manifest.json), SHA256 `51b33dd2f59f9050962a15870c3a6814f2208143304c88c514df3327bd6d48f7`.

Original range 2–4 h. Complete authoring and integration intervals are unavailable.

Landed: Tier A.

### Q48b · Move elastic pool trace history into the host fixture

**Archived estimate** · Q · 2 h retained estimate, actual n/a · agent-parallel

`739757f7` moved lifecycle capture into the host fixture and preserved the production capacity-event path. Native ARM64 C17 pool state fell from 20,800 to 8,504 bytes and the production object has no capture symbol. The focused differential, overflow and retirement cases passed, including eight compiled controls. Q34c-ii-b owns the target pool and holder barrier.

Original range 1–3 h. Complete authoring and integration intervals are unavailable.

Landed: Tier A.

### Q48c · Tighten typed-tree scratch lifetimes

**Archived estimate** · Q · 5 h retained estimate, actual n/a · agent-parallel

`1062e2a6` shares pending child scratch and removes an unused compaction level. Matched development purecap assembly reduced batch stack displacement from 123,040 to 53,536 bytes and compaction from 43,328 to 42,336 bytes without a separate storage reservation. Eight focused cases passed, covering exact emitted nodes and roots, simultaneous maximum depth, fanout and batch, and two-volume crash recovery. M5.3d-ii owns installed purecap recovery and refinement.

Original range 3–7 h. Complete authoring and integration intervals are unavailable.

Landed: Tier A.

### Q48d · Reuse fixed-composition byte views and placements

**Archived estimate** · Q · 4 h retained estimate, actual n/a · agent-parallel

`882d9280` shares immutable load bytes within each input snapshot and stages the independently validated final ELF once. A matched 262,832-byte fixture retained identical output and report and halved whole-file bytes read and written. Eighteen focused composition cases passed. The fixed-package replay at `ffc8c28d` reproduced four ELF files byte for byte, both successful Sail observation sets and the omission and substitution refusals. M7.1a-ii owns the authenticated production roster recipe. [Fixed-layout Sail replay](retained-evidence/q48-fixed-replay-20261130/manifest.json), SHA256 `082e5490fecdb9672a375c9e7652b2fcecd96cbd129f637fd3af854f26f5823c`.

Original range 2–6 h. Complete authoring and integration intervals are unavailable.

Landed: Tier A.

<a id="q48e-i-check-intermediate-proof-workers-with-their-transitive-imports"></a>

### Q48e-i · Check intermediate proof workers with their transitive imports

**Archived estimate** · Q · 2 h retained estimate, actual n/a · agent-parallel

`fad15d0b` scopes each intermediate worker to its targets and their checked transitive imports. The final worker loads the complete roster, and serial recovery and receipt identity checks remain in the [proof runner](../../tools/vos/cli/proofs.py). On the candidate's 81-module graph, a matched nine-invocation schedule reduced the sum of local roots from 425 at `27ddcb2e` to 192. The final invocation still loaded all 81 roots.

The recorded WSL candidate runs passed 23 proof-cache and 30 proof-audit cases with `--slow`. At base `db4b33f3`, the host rerun passed 18 proof-cache and 29 proof-audit cases, including diamond and independent roots, warm reuse, incomplete coverage and peer failure controls. Six guest or toolchain cases were skipped on the host. Q48e-ii retains matched full-roster receipts, elapsed time, resident memory and the hosted proof verdict. [Proof performance contract](../../tools/performance.md#parallel-kernel-execution)

The original 2–6 h range allocates 1–3 h each to the scoped runner and its controls, and the hosted comparison and verdict review. Complete authoring and verification intervals are unavailable.

Landed: Tier A.

### Q48f · Stream full-fidelity RTL trace comparison

**Archived estimate** · Q · 4 h retained estimate, actual n/a · agent-parallel

`af690557` streams both inputs through the version-2 comparator and retains the first difference and requested context. Storage is bounded by the longest input lines and requested context. Thirty focused cases passed, including parity with the list comparator, malformed suffixes after divergence and replay of version-1 evidence. R2 owns the live writer and actual-fetch corpus comparison.

Original range 2–6 h. Complete authoring and integration intervals are unavailable.

Landed: Tier A.

<a id="q48g-i-compare-three-term-readers-on-the-native-recursive-export"></a>

### Q48g-i · Compare three term readers on the native recursive export

**Archived estimate** · Q · 0.11 h actual · agent-parallel

At `22401f34d` on 2026-12-21 the [three readers](../assurance/cic-checker-qualification.md#byte-backed-term-comparison) agreed with the native kernel on the recursive fixture and its conversion controls. For the same 1,959-byte envelope the stored, indexed and shared readers charged 38,839, 101,974 and 120,421 work units respectively. Their modeled working sets were 86,280, 72,435 and 71,539 bytes. The shared reader used 144 backward references within frames. The trial checks complete closed subtrees and charges repeated conversion even on a hit.

The [focused controls](../../tools/tests/test_cic_wire.py) passed, including malformed references and budget boundaries. These figures exclude native heap use. The format remains unchanged pending Q48g-ii. The trial takes 1.5–4.5 h of the 3–9 h estimate and half the joint agent interval with M6.2b-0a-i.

Landed: Tier A.

<a id="q49a-observe-successful-capability-traffic-in-the-scalar-corpus"></a>

### Q49a · Observe successful capability traffic in the scalar corpus

**Archived completion**

`544e460a` adds `model corpus --capability-traffic` over the existing scalar ELFs. It joins each capability memory instruction to its assembled site and matches a tagged store to the live and tag-cleared loads by address and stored encoding. The two Sail replays passed their standing checks and trace digests. `cap-memory` reported seven tagged stores and four tagged destination writes. `cap-revoke` reported four tagged stores and three tagged destination writes. The permission and revocation comparisons both preserved the read bits and cleared the destination tag on the selected control. Focused tests rejected trace truncation, missing effects, wrong access width, address, destination, tag and encoding. The measurement identifies observed accesses in these two runs. Q49g owns generated workloads and ordinary-fetch target timing has its own evidence boundary. [Workload contract](../assurance/differential-corpus.md#97-generated-workloads-that-complete-capability-memory-accesses)

Landed: Tier A.

<a id="q49b-i-reconstruct-visible-authority-and-effects-of-the-private-copy-calls"></a>

### Q49b-i · Reconstruct visible authority and effects of the private copy calls

**Archived estimate** · Q · 0.14 h actual · agent-parallel

At `d878f8055` on 2026-12-21 the [call reader](../assurance/proof-reuse/hardware.md#authority-and-effects-of-the-private-copy-calls) reconstructed service roots and followed tagged stack paths at entry and peak occupancy. The three successful calls in the retained lower placement executed 74 capability stores and 108 reloads. The aborted call spilled the sealed return link and trapped before any public write. The reader reconciled nested returns and ordered ring effects with the service protocol.

Both [copy cases](../../tools/tests/test_copy_authority.py) and all six snapshot cases passed. Changing the live authority, spill tag, reload bytes, destination, presence or order of a store failed the corresponding check. Admitting every tagged spill gives an upper bound at the service boundary. Q49b-ii retains independent machine captures and revocation. This trial takes 2–6 h of the 7–21 h estimate.

Landed: Tier A.

<a id="q49b-iii-check-read-only-supervisor-grants-across-restart"></a>

### Q49b-iii · Check read-only supervisor grants across restart

**Archived estimate** · Q · 0.31 h actual · agent-parallel

The [signed trace](../../tools/tests/test_roster_grants.py#_image) confirmed
both read-only grants at each supervisor entry. On 2026-12-31 at
`0953bf0f2`, the [separate Sail check](../assurance/proof-reuse/hardware.md#read-only-supervisor-grants-across-restart)
passed ten cases across five publications, including the retirement
acknowledgments on either side of the deadline. Each run read the manifest,
sequence and epoch. A store through the selected grant raised the expected
permission fault without changing either object. The kernel cleared all
eight request sequence bytes and reported failure.
[Supervisor grants across restart on Sail](retained-evidence/q49b-supervisor-20261231/manifest.json), SHA256 `ef977bbde6e51b667a8dc4e679a34b1d6eabbdd3e84616f025cf3282fe788fbf`.

The [host controls](../../tools/tests/test_roster_permissions.py) checked
publication timing, the exact changed words and the guest and simulator
verdicts. The diagnostic images were unsigned and entered the kernel
directly. Q49b-ii retains independent whole-machine observations. The
time is a non-exclusive bound across the interrupted sessions and recovery
through the integrated run. No separate prior estimate.

Landed: Tier A.

<a id="q49b-iv-observe-stopped-scalar-authority-in-the-signed-development-replay"></a>

### Q49b-iv · Observe stopped scalar authority in the signed development replay

**Archived estimate** · Q · 0.3 h actual · agent-parallel

On 2026-12-31 at `37d41fca1`, the [emulator and observer](../assurance/proof-reuse/hardware.md#stopped-scalar-authority-on-the-signed-development-image)
checked 27 stops in the signed six-member replay. Each stop included
37 register entries, 64 bitmap words and every tagged RAM word.
The separate trace projection agreed with the snapshots. The original
10,753,259 retirements, 38 events, trace digest `abed90c121d07480`,
console and successful HTIF exit matched.

[Stopped scalar authority across supervisor restart](retained-evidence/q49b-stops-20261231/manifest.json), SHA256 `2de1cfbfb45a01302140c8f4dd3508be3663d03c2618dcdb7dbb9e61eba5a666`.

The first replay exposed the untagged device-tree address in x11 at
reset. The [host controls](../../tools/tests/test_roster_stops.py)
now reject zero there as well as missing bitmap entries, duplicate tags
and trace disagreement. The focused simulator build without GDB, model
hooks and grant tests passed. This measures one hart and tagged memory.
Device state and untagged RAM data remain outside the scan.
The producer takes 1–3 h of Q49b-ii's prior 5–15 h.

Landed: Tier A.

<a id="q49b-v-walk-supervisor-authority-at-dispatch-and-interruption"></a>

### Q49b-v · Walk supervisor authority at dispatch and interruption

**Archived estimate** · Q · 0.07 h actual · agent-parallel

On 2026-12-31 at `4daba0fce`, the [supervisor walk](../assurance/proof-reuse/hardware.md#supervisor-authority-from-stopped-state)
reused Q49b-iv's captures. Each of six entries had the five expected
roots and no stack tags. At the six interruptions, 23–25 tagged words
in readable regions supplied 11–15 distinct shortest paths through
memory per stop. The direct rights stayed within the installed grants.
The manifest and acknowledgment remained read-only.

The [focused controls](../../tools/tests/test_capability_reachability_stops.py)
refused widened permissions and a misplaced stack tag. An extra live
register alias exceeded the policy even after revocation. Only a
subsequent load lost the old tag. The walk records return sentries
without inferring indirect effects. Other principals remain open.
The walk takes 0.6–1.8 h of the prior range.

Landed: Tier A.

<a id="q49b-vi-locate-every-exact-old-and-fresh-root-at-scalar-stops"></a>

### Q49b-vi · Locate every exact old and fresh root at scalar stops

**Archived estimate** · Q · 0.07 h actual · agent-parallel

On 2026-12-31 at `335f7a07a`, the [holder comparison](contracts/roster-holders.md)
matched all six issued words at Q49b-iv's 27 stops. Of 238 tagged RAM
observations, 177 passed the bitmap and 61 were filtered. Seven tagged
register observations retained authority. The old reload left one
untagged copy in c16. The distinct old grant in c17 remained live until
the explicit clear.

The [focused controls](../../tools/tests/test_roster_holders.py)
detected changed bits, swapped grants and missing or extra holders.
A passing load assumes sufficient reader permissions. Wider grants,
other encodings and device holders remain outside this result.
The exact holder comparison takes 0.3–0.9 h of the prior range.

Landed: Tier A.

<a id="q49b-vii-observe-refused-supervisor-stores-through-trap-save-and-scrub"></a>

### Q49b-vii · Observe refused supervisor stores through trap save and scrub

**Archived estimate** · Q · 0.18 h actual · agent-parallel

On 2026-12-31 at `e465329d1`, the [direct-kernel probes](contracts/supervisor-fault-stops.md)
used Q49b-iv's focused simulator to observe ten permission faults across
five publications. Each store through the manifest or acknowledgment
grant trapped with the expected cause and operand. The before and after
states agreed on every general register, tagged RAM word and bitmap
word. The kernel saved all 33 words per fault, including untagged data
and the faulting PCC. After scrubbing, only c31 retained a general
register tag. All 40 stops agreed with the trace and the ten ordinary
results matched their original records.

[Stopped supervisor permission faults](retained-evidence/q49b-fault-stops-20261231/manifest.json), SHA256 `e96191b7db400cd6ab0bd01e0ec59a7cccdf18089d4da8fc74625668be3ad2cb`.

The [focused controls](../../tools/tests/test_roster_permissions.py)
rejected changed images, grants, trap state, save traffic and incomplete
scrubbing. These diagnostic images are unsigned and start in the kernel.
The comparison takes 0.4–1.2 h of the prior range.

Landed: Tier A.

<a id="q49b-viii-follow-supervisor-frames-and-stack-tags-through-privileged-transfers"></a>

### Q49b-viii · Follow supervisor frames and stack tags through privileged transfers

**Archived estimate** · Q · 0.06 h actual · agent-parallel

On 2026-12-31 at `dcf86f039`, the [context comparison](../assurance/proof-reuse/hardware.md#supervisor-state-at-privileged-transfers)
checked the general registers at each entry and compared tagged words
across Q49b-iv's stops. The kernel cleared both frames and MEPCC before
clearing c17. The stack retained 23 tagged words at that point and
none at the next dispatch. At the later transfers to storage and copy,
11 saved, five restore and 23 stack tags remained. Storage replaced MTCC
and cleared MEPCC before the copy transfer.

All three focused walk cases passed. Changed policy, clear timing, spill
and trap grants failed their comparisons. These observations establish
neither resumability nor safe reuse. The lifetime comparison takes
0.2–0.6 h of the prior range.

Landed: Tier A.

<a id="q49b-ix-walk-privileged-authority-and-check-residual-storage-references-at-signed-scalar-stops"></a>

### Q49b-ix · Walk privileged authority and check residual storage references at signed scalar stops

**Archived estimate** · Q · 0.36 h actual · agent-parallel

On 2026-12-31 at `89be4cfb3`, the [privileged walks](../assurance/proof-reuse/hardware.md#reachability-at-privileged-stops)
used Q49b-iv's signed development capture. The comparison covered 59
slots at each of 27 stops, including 436 occupied observations, all
26 transitions and 21 privileged walks. The kernel cleared its last
exact old grant. A wider write grant remained. At both switcher entries
c1 still allowed loads of the saved supervisor PC and sealed restore
entry. The 28 newly tagged words at copy entry matched the 14 pointers
in each storage bank.

All three focused cases passed, including changed captures of the
registers, slots, effects and bank pointers. The command passed with
the integrated bindings at `5335339d3`. The bank walks start at
surviving references. Active clients, decisions to resume a context
and device liveness remain open. The installed slot, privileged and
bank comparisons take 0.75–2.25 h of Q49b-ii's prior range.

Landed: Tier A.

<a id="q49c-compare-device-transitions-and-independent-address-routes"></a>

### Q49c · Compare device transitions and independent address routes

**Archived estimate** · Q · 0.22 h actual · agent-parallel

At `f97e0ecd`, pinned Verilator 5.054 and the retained Sail build agreed on
34 ordered observations of the eight-byte block fixture. The traces cover
aperture routing and register decisions, complete and incomplete writes,
busy staging refusal, unpolled progress, terminal acknowledgement and reset
cancellation. Four compiled controls reached the expected disagreements for
wrong endpoint, busy write, early commit and poll-dependent completion. The
fixture binds the declared composition, generated map, Sail and RTL
artifacts, and tool identities. R1c-ii and R2 own the integrated map, device
and transport. Persistence and asynchronous callback identity require the
backing adapter. [Pinned transition and route evidence](retained-evidence/q49c-pinned-20261202/manifest.json), SHA256 `57f73ca6236e36dbe8711649e0d0af25993f94051a8bd81d983c60f5c6c1a6ab`.

The measured agent interval was 13m01s. The original estimate was 11 h,
range 6–16 h, class X. The retained build supplied the bounded Sail inputs
while full-model acceptance remained pending.

Landed: Tier A.

<a id="q49d-exercise-real-shared-ring-c-against-bounded-concurrency-schedules"></a>

### Q49d · Exercise real shared-ring C against bounded concurrency schedules

**Archived estimate** · Q · 10 h retained estimate, actual n/a · agent-parallel

At `fdc7d88e`, the harness used the tracked copy-service C, host atomic interface and generated ring declaration. Strict Clang 21.1.8 pthread runs passed all five cases. GenMC 0.20.0 completed all bounded RC11 explorations with race detection enabled and zero errors. The before-arm, after-arm, concurrent wake, wrap and unarmed transfer cases explored 1, 1, 3, 5 and 2 complete executions respectively. GenMC warned about competing sequentially consistent writes in the concurrent wake case.

The targeted wake witness places publication between arm and recheck. The wrap witness uses the real 64-slot ring, reclaims and reuses a slot, checks FIFO identity and exact bytes, and observes both indices cross 255 to 0. The unarmed witness reaches a successful concurrent take without extra producer-to-consumer synchronization. Both separately compiled test controls reached their deciding diagnostic. Suppressing the recheck permits a quiet consumer with outstanding work and no hint. Relaxing head publication loses the ordering edge for the consumer's slot read and produces an RC11 data race. Finite source calls bound the search. Each checker invocation finished within its 15-second deadline. The bundle binds the prepared sources, tools, arguments, graphs and refusal diagnostics. [Bounded RC11 ring campaign](retained-evidence/q49d-rc11-campaign-20261204/manifest.json), SHA256 `4bf8b1b3984a744445ca34d29647f16bf2bd4966cfa8388ead677d18e83135a7`.

The [two-cell Ztso comparison and executed scalar adapter](../../components/copy-service/README.md#scalar-target-comparison) supply the existing target comparison. The native experiment covers complete calls within its one-producer, one-consumer bounds. Multicore ISA correspondence, delivery and scheduled progress remain with their machine and Q49e-ii owners. [Actual-source campaign contract](../assurance/proof-reuse/systems.md#sys-actual-source-rings-bounded-concurrency-evidence)

The original midpoint was 10 h, range 5–15 h, class X. The initial harness construction, tool setup and baseline review intervals are unavailable. The completion weight retains the estimate, with actual n/a.

Landed: Tier A.

<a id="q49e-iii-check-callback-effects-and-completion-identity-in-resident-reads"></a>

#### Q49e-iii · Check callback effects and completion identity in resident reads

**Archived estimate** · Q · 0.24 h actual · agent-parallel

On 2026-12-12 at `5812680d1`, the [resident-read comparison](../../components/storage/resident-reads.md#callback-effects-and-completion-identity) checked both root kinds against an executable Gallina relation. The 24 native attempts produced six deliveries, thirteen refusals before callback invocation and five after it. The histories distinguish current authority, version, sequence and reservation across publication, quarantine, duplicate completion and retry.

The three focused `test_resident_correspondence` cases passed in WSL with strict Rocq compilation and `rocqchk`. All six same-value metadata writes faulted on protected pages. All three additional mutants compiled and were killed when they omitted verification, published length early or ignored the supplied sequence.

* Finding, the C adapter keeps a refused request pending for retry while [terminal completion](../../proofs/ResidentReads.v#ts_complete) consumes it. The relation records failed attempts and their observable effects separately, taking the terminal step on delivery. Ordinary serial histories retain the needed identity. Q44-ii still owes target lifetime and writer observations, and Q47-ii the linked callback checks.

Landed: Tier A.

<a id="q49f-i-compare-immutable-pool-layouts-over-bounded-host-demands"></a>

### Q49f-i · Compare immutable pool layouts over bounded host demands

**Archived estimate** · Q · 0.1 h actual · agent-parallel

On 2026-12-06 at `088687b7950ad16964bbf804b98a8bd76a87adae`, the [matched offline comparator](../../tools/vos/pool_geometry.py) checked immutable fixed-slot plans in one pool envelope against the same class demands and held extents. `run.py test --only pool_geometry` passed all nine cases, including independent byte/granule accounting, alternating class demand, a partly live slab, illegal placement and retained-granule refusal. The alternating-demand fixture improves the available large-class slots without sacrificing the observed small-class fits; compaction of the slot table does not reduce the reserved arena. Selected Python preparation passed. [Comparison boundary](static-memory/literature.md#matched-comparison-and-acceptance) · [Focused controls](../../tools/tests/test_pool_geometry.py).

The comparison supplies no runtime grant, bank placement, complete reuse argument, metadata or timing measurement, or product gain. Q49f-ii retains prepared-stock and compiled actual-roster qualification. The original 7–19 h range partitions into the bounded geometry comparison (1.5–4.5 h) and the remaining matched target work (5.5–14.5 h). Actual agent time is rounded to a tenth of an hour.

Landed: Tier A.

<a id="q49f-ii-a-compare-bounded-prepared-stock-on-matched-host-pool-histories"></a>

### Q49f-ii-a · Compare bounded prepared stock on matched host pool histories

**Archived estimate** · Q · 0.1 h actual · agent-parallel

On 2026-12-06 at `5ee0c240e9ea1b366b8e53530aadb73140be2cbe`, the [bounded prepared-stock comparator](../../tools/vos/pool_prepared_stock.py) replayed all 134 successful grant observations in 53 executed host pool histories, holding slot identity and the request order fixed. The idealized just-before-request preparation witnesses satisfy a zero request-side zero-byte-work ceiling under their declared background budgets; a no-preparation eager fallback agrees with the observed zero charges under the shared larger ceiling. The independent finite oracle checks 192 combinations of initial stock, reset cuts, request work ceilings and fallback policies. All seven focused cases (`run.py test --only pool_prepared_stock`) and both selected Python preparation checks pass, including refusal for incomplete or ineligible preparation, exhausted bounds and invalid phases. [Comparison and limits](static-memory/literature.md#bounded-host-prepared-stock-comparison) · [Focused controls](../../tools/tests/test_pool_prepared_stock.py). The same seven focused cases pass at merged revision `202c6d77695e4ebeaf86843ebe0948a1356189ef` after the loop-variable binding lint repair.

These are bounded host schedule and accounting witnesses over successful standing grants, not a complete demand census, machine holder proof, measured target timing or WCET, new runtime grant path or product benefit. Q49f-ii-b retains the full actual roster, compiled geometry, stock, metadata and preparation qualification. The former 5.5–14.5 h range divides into 0.8–2.2 h for this host instrument and 4.7–12.3 h for the remaining joined comparison. The lane interval including authoring design and focused checks is rounded to a tenth of an hour (the first-edit-through-commit interval is 3m09s).

Landed: Tier A.

<a id="q49g-generate-and-check-paired-ordinary-fetch-capability-workloads"></a>

### Q49g · Generate and check paired ordinary-fetch capability workloads

**Archived completion**

`c1f1034a` adds `model corpus --capability-traffic --workload-pairs N`. The two workloads exercise the same alternating addresses and retire the identical store/load body. In local ordinary-fetch Sail runs at five and 64 pairs, both standing corpus members passed first. Every tagged store and every load completed, with all destination tags retained in the positive arm and cleared in the permission-filtered arm. The trace check refused premature exit, missing setup, missing access and exit effects, wrong slot, wrong destination tag, and trap controls. The command refused 65 pairs before execution. The receipts bind the existing scalar emulator, configuration, emitted sources and executable and trace digests. They qualify functional traffic. The R2 or hardware timing reading remains open. [Matched ordinary-fetch workload receipts](retained-evidence/q49-capability-workload-20261202/manifest.json), SHA256 `f0f88615c2405a501a3d41602227471c557f5c1fcb49878ac102f7171a37fac1`.

Landed: Tier A.

<a id="q50a-i-check-evidence-reuse-across-quarantined-scalar-trials"></a>

#### Q50a-i · Check evidence reuse across quarantined scalar trials

**Archived estimate** · Q · 0.16 h actual · agent-parallel

On 2026-12-12 at `823d87dbd` and `172854af7`, the [quarantined trial](contracts/product-gate.md#offline-trial-and-evidence-reuse) checked admission and staging observations before reusing evidence. Changing a reviewed subject invalidated its dependents even when the receipt bytes stayed identical. A configuration change required replay of every claim. In [interrupted publication](contracts/product-gate.md#atomic-publication-of-a-trial-receipt), process exit on opposite sides of replacement left either the predecessor or the complete successor usable for a further trial.

All 47 focused cases passed. The quarantine gate passed K-58 and K-77 and killed all four mutants. The fixture supplies no production authentication, isolation proof, actual witness replay or power-loss guarantee. Q50a-ii retains those joins. The original 14–34 h assigns 3–7 h to the host trial and 11–27 h to production.

Landed: Tier A.

<a id="q34g-i-a-bind-the-first-suspended-import-fixture"></a>

### Q34g-i-a · Bind the first suspended-import fixture

**Archived estimate** · Q · 0.08 h actual · agent-parallel

At `1ba8dcbe0`, the [fixture reader](../../tools/vos/wasm_fixture.py#load_fixture) extracts the original guest bytes from the WAH harness, binds both source and module SHA-256, and records the Core 3.0 candidate, DET settings, suspended import and expected return, cancellation, root and exhaustion outcomes. Three focused cases passed, including changed inputs and duplicate-key refusal. Q34g-i-b owns runtime replay, interpreter agreement, the final source selection and shared runner qualification.

The parent range assigns 1–3 h to preparing and checking the first exact fixture. The separately estimated remaining range is 46–99 h. This split was priced with the checkpoint, so there is no historical calibration pair.

Landed: Tier A.

<a id="q50g-i-check-the-bounded-consent-request-queue"></a>

### Q50g-i · Check the bounded consent request queue

**Archived estimate** · Q · 0.1 h actual · agent-parallel

At `25847af5b`, the [queue](../../components/trusted-screen/src/consent_queue.c#vos_consent_submit) enforces pending and per-interval request limits by principal, shared trust domain and device. It coalesces a duplicate immutable request and exposes only pending review input to the reserved holder API. Strict Clang C17 and GCC ASan/UBSan checks passed in WSL, and the controls killed five compiled mutants covering domain bounds, restart credit, stale handles and replayed holder actions. Q50g-ii owns the authenticated ingress, scheduler and holder-service bindings, display, grant and local handoff effects, and final qualification.

The parent range assigns 2–4 h to authoring and checking the bounded host queue. The remaining 10–32 h covers the installed path and qualification. This split was priced with the checkpoint, so there is no historical calibration pair.

Landed: Tier A.

<a id="q50b-i-check-joint-disclosure-histories-for-a-bounded-export"></a>

### Q50b-i · Check joint disclosure histories for a bounded export

**Archived estimate** · Q · 0.05 h actual · agent-parallel

At `5e245f183` on 2026-12-20 the [finite decision](../../tools/vos/disclosure_history.py#check_histories) checked every prefix of the [raster trial](../../components/trusted-screen/README.md#joint-history-trial). Across sixteen generated worlds the successive lifetime transcript counts were one, two and four. Each service interval fit one bit. A one-bit lifetime limit refused the last prefix after restart. The content-only arm used zero timing bits.

The four [focused cases](../../tools/tests/test_disclosure_history.py) passed. They include correlated observations, changed silence, forged timestamps, an early content leak and changes to progress, duration, faults, restarts and termination with the observer's actions held fixed. These are deterministic host histories. Q50b-ii retains the general proof, installed history and roster. The 16–48 h parent assigns 3–9 h to this trial. Agent time covers authoring through focused checks and commit, rounded to hundredths.

Landed: Tier A.

<a id="q50b-ii-a-prove-causal-replay-and-joint-prefix-budgets-for-bounded-raster-histories"></a>

#### Q50b-ii-a · Prove causal replay and joint prefix budgets for bounded raster histories

**Archived estimate** · Q · 0.15 h actual · agent-parallel

At `b0576ce47` on 2026-12-21 the [joint history trial](../../components/trusted-screen/README.md#joint-history-trial) connected raster confirmation to a causal simulator. Accepted prefixes replay from allowed packets and disclosures. Common responses preserve the platform view for equal requests. The argument preserves arbitrary population weights and bounds lifetime and interval support for the joint observer.

The focused Python and Gallina comparison agreed on decisions and prefix counts. Strict compilation and kernel rechecking passed, including the interval coalition result. This assumes a supplied finite population, one public schedule, deterministic responses and matching approvals and endpoints. The proof takes 3–9 h of the 13–39 h estimate. Q50b-ii-b retains production observation and distributional correspondence, durable credit, service and roster qualification. Cold hosted proof validation remains pending.

Landed: Tier A.

<a id="q50d-i-check-protected-copy-placement-against-the-physical-memory-map"></a>

### Q50d-i · Check protected copy placement against the physical memory map

**Archived estimate** · Q · 0.11 h actual · agent-parallel

On 2026-12-20 at `c351b3a5f` the [placement decision](contracts/protected-placement.md) joined the scalar memory map to a simultaneous document, media, saved context and display workload. The union of protected granules occupied 352 bytes. Modeled traffic reached 256 bytes per tick and completed at tick eight. All seven [placement cases](../../tools/tests/test_protected_placement.py) and six shared map cases passed. The controls rejected a missing saved copy, refreshed memory, physical aliasing, wrong display and session, and insufficient service.

The inventory and physical grants are inputs. Q50d-ii retains extraction, pixel correspondence, actual fault protection and measurements. The 18–54 h parent assigns 3–9 h to this trial. The measured intervals total 408 seconds excluding a host clock discontinuity. The interrupted timing is excluded from calibration.

Landed: Tier A.

<a id="q50e-i-decide-inherited-asset-access-over-finite-policy-transitions"></a>

### Q50e-i · Decide inherited asset access over finite policy transitions

**Archived estimate** · Q · 0.08 h actual · agent-parallel

At `1aacc7001` on 2026-12-20 the [host decision](contracts/inherited-policy.md) followed aliases, derived copies and shared keys to each exposed asset. All seven [focused cases](../../tools/tests/test_inherited_policy.py) passed. The controls covered all 256 subsets of a finite correlated behavior set, every transition route, missing provenance, weaker checks, simultaneous proposals, changed approvals, stale keys and rollback after narrowing. Publication preserved the old or new complete binding at the tested cuts.

Prior review, complete reachability, authenticated approval, serialized access and an atomic rollback-resistant head are assumptions. Q50e-iii retains their production realization. The 16–48 h parent assigns 3–9 h to this trial. The authoring and validation interval lasted 299 seconds.

Landed: Tier A.

<a id="q50e-ii-check-disaster-acknowledgement-against-shared-loss-domains"></a>

### Q50e-ii · Check disaster acknowledgement against shared loss domains

**Archived estimate** · Q · 0.06 h actual · agent-parallel

On 2026-12-20 at `9c7ebcc59`, the [acknowledgement decision](contracts/backup-migration.md#bounded-acknowledgement-decision) found a route for the lost source alone and each additional data, key or head replica loss. The [four focused cases](../../tools/tests/test_disaster_save.py) passed. The independent role test matched the decision for all 64 subsets sharing a failure dependency. A missed deadline, volatile or stale evidence, a conflicting head, lost save or early retirement prevented acknowledgement.

The trial consumes authenticated complete receipts, an explicit dependency graph and an atomic current-head decision. Production authentication, cut completeness and powered measurements remain with Q50e-iii. Q50h-i owns actual host restore. The 16–48 h parent assigns 2.5–7.5 h to this decision. Agent time covers implementation and checks to commit, rounded to hundredths.

Landed: Tier A.

<a id="q50f-i-check-appraisal-through-one-local-publication"></a>

### Q50f-i · Check appraisal through one local publication

**Archived estimate** · Q · 0.43 h actual · agent-parallel

On 2026-12-21 the [vault](../../components/session-custody/README.md) at `296918d50` bound a single appraised fetch to a live destination and consumed its permission even on premature delivery. Binding the handle to the channel also refused an old handle after a fresh key with repeated identifiers. All three focused custody cases passed, including strict C17 and GCC sanitizers. All 25 compiled mutants were killed and none was stillborn.

The [delivery model](attested-tls-protocol.md#local-delivery-checkpoint) at `663d34539` proved at most one local write, unchanged refused destinations and agreement with authenticated issuance under inhabited session assumptions. Strict compilation and kernel replay passed. All 98 queried symbols were closed. At `7a551fe3f` the [order comparison](../../tools/tests/test_attested_delivery.py) matched native and extracted publication positions across all 1,296 four-command sequences and detected a missing publication.

The native check and proof take 4–12 h of the 15–45 h estimate. They assume serialized protected state, honest grant management and monotonic time. Q50f-ii retains the real handshake, concrete bounds, installed correspondence and erasure. Cold hosted proof validation remains pending.

Landed: Tier A.

<a id="q50g-ii-a-exercise-a-single-use-raster-handoff-from-the-consent-queue"></a>

### Q50g-ii-a · Exercise a single-use raster handoff from the consent queue

**Archived estimate** · Q · 0.03 h actual · agent-parallel

On 2026-12-20 at `793aec334` the [handoff](../../components/trusted-screen/src/raster_export.c#vos_raster_confirm) consumed a selected queue review before exposing the canonical result. The [native controls](../../components/trusted-screen/test/test_raster_export.c) checked delivery, stale handles and generations, recipient and destination changes, approval substitution, cancellation, retries after an uncertain result and a short output buffer. Refusals wrote no result.

The joint Q50i-i campaign passed strict Clang C17 and GCC ASan/UBSan. The adapter still assumes serialized trusted execution and immutable authenticated request inputs. Q50g-ii-b owns the installed endpoint, durable recovery and human qualification. The 10–32 h parent assigns 2–4 h to this host handoff. The combined agent interval was apportioned once between handoff and projection by implementation and test work, rounded to hundredths.

Landed: Tier A.

<a id="q50h-i-restore-a-current-encrypted-save-on-a-clean-replacement-in-the-host-harness"></a>

### Q50h-i · Restore a current encrypted save on a clean replacement in the host harness

**Archived estimate** · Q · 0.12 h actual · agent-parallel

On 2026-12-20 at `113a97e0c` the [native drill](../../components/backup/README.md#replacement-after-device-loss) exported a draft and updated object, destroyed the source in memory and recovered the exact latest edits on a fresh receiver. Both compilers matched Q50e-ii's six loss domains. The older authenticated object passed historical import and failed the current-head check. Interrupting each staging step kept the old namespace active. Publication selected a new local lineage without enrolled authority.

The [focused control](../../tools/tests/test_disaster_restore.py) passed strict Clang C17 and GCC ASan/UBSan. All twelve mutants compiled and were killed by the expected diagnostics. GCC treated pedantic diagnostics as nonfatal on the unchanged supporting objects for the existing Merkle array qualifiers. The drill and mutants retained warnings as errors. Q50h-ii retains physical durability, real witness authentication and device recovery deadlines. The 15–45 h parent assigns 2.5–7.5 h to the native trial. The measured intervals total 435 seconds excluding a host clock discontinuity. The interrupted timing is excluded from calibration.

Landed: Tier A.

<a id="q50i-i-check-the-independent-raster-projection-and-native-encoder"></a>

### Q50i-i · Check the independent raster projection and native encoder

**Archived estimate** · Q · 0.06 h actual · agent-parallel

At `793aec334` on 2026-12-20 the [native projector](../../components/trusted-screen/src/raster_export.c#vos_raster_project) agreed with the [independent projection](../../tools/vos/raster_export.py#project) on 93 accepted images and crops and 322 refusals. The accepted vectors covered every eight-bit channel and opacity combination, all four origins, and hidden-field pairs. Strict decoding reconstructed the approved raster. A visible change altered the result.

Both [focused cases](../../tools/tests/test_raster_export.py) passed in WSL. The shared Clang and GCC campaign with Q50g-ii-a killed all eight compiled mutants at the expected checks, including a hidden ID bit in the outgoing header. None was stillborn. The [bounded format](../../components/trusted-screen/README.md#visible-pixels-trial) leaves decoder confinement, general source proofs, implicit control flow and installed correspondence to Q50i-ii. The 16–48 h parent assigns 3–9 h to this check. Agent time is the projection share of the joint interval through commit.

Landed: Tier A.

<a id="q50i-ii-a-prove-the-bounded-raster-projection-and-one-shot-release-model"></a>

#### Q50i-ii-a · Prove the bounded raster projection and one-shot release model

**Archived estimate** · Q · 0.21 h actual · agent-parallel

At `9df192722` on 2026-12-21 the [raster proof and adapter](../../components/trusted-screen/README.md#raster-flow-evidence) agreed on 93 accepted projections and 322 refusals. The proof establishes crop and rounding agreement, bounds, canonical decoding, grant consumption and equal modeled observations for equal approved previews. The adapter exercised 29 handoff refusals. The field and call analysis follows transitive helper effects.

The focused export, source effects and extracted comparison cases passed, including strict C17, GCC sanitizers, Rocq compilation and kernel replay. Nine compiled behavioral mutants were killed and none was stillborn. The branch mutant, four source controls and changed extracted wire were detected. The proof and native comparison take 4–12 h of the 13–39 h estimate. Q50i-ii-b retains the full C simulation, source law instantiation and installed paths. Cold hosted proof validation remains pending.

Landed: Tier A.

<a id="q50j-i-check-paired-inbox-publication-and-recovery-on-two-host-endpoints"></a>

### Q50j-i · Check paired inbox publication and recovery on two host endpoints

**Archived estimate** · Q · 0.22 h actual · agent-parallel

At `d42a12229` on 2026-12-21 the [two-endpoint harness](contracts/paired-inbox.md) transferred a 64 KiB document in each direction under distinct custody and grants. All twelve host cases passed, including 5,040 publication orderings and 2,304 loss and cut combinations. Lost receipts permit status reconciliation without repeating the effect. Stale heads and exhausted inventory close the affected operation.

The focused host and Gallina comparison passed fourteen generated cases and detected changed content. Strict Rocq compilation, assumption inspection and kernel replay passed with no axioms. The model assumes private one-use inventory, protected current heads and atomic publication. This campaign takes 4–12 h of the original 18–54 h estimate. Q50j-iii retains provisioning, sealed storage and installed recovery. Cold hosted proof validation remains pending.

Landed: Tier A.

<a id="q50j-ii-prove-equal-observations-for-the-ideal-paired-inbox-window"></a>

### Q50j-ii · Prove equal observations for the ideal paired inbox window

**Archived estimate** · Q · 0.12 h actual · agent-parallel

At `e09e8ae6d` on 2026-12-21 the [ideal channel proof](contracts/paired-inbox.md#ideal-channel-observations) established identical event counts and denominators for every observer test over both directions. It includes adaptive public decisions, cover, receipts, silence, abort and reset under common public disclosures, independent uniform pads, ideal authentication and private custody.

The host comparison agreed on all eight message prefixes and retained the receiver cases and changed-content refusal. Strict Rocq compilation and kernel replay passed. All fourteen queried declarations were closed. This proof takes 2–6 h of the 6–18 h proof allocation. Q50j-iii retains production session correspondence, observable backups and composable security bounds. Cold hosted proof validation remains pending.

Landed: Tier A.

## M0 · Hardware reference

<a id="m01-pin-upstream-models"></a>

### M0.1 · Pin upstream models

**Archived estimate** · M0 · 0.7 h actual

**Original landing tier** · unrecorded

  * `sail-riscv` was pinned at `beaf4499` and `sail-cheri-riscv` at `bb07488d`, with vendoring baseline `8f91355e`. Applicable upstream fixes were carried into the curated model; excluded extensions and deleted targets were declined.

  * Finding: the CHERI tree embeds older `sail-riscv` commit `b748a82`; reconciliation therefore requires a semantic transplant, not configuration of one shared base.

<a id="m02-stand-up-the-sail-toolchain"></a>

### M0.2 · Stand up the Sail toolchain

**Archived estimate** · M0 · 0.5 h actual

**Original landing tier** · unrecorded

  * Established the Sail 0.20.2 environment on WSL Ubuntu 26.04 with OCaml 5.4.0, opam 2.5.0 and z3 5.1.0. Typechecking agreed across the three tested solver versions; the Sail emitter version was pinned for fidelity.

<a id="m03-build-stock-sail-riscv-baseline"></a>

### M0.3 · Build stock `sail-riscv` baseline

**Archived estimate** · M0 · 0.6 h actual

**Original landing tier** · unrecorded

  * Built the stock `sail_riscv_sim` baseline out of tree; 664/664 tests passed.

<a id="m04-build-stock-sail-cheri-riscv-baseline"></a>

### M0.4 · Build stock `sail-cheri-riscv` baseline

**Archived estimate** · M0 · 0.5 h actual

**Original landing tier** · unrecorded

  * Built `cheri_riscv_sim_RV64` against embedded `sail-riscv` commit `b748a82`; 229/229 bundled RV64 tests passed. This baseline supplied the capability-semantics oracle.

<a id="m05-reconcile-the-baselines"></a>

### M0.5 · Reconcile the baselines

**Archived estimate** · M0 · 0.2 h actual

**Original landing tier** · unrecorded

  * Selected modern `sail-riscv` as the base and transplanted the CTSRD capability layer. Later reconciliations carried applicable fixes while retaining the frozen ISA and locked toolchain. The curated model passed strict typechecking and its documentation bundle was regenerated. [THIRD-PARTY.md](../../THIRD-PARTY.md) owns the reviewed upstream references.

<a id="m06a-stand-up-the-curated-tree"></a>

### M0.6a · Stand up the curated tree

**Archived estimate** · M0 · 0.5 h actual

**Original landing tier** · unrecorded

  * Vendored the curated `model/` tree byte-identically from `8f91355e` with LF preserved. The out-of-tree build and all 664 tests passed.

<a id="m06b-measure-configuration-level-curation"></a>

### M0.6b · Measure configuration-level curation

**Archived estimate** · M0 · 0.4 h actual

**Original landing tier** · unrecorded

  * Captured configuration-supported profile rows in `verifiedos.json`. The adopted-family run passed 132/134 tests; the other two were expected profile refusals. Configuration identified the remaining source-removal work and did not replace it.

<a id="m06c-remove-excluded-source-surface"></a>

### M0.6c · Remove excluded source surface

**Archived completion**

**Original landing tier** · unrecorded

  * Removed excluded source surface in the four batches below, updating configuration, registries and test membership together. Typechecking, builds, schema validation and the profile-subset tests gated the batches.

<a id="c1-leaf-extensions"></a>

#### c1 · Leaf extensions

**Archived estimate** · M0 · 1.9 h actual

**Original landing tier** · unrecorded

  * Removed unentangled excluded modules and their obsolete hooks. The build and 352/352 tests passed; generated and profile configuration keys agreed.

<a id="c2-entangled-extensions"></a>

#### c2 · Entangled extensions

**Archived estimate** · M0 · 1.9 h actual

**Original landing tier** · unrecorded

  * Removed compressed instructions, excluded cache operations, pointer masking, Stateen, CFI and counters with their core hooks. The build, schema checks and 346/346 tests passed.

  * Three findings.
    * Fixed-width fetch is a *deletion of gating* **and** of the 16-bit path, this batch taking the first half and M0.20 the second: ILEN=32 makes a word whose low two bits are not `11` an unallocated 32-bit encoding, not a shorter instruction, so the parcel check goes with `C_ILLEGAL` and the compressed decode mapping it was the only user of, and nothing is left load-bearing with no clause behind it.
    * The alignment relaxation lives in four places, `fetch`, `rvfi_fetch`, `jump_to`, and the `xepc` legalization pair, and only the first two are visible from the extension registry.
    * The Lean emulator's handwritten register initializer was already stale from c1, writing `stimecmp` which went with `Sstc`; the typechecker cannot see it because that target is dormant. It and the two `SAIL_MODULES` lists naming deleted modules are corrected here.

<a id="c3-privilege-and-translation-batch"></a>

#### c3 · Privilege and translation batch

**Archived estimate** · M0 · 4 h actual

**Original landing tier** · unrecorded

  * Removed supervisor/user modes, translation, PMP, reservations and performance counters. The model retains machine-mode physical addressing. The build, schema checks and 329/329 tests passed.

  * Four findings.
    * `minstret` had a consumer that is not architectural, RVFI's `order` field, so deleting the counter would have deleted the differential rig's instruction ordering with it; a model-internal `retire_count` register with no CSR address replaces it.
    * The reservation flag on the memory API was never only that: `res`/`con` selected the reserved-read and conditional-write kinds of the concurrency interface, and after `Zalrsc` its one caller is the AMO, whose two halves are exactly those.
    * Two tests hang rather than fail and so cannot be left to a ctest timeout: `rv32si-p-dirty` and `rv64si-p-dirty`, whose handlers wait on a page-table A/D update that never comes with S off, the behaviour c2 booked as a profile refusal now appearing where it blocks.
    * `pagesize_bits` survives the walker: PMA regions must still be 4 KiB-aligned so that no PMA property changes inside one access, so the constant is renamed `pma_granule_bits`, not deleted.

<a id="c4-vector-fork"></a>

#### c4 · Vector fork

**Archived estimate** · M0 · 3.5 h actual

**Original landing tier** · unrecorded

  * Removed scalar floating-point state and `vstart`, retaining vector floating point with integer scalar operands and static RNE rounding. The build, schema checks and 261/261 tests passed. Partial vector writes were subsequently settled by M0.6e.

  * Four findings.
    * **The `.vf` forms had to be re-homed, not deleted**: ten instruction families name an `f` register upstream, and deleting the register file leaves the encodings needing a source, so the operand moves to the integer file and no encoding changes. The cost is that `vfmv.v.f` and `vfmv.s.f` become bit-for-bit duplicates of `vmv.v.x` and `vmv.s.x` and `vfmv.f.s` differs from `vmv.x.s` only in zero- versus sign-extension: three encodings the freeze can reclaim, not a curation batch's call.
    * **`fflags` has no destination and two comparisons still read it**: 44 accrual sites go, and the softfloat interface's flag half is discarded except at `fp_gt`/`fp_ge`, where the invalid-operation flag *is* the result, a quiet comparison answering false on a NaN.
    * **The scalar files were carrying the vector unit's classification predicates**, 33 `f_is_*_{H,S,D}` plus `negate_{H,S,D}`, and the float library's width-generic `float_is_*` are the same tests, so each three-way dispatch collapses to one line and the negate to a sign-bit flip; only `canonical_NaN` and three flag constructors moved, to [float_classify.sail](../../model/model/core/float_classify.sail).
    * **The `vstart` cut deleted an implementation-compatibility hack**: the four scalar-move instructions computed an LMUL-based element count only to match the bound other implementations chose for the `vstart` check, so the count, the LMUL read and the question go together; the whole-register load and store lose their partial-register prologue and the vector-crypto element-group start collapses to zero.

<a id="m06d-close-the-csr-bank"></a>

### M0.6d · Close the CSR bank

**Archived estimate** · M0 · 2.5 h actual

**Original landing tier** · unrecorded

  * Closed the CSR bank to the frozen profile: machine-timer interrupt state, read-only `misa`, zero implementation identifiers and no debug-trigger selector. The build, schema checks and 327/327 tests passed.

  * Four findings.
    * The trap on an unallocated CSR address was already total and needed no work: `is_CSR_accessible` defaults to false in `csr_end.sail`, so `check_CSR` rejects every address no clause claims, and c3's exclusion of `mi-p-pmpaddr` for trapping rather than reading zero is the standing evidence.
    * Deleting the two interrupt *fields* deletes their two sources: the Simple Interrupt Generator device existed only to drive `MEIP`/`MSIP` and goes entirely, and the CLINT's `msip` door with it, leaving the CLINT as the machine timer and nothing else.
    * The external-interrupt bit was the sole reason `mip` read one value into `rd` and another into its own read-modify-write, so its deletion collapses `doCSR`'s two-value split into one and takes the platform-interrupt OR, the `XipReadType` enum, and `read_mip` with it.
    * Two enumerations follow the one-reachable-value rule c3 applied to `Privilege`: `InterruptType` keeps `I_M_Timer` alone, and `breakpoint_cause` goes entirely, `ebreak` being the only breakpoint source once the trigger module is deleted, which also removes a non-injective mapping whose two arms both encoded cause 3.

<a id="m06e-transplant-cheri-capability-semantics"></a>

### M0.6e · Transplant CHERI capability semantics

**Archived completion**

**Original landing tier** · unrecorded

  * Transplanted the capability algebra, merged registers, tagged memory, PCC/sentries, trap capabilities and checked accesses in the five batches below. Keeping the ISAv9 parameters let the stock CHERI simulator serve as a differential reference until M0.6f.

<a id="e1-fix-xlen-at-64"></a>

#### e1 · Fix XLEN at 64

**Archived estimate** · M0 · 1.2 h actual

**Original landing tier** · unrecorded

  * Fixed XLEN at 64 and removed RV32 configurations, targets and corpus members. The build, schema checks and all 150 remaining tests passed.

  * Four findings.
    * **The transplant forces this cut rather than merely profiting from it.** A register is a capability whose address field is the register width (R-15-007i), and the 128-bit encoding e2 ports has no 32-bit instantiation in this tree, so an RV32 configuration would be a machine with no capability format to run under.
    * **Fixing XLEN changes the generated C++ interface and not only the model.**
    * **`in32BitMode` was already unreachable and the enumeration under it nearly so**: the one-reachable-value rule c3 applied to `Privilege` arrives here from the configuration, not from a deleted mode.
    * **The RV32 half of the corpus was never evidence for this profile**, exercising a base the profile does not have, so its removal costs no coverage and every excluded RV64 row is still excluded for the reason it was.

<a id="e2-port-the-capability-format-and-algebra"></a>

#### e2 · Port the capability format and algebra

**Archived estimate** · M0 · 0.5 h actual

**Original landing tier** · unrecorded

  * Ported the capability encoding and CHERI Concentrate algebra into [cap_format.sail](../../model/model/core/cap_format.sail) and [cap_common.sail](../../model/model/core/cap_common.sail), retaining the upstream BSD licence. The build, 150 tests and eight capability properties passed.

  * Two findings.
    * **The relocation guards are dead at the source and are not carried across.** `have_cheri_relocation` is a constant `false` upstream and both the PCC and DDC relocation paths hang off it, so the port folds them out instead of transplanting unreachable branches into a model with no DDC to relocate.
    * **The tag plane needs no new machinery.**

<a id="e3-merge-the-register-file-and-stand-up-the-tag-plane"></a>

#### e3 · Merge the register file and stand up the tag plane

**Archived estimate** · M0 · 0.5 h actual

**Original landing tier** · unrecorded

  * Merged integer/capability register views and installed a granule-keyed tag plane; integer writes clear authority. The build, 150 tests and four additional register/tag properties passed.

  * Finding: **the granule keying is the model's to do.**

<a id="e4-port-the-checks-pcc-and-sentries-and-the-trap-capabilities"></a>

#### e4 · Port the checks, PCC and sentries, and the trap capabilities

**Archived estimate** · M0 · 0.7 h actual

**Original landing tier** · unrecorded

  * Added PCC and data-authority checks, capability trap state and sentry-aware `mret`. The build, 150 tests and new trap/access properties passed.

  * Two findings.
    * **The transplant cannot delete DDC on its own schedule.** Hybrid mode and DDC therefore stay until M0.6f, which also sets that item's exit criterion: after the cut `riscv-tests` is not a corpus this machine can run, and the batch is gated on purecap test programs (M0.12) instead.
    * **Trap raising belongs in the postlude.** Checks read PCC in `core`, while trap raising calls the later-compiled exception machinery in `sys`. The three `ext_handle_*_error` hooks and two privilege-failure hooks therefore move to `postlude/cap_traps.sail`, where both are first in scope.

<a id="e5-port-the-instruction-surface-and-stand-up-the-differential-harness"></a>

#### e5 · Port the instruction surface and stand up the differential harness

**Archived estimate** · M0 · 3 h actual

**Original landing tier** · unrecorded

  * Ported the admitted ISAv9 instruction surface and established the differential harness. The build, 150 tests and ten new instruction properties passed; all 54 integer corpus members agreed for their first 97 records. That prefix did not establish full-program lockstep.

  * Four findings.
    * **The read path was discarding the tag.** e3 wired the granule-keyed plane into the write path, but `checked_mem_read` returned `default_meta` unconditionally (an upstream `TODO` about folding metadata across splits), so no capability could be loaded with its tag set; e5 is the first batch with an instruction that reads one.
    * **`lc` collides with `cbo.zero`.** The destination separates them here; the frozen dialect re-encodes this anyway (R-15-007), so the freeze owes a decision, not a repair.
    * **The two executors neither start at the same instruction nor report a register write at the same width.**
    * **`riscv-tests` cannot reach agreement past its own prologue, a fact about the corpus, not the transplant.**

<a id="m06f-re-parameterize-to-641-bits"></a>

### M0.6f · Re-parameterize to 64+1 bits

**Archived estimate** · M0 · 5 h actual

**Original landing tier** · unrecorded

  * Implemented the frozen 64+1-bit purecap format, permission lattice and split sentry roles; removed hybrid mode and DDC. The model properties and configuration checks passed. The legacy integer-addressed corpus was thereafter refused in full; purecap programs became the behavioral oracle.

  * Five findings.
    * **The exponent field carries the case flag, because the table leaves no bit beside it.**
    * **The byte-exact threshold the frozen widths deliver is 128 bytes and the padding above it is one part in 64 per side, and R-15-007c is amended to them.** Both are now model properties over an unaligned base, so a later change to the widths or the packing cannot move them silently, and every consumer moves with them: R-15-007e and R-15-007f's admissibility argument for the indexed load and store, which the narrower threshold **strengthens**, R-15-007k's relocated rounding, R-08-004b's closed bit budget, and the alternatives register's declined bounds-check elision.
    * **An integer register is 64 bits and an address is 36, so a register's integer reading is its whole 64 data bits, and R-15-007i is amended to say so.**
    * **The corpus goes with DDC, entirely, not family by family.**
    * **Membership is by enumeration, which reaches four instructions and one otype decision this item's own list does not name.** The same rule freezes the object-type space: three of sixteen codepoints are reserved, the unsealed one and **two** sentry edges, R-15-071's forward/backward split being a reservation in that space, not a later amendment to it.

<a id="m06g-add-profile-rows-absent-upstream"></a>

### M0.6g · Add profile rows absent upstream

**Archived estimate** · M0 · 4 h actual

**Original landing tier** · unrecorded

  * Added conditional moves, revocation filtering/bitmap, `fence.t`, indexed capability accesses, `cclear` and machine-level AIA pending state. The build, 43 properties and 15-member differential corpus passed.

  * Five findings.
    * **The revocable interval's width is the model's to bound and the covered union is a predicate, not a list.** So the plane fixes 4096 granules, `validate_config` refuses a composition that does not fit instead of letting its top granules fall silently outside the filter, and a second interval is a clause in `revocation_covered` rather than a mechanism, every consumer quantifying over the predicate.
    * **Deleting the AIA indirect interface is what puts the pending array in the address map.** Upstream an interrupt file exposes `seteipnum` to senders and leaves the pending bits to `miselect`/`mireg`/`mtopei`; with those excluded the array has nowhere else to be, and *software reads pending bits with ordinary loads* is R-15-065's own sentence.
    * **`fence.t`'s Sail content is the enumeration, not the barrier**: the flush set is one structure and this model has no store buffer, so the file carries why every other structure is absent from the set. Its reserved fields trap where `fence`'s are ignored, this instruction having no future extension to reserve them for.
    * **The generated test-matrix configurations are a second declaration of the platform**: two new keys broke the build at schema conformance on `rv64d_*.json`, not on the profile's own configuration; a key added to one and not to [config.json.in](../../model/config/config.json.in) is a build failure, not a divergence found later.
    * **The model's own harness runs under the generated *max* configuration, not the profile's**, so a property reading a configured policy is about the wrong machine: that a misaligned indexed load faults is the profile's answer, not that configuration's, which defers misalignment to the PMA. Profile-conditional behaviour belongs in the corpus.

<a id="m06h-add-the-three-bespoke-block-instructions"></a>

### M0.6h · Add the three bespoke block instructions

**Archived estimate** · M0 · 5 h actual

**Original landing tier** · unrecorded

  * Added `vmclear`, `creclaim` and `cbo.scrub` with their capability checks. The build, 46 properties and 17-member differential corpus passed.

  * Six findings.
    * **The vector gate is the class, not the context.** The first build gated on the second and failed its own decode assertion at a reset whose `VS` is `Off`.
    * **The scrub had to become an arm of the access type rather than a convention of its caller.**
    * **The welded block size stopped belonging to `cloadtags`.**
    * **`cbo.scrub`'s telemetry and fail-stop have no architectural state to hang on, and are not invented here.** The file records where each half lands: correction telemetry goes to the sentinel, a device and a core class, not a structure the scrubbing hart can read, so correction is invisible in the timing (R-15-179); and the fail-stop needs no new channel, the block read already returning `MemoryOpResult`, so a detection joins the path a PMA refusal takes.
    * **What the scrub *is* in an architectural model is the tag-preserving pass, visible only against the write path.** Hence a block operation of its own, not a load-and-store loop; [platform-scrub.s](../../corpus/platform-scrub.s) checks it by doing both to the same block.
    * **`creclaim`'s clear lands in memory where the load filter's lands in a delivered value**, the reclamation half and the containment half of one protocol: clearing a revocation bit puts the object back in service for the filter and does not for `creclaim`, the tag being gone from the granule, not from a value (R-08-007a).

<a id="m07-model-ztso-and-static-only-prediction"></a>

### M0.7 · Model Ztso and static-only prediction

**Archived estimate** · M0 · 3.5 h actual

**Original landing tier** · unrecorded

  * Fixed the model to Ztso and static-only prediction, with Ztso named in the attested devicetree. The build, 56 properties and 20-member differential corpus passed.

  * Five findings.
    * **The item's reach is small.**
    * **That trap is the profile diverging from the base ISA's semantics, not only its encoding, and it is a deleted rule, not an added check.**
    * **The drain condition reads the I and O bits directly as one mask per side, not as an arm of a 256-case lattice, which lets `is_fiom_active` go.**
    * **One enumeration member had been dead since c1 and nothing said so**, a defect class the narrowing removes rather than the one it found: `Barrier_RISCV_i` lost its only constructor site when `Zifencei` was excluded, and an enum member with no site is not an error in Sail.
    * **Static-only prediction adds no Sail at all; the model gains a citation.**

<a id="m08a-the-core-roster-and-the-class-table"></a>

#### M0.8a · The core roster and the class table

**Archived estimate** · M0 · 7 h actual

**Original landing tier** · unrecorded

  * Added composition-fixed core classes, datapath records and hart roster to the attested devicetree. The build, model properties, corpus and fourteen seeded configuration refusals passed. **K-60** holds the restated class geometry.

  * Seven findings.
    * **`mhartid` was a selector into a table that did not exist.** R-15-052b requires the reachable value space to be a composition-time constant fixed by the core roster, so a hart identity outside the roster is not a value the machine can present.
    * **The class table cannot derive the vector geometry, so the binding is a refusal.**
    * **The `Zvl` ladder stopped at 1024 and would have described a V-class build as narrower than it is.**
    * **The `cpu` node hardwired hart zero.** Both now follow `plat_hartid`; the label stays `CPU0`, being a DTS label, not an identity.
    * **The roster is one property, not sixteen nodes, and both halves of that are forced.**
    * **A devicetree source is a grammar, not a rendering, and `dtc` is what says so.**
    * **The tree outgrew the region it is written into and nothing said so, because the bound was on a path no ordinary run takes.** Three things follow: the ROM region is sized for the tree it holds, not left at upstream's spike-bare 4 KiB default, which no one budgeted, and the region's extent is the composition's to state; the per-class core count comes back *out* of the tree, a count beside a roster being one fact written twice in one attested artifact; and `model.py devicetree` now generates, compiles, and hands the blob to the emulator's own bound, not a second copy of it.

<a id="m08b-v-class-long-vector-datapath-and-per-element-capability-checks"></a>

#### M0.8b · V-class long-vector datapath and per-element capability checks

**Archived estimate** · M0 · 6.5 h actual

**Original landing tier** · unrecorded

  * Exercised the V-class configuration at VLEN=4096 and added masked-off element checks. The build, 68 properties and 23-member differential corpus passed, with the existing datapath and encodings retained. The emulator selects the geometry through its configuration file, and K-65 holds the shipped configurations against the primary.

  * Seven findings.
    * **The type-level configuration is compile-time for the provers and load-time for the emulator, and only the second half was written down.** It does not hold of the C++ lane, which takes no `--config` at emission: the emitted model reads the configuration when it loads one, and `sizeof(vlen_exp)` answers 8 or 12 according to which file it was handed.
    * **The model has one inactive-element mask and R-15-115b's obligation attaches to a third of it.**
    * **The model pads every masked-off access, not only the failing one, which is stronger than the requirement and is forced.**
    * **Two of the item's four requirements were already satisfied and nothing said so.**
    * **The extension-context dirty fired once per element and put the geometry into the commit trace.**
    * **`vlseg<nf>e<eew>ff.v` was a vector operation that was neither all nor nothing, and the register has since answered it: the form is excluded.** Its defined result on a fault past the first element was to trim `vl` and retire rather than raise, which R-15-039a's all-or-nothing rule does not admit.
    * **The assembler's vector rows needed one operand that is spelled by being absent.**

<a id="m08d-fec-and-keccak-units"></a>

#### M0.8d · FEC and Keccak units

**Archived estimate** · M0 · 11 h actual

**Original landing tier** · unrecorded

  * Added fixed-geometry LDPC/polar decoders and the frozen Keccak permutation instructions, with profile bindings and bounded execution. The build, 84 properties, differential corpus, geometry refusals and NIST-vector checks passed.

  * Eight findings.
    * **The gate is the class *and* the context, and M0.6h's answer is right for its instruction and wrong for this one.**
    * **No row enters the extension registry, and that is the requirement.** `hartSupports` builds the generated `riscv,isa` string and `riscv,isa-extensions` array, so an `Ext_Zvknhk` row would have an **attested** artifact name a standards-track extension this machine does not implement, RVG-84 not having ratified.
    * **R-15-057a's `Zvl128b` mandate is unreachable, and the model is correct either way.**
    * **The two defects the known-answer vectors found were both transcriptions.** A known-answer vector says *wrong* and a structural property says *why*, and a test file does not get to choose the order between them.
    * **Where this model stops on the FEC half is correction, for the reason `cbo.scrub` stops at the syndrome.**
    * **The corpus found an encoding defect the harness structurally cannot.** A hand-written `vse64.v` merged the `rs1` and `funct3` nibbles and named `c11` where it meant `c10`, an uninitialized register whose untagged value faulted the access. A `$[test]` calls `execute` on a decoded instruction and so never sees a mis-encoded word.
    * **A property that saves a list register and restores it by assigning the saved binding does not restore it, and only the harness's per-property reset hides that.**
    * **The refusal set is one-directional, because the symmetric one would have refused every composition in this tree.**

<a id="m09-add-documented-timing-annotations"></a>

### M0.9 · Add documented timing annotations

**Archived estimate** · M0 · 5 h actual

**Original landing tier** · unrecorded

  * Authored the operation-class timing table in [timing.sail](../../model/model/core/timing.sail) and configuration checks; **K-63** validates model requirement citations. The build, model properties, corpus and seeded refusals passed. The model executes no cycles: this item supplies timing declarations, not measured latency qualification.

  * Six findings.
    * **The contract is the signature, not a comment beside it.** `timing_cycles` takes an operation class and no operand, register, address or prior state, so nothing can enter it. That is data-independent latency in a model that executes no cycles (R-15-053, R-15-095): a future consumer wanting an operand shows up as a changed signature.
    * **The scalar table is one table because the front end is one front end.**
    * **The table is deliberately not in the attested devicetree, and R-09-007 is why.**
    * **The crown-jewel row does not move, and `qualified` keeps that honest.**
    * **The membership rule this item set out to owe cannot be written without becoming the defect it would catch.** 11 register entries say an operation is one entry in the timing-annotated model, and holding that set against the table needs a mapping from each entry's prose to a class member, a third copy of the correspondence; a body-pattern selection returns two of the 11, the register stating one obligation in five wordings.
    * **The gap nobody had named is that the model's own citations reached no rule at all.**

<a id="m010-generate-and-freeze-the-c-class-golden-emulator"></a>

### M0.10 · Generate and freeze the C-class golden emulator

**Archived estimate** · M0 · 2 h actual

**Original landing tier** · unrecorded

  * Generated and froze the C-class executable ISA reference at `abcc685` under Sail 0.20.2. Its revision identity, 62 model properties and 21-member corpus passed validation.

  * Four findings.
    * **The reference could not name itself, and nothing said so.** `execute_process` runs in the current binary directory by default, and an out-of-tree build directory is not a repository, so `git describe` exited 128 and every emulator this tree ever built stamped itself `unknown commit`.
    * **The exit criterion had to be re-read, because the suite it names is one this machine cannot run.**
    * **The stamp is set at configure time and the working tree decides it.** `reference` prints the dirty marker rather than refusing it, a gate that failed on an edited tree being a gate that gets turned off; it refuses an **unknown** revision, the state this item closed.
    * **`--version` still reports upstream's release number, and that is right.** 0.13.1 is a true fact about the lineage this tree was curated from, and the model's own identity is the revision `--build-info` carries beside it.

<a id="m011-define-the-profile-freeze-measurement-contract"></a>

### M0.11 · Define the profile-freeze measurement contract

**Archived estimate** · M0 · 2.5 h actual

**Original landing tier** · unrecorded

  * Authored the [profile-freeze measurement contract](contracts/freeze-measurement.md), including corpus, composition recipe, decisions, thresholds, provenance and report predicates. It requires measured encoded bytes, dictionary reselection per variant and a closing pass at the admitted configuration; measurement execution belongs to its consumers.

<a id="m012-version-the-differential-corpus-and-capability-trace-schema"></a>

### M0.12 · Version the differential corpus and capability trace schema

**Archived estimate** · M0 · 7.5 h actual

**Original landing tier** · unrecorded

  * Versioned the [purecap differential corpus and capability trace schema](../assurance/differential-corpus.md), with an in-tree assembler and image composer. The landing build, model properties and eleven-member corpus passed; later members retain their own evidence. [Corpus limits](../assurance/differential-corpus.md#7-what-the-corpus-cannot-exercise-yet-and-why) remain explicit.

  * Two findings.
    * **A fetch of an instruction wholly inside PCC's bounds raised a length violation**, which `cap-control`'s bounded sentry entry found on its first run. The profile excludes `C` and fixes ILEN at 32, so `min_instruction_bytes` is four; it does not adopt `Ziccif`, so a fetch still splits into two 16-bit granules; and the per-granule bounds check asked for a whole instruction from the *second* granule, two bytes past the instruction.
    * **The store-side root arrives in the link register**: reset hands `c1` the root data capability and `c1` is `ra`, so a program that calls overwrites its own authority. Every corpus member therefore opens by moving it to `c8`, and §3's composed initial distribution is where that stops being the program's problem.

<a id="m013-two-geometry-cbo-block-size-constraint"></a>

### M0.13 · Two-geometry CBO block-size constraint

**Archived estimate** · M0 · 4.5 h actual

**Original landing tier** · unrecorded

  * Authored the [welded block-size constraint](../hardware/block-geometry-constraint.md) against capability-granule and ECC-payload geometry. **K-57** holds restated sizes to their owners. Six constraints were derivable and six still owed physical or producer inputs; block-size selection remained a separate decision.

  * Five findings.
    * **The item cannot evaluate its own output, and saying so is the result.**
    * **The first-class half is computable now, and it turns on a ceiling the destination register sets.**
    * **The declared 64 bytes is interior to that set, which makes the owed rows the interesting ones.**
    * **Holding the number meant letting one rule read the model, which the selftest's sandbox had made impossible.**
    * **Two of the four sites had no assertion behind them.**

<a id="m014-two-latency-classes-in-the-sail-model"></a>

### M0.14 · Two latency classes in the Sail model

**Archived estimate** · M0 · 5 h actual

**Original landing tier** · unrecorded

  * Added both fixed-latency memory classes to the Sail platform and attested devicetree, with configuration refusals. The model build, properties and corpus passed; physical qualification remains separate.

  * Five findings.
    * **The record is symmetric and the machine is not, and the validator holds the difference.** They are declared zero there under the model's zero-is-absent idiom and the validator refuses anything else, so a composition cannot declare a refresh deadline over a latched array.
    * **The retention corner is two fields because only one of them is ever read.** R-15-247m states it as a measured interval, not a point, and R-15-247c consumes retention by the refresh deadline alone, so a mean with a tolerance would invite the ceiling into a guarantee.
    * **There is no separate fetch constant to declare.**
    * **A placeholder nothing distinguishes from a measurement becomes an input, so the qualification state is attested.**
    * **The corpus member is a set of claims that nothing is observable, which is what makes it worth running.**

<a id="m015-capacity-placement-and-bank-checks-in-register-tooling"></a>

### M0.15 · Capacity, placement, and bank checks in register tooling

**Archived estimate** · M0 · 2.5 h actual

**Original landing tier** · unrecorded

  * Added tag-plane arithmetic, capacity/bank declarations and complete two-class placement checks. **K-54**, **K-55** and **K-56** hold their respective owners; checker mutations and typechecking passed. The bandwidth comparison remained unavailable without its producer operands.

  * Five findings.
    * **The first rule found a real disagreement on its first run.**
    * **The clause the item asks for has no operands, so the bank-count half ships as a booking, not a comparison.** *A stated island bandwidth ceiling its bank grant cannot deliver fails the pass* needs two figures and only the count is stated, a placeholder while `qualified` is false on both classes. The ceiling is not a figure: R-15-247p makes it fixed by the TDM schedule and the bank binding, so it is an output of the count under search times a per-bank width M0.8 owes and a slot share M1 owes, and R-15-228a forbids the memory plan from producing it.
    * **The tag plane is one field read five ways, so it is one rule.**
    * **`compounds` stopped being about one document; only the group's name survived the widening.**
    * **The placement is held total over the charge, not over its own words.**

<a id="m016-refresh-and-discharge-sequencer-in-the-sail-platform-model"></a>

### M0.16 · Refresh and discharge sequencer in the Sail platform model

**Archived estimate** · M0 · 5.5 h actual

**Original landing tier** · unrecorded

  * Modeled fixed-cadence refresh and bank-staggered exit discharge in [memory_sequencer.sail](../../model/model/sys/memory_sequencer.sail), with a requester-refusing MMIO window. The build, properties, corpus and seeded configuration refusals passed. Charge retention and physical discharge remain outside the model.

  * Six findings.
    * **The discharge needed no mechanism of its own.**
    * **A window that refuses and a window that is absent are different facts, and only the first can be stated by claiming the address.**
    * **Refresh and discharge are modeled differently on purpose, only one having architectural content to execute.** A refresh restores a charge this model does not represent and disturbs nothing observable, so what it can get wrong is the cadence, and the model carries the deadline arithmetic and a refusal. The retention floor is multiplied up into cycles, not the sweep divided down into microseconds: that needs no runtime divisor and rounds nothing, where the other direction could round a cadence into a compliance it does not have.
    * **The unit of work is the bank because the walk over the banks is R-15-198's**, power and reset sequencing being one composition-time sequence table executed by the RoT firmware as the only sequencer. That also keeps the exit path a property, not a measurement: a composed bulk domain is gigabytes, and a whole-domain pass is an emulator run, not a `$[test]` assertion.
    * **The fail-stop's negative reading has no source in a valid composition.** The model holds the **shape**: read once after a fixed worst-corner dwell with no poll and no retry, over a real architectural latch, not a fault-injection register. A machine that can leave charge behind joins that read as a case, not a mechanism.
    * **One validator arm was dead the moment it was written, and running the seeded refusals found it.** `config_is_valid` short-circuits and the class record's own check refuses a zero bank count first, so a second message saying the same thing is a branch no configuration reaches; that arm has to be the arithmetic's precondition, an early return, not a refusal.

<a id="m017-per-class-bank-count-dse-with-droop-as-a-hard-constraint"></a>

### M0.17 · Per-class bank-count DSE with droop as a hard constraint

**Archived estimate** · M0 · 8 h actual

**Original landing tier** · unrecorded

  * Authored the [bank-count exploration contract](../hardware/bank-count-dse-contract.md) and symbolic report. **K-58** holds its declared point and qualification bindings. Eight of eleven candidates passed shape constraints; none was admitted because required physical coefficients were missing.

  * Six findings.
    * **The search cannot be run: every coefficient that would make it a search is missing.**
    * **The declared count is one doubling from the only shape constraint that can fail.**
    * **The hard constraint's asymmetry is what the rule protects, and it fails silently.** A pruning predicate with no operands admits everything or nothing depending on how it is written, and what changes that is a coefficient quietly acquiring a value. So K-58 reads the coefficient table's status column against the composition's qualification flag in the direction that bites: while the class is unqualified the two pruning symbols must be pending, a droop envelope with operands meaning a macro had been measured.
    * **The estimate document disqualifies its own figures as inputs here.** [performance-estimates.md](../performance/performance-estimates.md) carries a read energy of 0.1 to 0.5 pJ/bit and closes that row by saying every figure in it is an order-of-magnitude estimate over a retention corner spanning a factor of sixty and is not a freeze input.
    * **Holding the number meant one more model file inside the checker's reach, and the carve-out moved to where it can be seen.**
    * **R-15-108's parameter list was short the per-class bank count; that question is now answered.**

<a id="m018-retire-the-first-party-test-harness"></a>

### M0.18 · Retire the first-party test harness

**Archived estimate** · M0 · 3.5 h actual

**Original landing tier** · unrecorded

  * Retired the first-party test harness and its redistributable dependency surface, retaining the generated and differential validation routes. Its stock tests were unrunnable on the frozen profile. K-80 held the retained licence texts to their recorded locations.

  * Three findings.
    * **The RV32 half was broken at build, not dormant, and no gate could see it because the option is off.** Half the harness depended on a file no rule produces, so `-DFIRST_PARTY_TESTS=ON` failed at `configure`, not at a test, and the XLEN loop was removed here, not upstream.
    * **The deletion costs the checker a sixth of what it reads, and its subject does not move.**
    * **`model/.github/` stayed byte-identical to its pin here and I8's enumeration grew by one, and S3 has since answered it: the tree is deleted.**

<a id="m019-land-the-vector-fp-forks-decided-residue-and-name-zvfbfmin-in-the-model"></a>

### M0.19 · Land the vector-FP fork's decided residue and name `Zvfbfmin` in the model

**Archived estimate** · M0 · 2.5 h actual

  * Applied the decided vector-FP encoding residue and named `Zvfbfmin` in the model. The landing behavioral checks passed; this supplied no broader upstream re-pin qualification.

  * Landed: Tier A.

  * Six findings.
    * **The corpus assembler never carried a vector-FP row, so the follow-through the deletion was expected to owe did not exist.**
    * **K-66 measures the strike it cannot catch.** Its two model-side readings each fall by exactly two while its verdict is unchanged, §6 spelling these forms in prose where the rule reads rows.
    * **The profile contradicted itself about the fork inside one section, and the amendment created it.** §6's account of what the first fork costs at the instruction level said the profile keeps every one of those encodings and re-homes the operand instead of deleting the forms, which the paragraph four below it, added by the same amendment, had already falsified.
    * **M0.6c's c4 carried the same claim and its own bullet already refuted it**, *the vector unit keeps every floating-point form it had* standing beside *three encodings the freeze can reclaim rather than a curation batch's call*; this item is that reclamation for two of the three, and c4's sentence is repaired where it stands.
    * **`Zicclsm` is `Zbc`'s unrecorded sibling.** R-15-048a excludes it by name, `Ext_Zicclsm` sits in the isa-string roster with its key false in all three shipped files, so its exclusion is likewise a key, not a shape of the model, and it has no instruction file of its own to record the disposition in.
    * **Nothing left with the two clauses, each candidate checked against its callers by name.**

<a id="m020-close-the-fetch-paths-instruction-length-decision-and-the-harnesss-restore-idiom"></a>

### M0.20 · Close the fetch path's instruction-length decision and the harness's restore idiom

**Archived estimate** · M0 · 2.5 h actual · agent-parallel

  * Closed fixed-width instruction fetch and the harness restore idiom against the frozen profile. Model behavioral checks passed. The lane's checker had arithmetic drift, so its selftest supplied no mutation verdict; integration repair remained the integrator's.

Calibration: no original estimate was recorded; excluded from the fit.

  * Landed: Tier A. It changes what the machine does with a word, it deletes decode surface, and it moves two findings landed items recorded (third and fourth findings), so it is read whole, not spot-read.

  * Ten findings.
    * **The fetch contradicted the two checks above it inside one function.** It asked PCC for `min_instruction_bytes`, which is four because ILEN is 32, refused a PC that is not four-byte aligned because instructions are 32 bits wide, and then derived a second, shorter length from the word it had just authorised four bytes for.
    * **The packet was right and the trace was wrong, the direction S11's finding could not take.** `mtval` carried the halfword too, the same defect where a program, not a rig, can see it.
    * **What decides the boundary of the deletion is which act killed the construct, not that it is dead.**
    * **F-081's claim is false and only running it could say so.** The restore by assignment is exact: a Sail list is reference-counted and `COPY` increments before it kills, so the saved binding *aliases* the register instead of copying it, and the two are one chain the restore cannot lose.
    * **The emitted `cons` overwrites its destination without releasing what it overwrote.**
    * **`cap-trap`'s own trap count was stale in two artifacts and in two directions before this item touched it.**
    * **The `$[test]` harness cannot reach the fetch at all.** That sharpens M0.6g's split, which was stated for the configured-policy case: there the harness reaches the code and answers about the wrong machine, and here it does not reach the code.
    * **M1.4-prime's corpus-image criterion cannot tell a member that grew from an encoding that moved**, its subject being the encoder and its input being the corpus, so the first edit to any member reds it and its own instruction is never to repair a red run by rerecording. What admits a rerecord is measuring the old figure back: assembling the corpus with the changed member's pre-change source under the *current* encoder reproduces the transcribed 55,992 bytes and digest exactly, so the delta is this member's alone and no encoding moved. **The delta is also not the instruction count it looks like**, and the criterion's figure is an image total, not a text total: the four added statements assemble to five words and twenty bytes of `.text`, of which the image shows sixteen once the padding to the next section's alignment absorbs the rest.
    * **A lane that may not run `--fix` cannot run the mutation selftest at all.** Every landing moves the hours and the findings totals, so `check.py` is red until the arithmetic is rewritten, and the selftest's baseline *is* `check.py`: it reports `the unmutated sandbox does not pass, so no case can decide anything` and runs no mutant.
    * **The revision stamp's dirty marker decides nothing on this lane, and the two sides of it disagree.** Which side is right about the tree is not determined here and no cause is asserted; what is measured is that the marker beside a revision figure is not evidence the tree was edited, the half of M0.10's dirty-checkout finding a reader would otherwise take it for.

## M1 · Toolchain spine (incl. the CHERI-CompCert prerequisite)

<a id="m11-locate-and-pin-secomp2cheri"></a>

### M1.1 · Locate and pin SECOMP2CHERI

**Archived estimate** · M1 · 0.5 h actual

**Original landing tier** · unrecorded

`upstream/SECOMP` is pinned at `5c20b839`, the SECOMP2CHERI/CCS artifact carrying CompCert 3.17. The [licence record](../../THIRD-PARTY.md) binds the pin's non-commercial core terms; the gitlink conveys no source files.

The compartment front/middle end is a reference, with unfinished top-level integration and admitted stacking work. Its CHERI backend is incomplete, unverified and unintegrated, with ISAv8-lineage assumptions that differ from the frozen purecap profile. M1.2 owns measured usability and the backend decision; the stated upstream tool requirements alone supply no build evidence.

<a id="m11a-decide-the-compiler-provenance-fork"></a>

### M1.1a · Decide the compiler-provenance fork

**Archived estimate** · M1 · 1 h actual

**Original landing tier** · unrecorded

The compiler remains a contained build-time producer and is never redistributed. This reversible choice preserves [COPYRIGHT.md](../../COPYRIGHT.md)'s distribution map but forfeits a third party rebuilding the image from source and leaves the bootstrap/validation-instrument claim dependent on it. Obtain-terms and route-around alternatives remain open; reassessment is tied to whether third-party rebuilding becomes load-bearing at M1.2's midpoint.

The [pin licence reading](../../THIRD-PARTY.md) places the verified/backend passes outside the dual-licensed subset; stock CompCert retains the same restriction. CompCert terms and SECOMP contributions require distinct authority if both are acquired. VST's non-dual-licensed concurrency tree can reintroduce the restriction, so its opam distribution is the accepted acquisition route. Containment was re-weighed after the incomplete/vacuous CHERI backend measurement and retained; no terms were inferred from lineage.

<a id="m11b-decide-the-backends-start-from"></a>

### M1.1b · Decide the backend's start-from

**Archived estimate** · M1 · 0.4 h actual

M1.2 authors the purecap backend over stock CompCert RISC-V; `upstream/SECOMP` remains a compartment-layer reference. The CHERI pin's step relation is vacuous, its semantics is not integrated with CompCert and its incomplete/admitted instruction work requires replacements rather than parameter changes. Stock RV64 is closer to the frozen static-frame, exact-narrowing profile.

This technical decision preserves M1.1a's containment restriction. Deferred robust-preservation work must join SECOMP's front/middle end to the authored backend; its compartment recomposition, blame and back-translation remain potential inputs. The measured width edit in the rejected tree supplies evidence rather than a transferred patch.

  * Landed: Tier A.

<a id="m12-author-the-purecap-backend-over-compcerts-risc-v-one"></a>

### M1.2 · Author the purecap backend over CompCert's RISC-V one

**Archived completion**

The contained scalar backend starts from the pinned SECOMP `riscV/` tree and retains its compartment layer. The accepted children supply capability representation, tagged memory, permission and object types, typed calls and frames, and exact narrowing. The rebuilt backend compared generated C with Sail and ran the same component through host Wasm and purecap. Typed instruction output feeds the in-tree assembler. [Accepted compiler campaign](#m12f-close-the-acceptance-loop-both-ends) · [Start-from comparison](#m12a-re-baseline-the-delta-against-stock-compcerts-risc-v-backend)

Q39 owns locked producer qualification. M1.3 owns broader target support, M1.8b owns emission provenance for the profile-freeze sweep, and U-25 owns the robust-preservation criterion. The compiler remains in the separately licensed contained repository. [Compiler provenance decision](#m11a-decide-the-compiler-provenance-fork) · [Proof map](../assurance/unassigned-proof-map.md#7-the-next-slices)

* Two findings.
  * **F-520.** The pinned SECOMP security layer lacks checked robust preservation. U-25 owns the comparison and refuses the inconsistent recomposition/link premises and uses of the admitted `step_fix_fix`. [SECOMP proof-reuse disposition](../assurance/proof-reuse/languages.md#secomp-robust-preservation-components-with-an-unfinished-join)
  * **F-521.** Historical contained builds used unlocked Coq 8.20.1, OCaml 5.4.0 and Menhir 20260209. The recorded compiler manifest omits their executable identities. Q39 owns the locked build and qualification, and the source backup decision belongs to the user. [Findings register](../assurance/findings-register.md)

Landed: Tier A for the finite scalar development boundary.

<a id="m12a-re-baseline-the-delta-against-stock-compcerts-risc-v-backend"></a>

#### M1.2a · Re-baseline the delta against stock CompCert's RISC-V backend

**Archived estimate** · M1 · 3.1 h actual · agent-parallel

The re-baseline reads `riscV/` at SECOMP pin `5c20b839`, a compartment-modified backend rather than a pinned stock release. Capability storage, permissions, tagged values, sealing and sentries must be authored; the uninitialized/frontier and invalid register conventions of `cheririscV/` disappear with that tree. Float-bank deletion is larger in RISC-V, and frame carving remains an OCaml expansion requiring capability operations and exact bounds.

CompCert's block-addressed semantics can remain: physical flattening belongs to the composer, globals already allocate before execution, static frames replace activation allocation, and forbidden heap builtins are separate table arms. Capability values/tagged memory belong to the `common/` seam, which the original child allocation omitted. The licence split places that seam in the dual-licensed subset and the backend outside it; using SECOMP-modified bytes also retains its contributor boundary.

No compiler source was authored or incorporated. Every axis was traced to its owner; containment was re-derived from the pin's licence. The re-price was declined: removed start-from defects and newly identified unpriced memory work do not translate line counts into attended effort. Existing midpoints/ranges stand with a qualified floor, and the bootstrap reassessment trigger is not reached.

  * Eight findings.
    * **The pin's RISC-V backend is compartment-modified, not stock**, with two admitted compartment-layer lemmas.
    * **Five axes have no counterpart in that backend.** Removing the rejected tree's defects does not price the remaining authoring.
    * **The register axis changes direction.** The rejected register defects disappear while scalar-FP deletion is larger.
    * **The block model survives.** Physical addresses belong to composition; frame placement and forbidden heap builtins are distinct from the memory type.
    * **Capability values and tagged memory require a `common/` fork**, absent from the original child allocation.
    * **The licence split crosses the delta.** The backend is non-commercial-only; the memory seam is dual-licensed.
    * **Frame carving is expanded in OCaml outside the verified pipeline**, and every derived narrowing must be exact.
    * **Start-from size is not work cost.** The measurement changes the estimate's standing without supplying a new midpoint.

  * Landed: Tier A.

<a id="m12b-author-the-capability-type-the-merged-register-file-and-the-width"></a>

#### M1.2b · Author the capability type, the merged register file and the width

**Archived estimate** · M1 · 6 h retained estimate, actual n/a · agent-parallel

The accepted backend-local representation at contained `a826d5f17bb09742940cb66f7c986c55ccfbf6de` supplies the frozen capability encoding/round trip, merged integer-capability registers and scalar-FP instruction refusal. The capability value/memory carrier remains M1.2g's scope.

A fresh source-only build compiled every registered proof module, extracted and linked `ccomp` with unchanged admit census. The independently reviewed [assembly comparator](comparisons/compiler-assembly.md) found all nine fresh FP-free source pairs equal, exempting only exact compartment metadata identifiers. Six historical sources were retained verbatim; three reviewed replacements exercise missing loop/call, variadic and memcpy cases. This does not claim equality of lost historical outputs. Scalar-FP refusal writes no assembly; integer capability-printer smoke succeeds.

The recomposition repair retains statement blocks/admit baseline. `common/` is unchanged; the sole `cheririscV/` difference removes an unreachable wildcard. The 2026-09-15 closeout added no compiler replay. F-319 leaves float-memory lowering to M1.3; source values, frames and target acceptance retain their owners. Evidence remains in contained `test/verifiedos-m12b/` and `/root/build/m12b-clean-20260912-closeout`.

  * Eight findings.
    * **Float-bank deletion breaks recomposition proof branches and positional inversions.** The focused repair and fresh full build close that failure.
    * **An unreachable `cheririscV/` wildcard becomes a redundant-pattern error** when float registers disappear; its deletion is the admitted exception.
    * **Raw `-S` byte identity fails through compartment metadata and allocator changes.** The reviewed comparison contract identifies the accepted relation and fresh corpus.
    * **Float-typed values can pass through integer registers but cannot load, store or spill.** M1.3 owns memory lowering.
    * **The constructor census counted uses, not deletions.** One float-naming instruction remains with a narrowed destination.
    * **The changed type/register convention would be unsound on RV32.** Configure now refuses that target.
    * **Definition shape affects proof automation.** Making `destroyed_by_op` reducible required removing tactic steps already closed by conversion.
    * **An empty `FILES` census can look successful.** Fresh acceptance checks a nonempty, uniquely resolved manifest and every expected object.

Calibration: original midpoint 6 h, range 4–8, class X; retained planning weight, cumulative actual n/a. Historical repair, shared integration and review intervals are unrecoverable; partial/build durations supply no measured actual or calibration pair.

Landed: Tier A. The technical acceptance and unavailable-actual accounting are reviewed judgments. The settled integration batch supplies the host validation; no repository rule replays the historical contained compiler campaign.

<a id="m12g-author-the-capability-value-carrier-and-the-tagged-memval-in-common"></a>

#### M1.2g · Author the capability value carrier and the tagged memval in common/

**Archived completion**

The contained capability carrier and tagged block-memory representation satisfy the selected scalar scope through [inhabited logical-memory qualification](#m12g-i-exercise-inhabited-capability-memory-semantics) and [source-value and emitted-memory integration](#m12g-ii-integrate-capability-values-with-source-operations-and-emitted-memory-traffic). Their actual source operations, typed memory injection and physical byte/tag effects join the [integrated backend comparison](#m12f-close-the-acceptance-loop-both-ends).

The retained source/memory receipt SHA256 `0b996e6cb93cbb97b9baa343dd077554a1d3f074b29c4dbca8fa985b424544c1` reports successful compilation, recursive kernel checking and its named-theorem assumption audit. Its scope is separate from Q39's whole-environment audit. Validity, initialization, lifetime and placement remain premises; pass-level preservation remains R-05-024's deferred obligation. Heap allocation, legacy `cheririscV/` allocation constructors and non-RV64 consumers remain outside the qualified scalar build.

* Finding: **At the pin `common/Events.v` declares the axiom `ec_public_first_order`, which implies `False` and which nothing uses.** An unused axiom is invisible to `Print Assumptions` on the compiler's theorems and appears only in a whole-environment summary such as `coqchk -o` (`rocqchk -o` from Rocq 9); [SECOMP#27](https://github.com/secure-compilation/SECOMP/pull/27) removes it with the one definition only it uses. M1.2b left the contained `common/` unmodified and this item's children edit it, so whether the contained file still declares the axiom is unread here. The retained receipts do not read the whole environment: their kernel steps run `coqchk` without `-o`, and their assumption readings are per theorem. Open: Q39 reads the contained `Events.v`, removes the axiom as #27 does where it stands, and states each contained proof receipt's audit scope. F-522.

Q39 retains the locked rebuild, complete environment qualification and interrupted-candidate decisions. The child entries own their detailed evidence, actuals and retained planning weights.

Landed: Tier A, by the integrator's full read and independent review of the child predicates, retained source/memory evidence, integrated backend join and audit limits at `56b0f672`. The settled documentation batch supplies the required public hosted handoff.

<a id="m12g-i-exercise-inhabited-capability-memory-semantics"></a>

##### M1.2g-i · Exercise inhabited capability-memory semantics

**Archived estimate** · M1 · 0.7 h actual · agent-parallel

Contained `4edef3bc2daa75e24c94abb9557c6ed28aa40495` qualifies [inhabited capability memory](contracts/compiler-prerequisites.md#1-inhabited-capability-memory). Generated specimens use allocated memory and actual access decisions. Supported chunk pairs preserve complete values; overlap, destructive writes, restoration, alignment and malformed-fragment cases establish their explicit outcomes. Incomplete encodings yield integer zero or `Vundef`, never a capability.

The final campaign passes 429 propositions, recursive `coqchk` and three false well-typed equality controls. Receipt SHA256 is `e8099cb232686a80d8fa0bc971c46bb28bed8e2601108afed65a66cf94e2db7c`; retained proof/log roots are `/root/build/lane-easy-m12g-20260920/acceptance` and `/root/logs/carrier-acceptance-easy-m12g-20260920`. Source identities were independently checked. The immutable foundation also passes proof, extraction and compiler build.

Four audits are closed; other propositions use only the inherited `Archi.ptr64`, classical, functional-extensionality and classical-real assumptions. Target statements quantify over `Archi.ptr64 = true`, bound to RV64 extraction/configuration; no new axiom asserts it. No production source/admission is added. Unsupported capability addresses, casts and arithmetic still refuse. Source execution, emitted traffic and Sail tag-clear refinement remain later joins.

The settled host batch is recorded by `out/compiler-prerequisites-final-gates.json` at base `a40f9e489ed50ee0bcfee080acf06b34489ada5f` plus its documented integration changes. Host validation does not replace the separate contained proof/kernel/oracle/build predicates.

Recorded actual: 0.7 h agent-parallel, including integrated review; initial scouting is excluded.

Landed: Tier A, by the integrator's full read of generated propositions, access
proofs, inherited assumptions, destructive controls, receipts and scope limits.

<a id="m12g-ii-integrate-capability-values-with-source-operations-and-emitted-memory-traffic"></a>

##### M1.2g-ii · Integrate capability values with source operations and emitted memory traffic

**Archived estimate** · M1 · 7.5 h retained estimate, actual n/a · agent-parallel

The contained scalar compiler implements the [source-value contract](contracts/compiler-source-values.md) through source operations, typed memory injection, byte/tag effects and emitted traffic. Object, code and nominal-grant identities remain bound to supplied/derived capabilities. Recursive checking passes the owned propositions and exact inherited APIs, with no new axiom or admission.

The accepted compiler is `d1d70bd80a7d11841bab1dc87fd2a3a7b2efb063`, executable SHA256 `0c9e63e5fe6759852d2b533daf71f818b3b4288f91b9d811b8abced2a8459af3`; the completed build/owner inventory preserves that executable and earlier immutable receipts. The recorded Sail build, sources, assembler and selected scalar header are joined to original/preprocessed C. Positive source/interpreter/target campaigns pass; destructive byte and copy-store controls execute and are detected, clearing the affected tag while preserving adjacent capability state. No survivor or stillborn result is counted as a kill.

Pointer equality with differing bounds, cursor/null observations, typed copies and precise source refusals have separate checked populations. Primitive externs use the composition-parameterized relation, not ordinary C-interpreter semantics. M1.2d-ii/M1.2e-ii supply call, installed-authority and narrowing joins. Validity, initialization, lifetime and placement remain premises; universal pass/Sail simulation, arbitrary-context preservation and the Gallina-component comparison retain their owners. Detailed sources, build products and campaigns stay contained.

Retained: [`/root/logs/compiler-unblock-integration-20260921/source-handle-final-1/result.json`](retained-evidence/root/logs/compiler-unblock-integration-20260921/source-handle-final-1/result.json); receipt SHA256 `0b996e6cb93cbb97b9baa343dd077554a1d3f074b29c4dbca8fa985b424544c1`.

Calibration: original midpoint 7.5 h, range 4–11; retained planning weight, cumulative actual n/a. Interrupted history/shared integration lack complete per-item intervals; gate durations do not replace them.

Landed: Tier A, with final hosted validation pending at publication, by the integrator's full read of the source and memory relations, actual compiler path, decisive controls, inherited assumptions, source/build bindings and acceptance limits. Validation uses hosted Windows and Ubuntu Host CI and the hosted Guest CI model, proof and RTL sweep; compiler-specific checks stay separate because their sources are contained. The public model and proof evidence is shared with M1.2d-ii.

<a id="m12c-author-the-permission-lattice-and-the-otype-space"></a>

#### M1.2c · Author the permission lattice and the otype space

**Archived estimate** · M1 · 7 h retained estimate, actual n/a · agent-parallel

Permission expansion/narrowing, the object-type space and sentry-role lemmas agree with their [Sail owners](../../model/model/core/cap_common.sail) at contained `5ef8b929cea56f941aad514a072d87dc064d9759`. Fresh vectors cover every permission codepoint, mask and object type. Focused kernel recheck and closed assumption audits pass with unchanged admit census. A combined build checks registered modules, extracts interfaces and links `ccomp`; integer smoke succeeds and scalar FP refuses.

This accepts helper authoring with M1.2b's representation prerequisite, not instruction-execution differential. A no-link jump admits either sentry; a linking call only a forward sentry. Carrier, frame, narrowing-emission and target integration remain separate. The 2026-09-15 closeout adds no contained replay; evidence remains in the contained repository and `/root/build/compiler-helpers-20260912-a`.

Calibration: historical midpoint 7 h, range 4–10, class X; retained estimate, cumulative actual n/a. No historical work interval is recoverable; this review/build duration supplies no measured actual or calibration pair.

Landed: Tier A. The helper acceptance is read against its model owners, and the settled integration batch supplies the host validation. No new contained compiler replay is claimed.

<a id="m12d-author-the-frame-layout-and-the-calling-convention-against-the-slot-plan"></a>

#### M1.2d · Author the frame layout and the calling convention against the slot plan

**Archived completion**

The [scalar ABI](contracts/purecap-abi.md) is realized at the selected bounded acyclic scalar composition. [M1.2d-i](#m12d-i-locate-lost-capability-kinds-and-state-the-lowering-prerequisites) identifies the kind-loss boundary and assigns the required interfaces; [M1.2d-ii](#m12d-ii-realize-typed-frame-call-and-primitive-lowering) carries typed kinds through actual compiler passes and emits frames, spills, stack arguments, sentry calls and exact-profile primitives. Its target, installation, cleanup and recursive retirement evidence supplies the accepted boundary joins. [M1.2f](#m12f-close-the-acceptance-loop-both-ends) closes the integrated generated-program, final-image narrowing and source-bound component comparisons at its recorded scope.

The target receipt SHA256 `02e4ad3a9b93a9cc14fb2d8e19827c33bd75ea0abac4a7781f1b0445354b6ce0` reports successful Sail execution. Cleanup receipt SHA256 `4cfd7a477e16fe0202ab1ca176ee9788c0eb737edae688f228756d60ba75c45a` and retirement receipt SHA256 `5a81cdd7b634095107dacbc702c8617b6cc52bf08f2d6a9a871481d672724027` record successful recursive kernel checking. The child entries own the replay paths, assumptions, controls, source identities and planning weights.

Installed-writable-authority, machine-correspondence and return-copy-confinement premises remain explicit. Production floating/vector/variadic conventions, universal compiler/Sail refinement, repeated activation, arbitrary future writes, physical timing and downstream authenticated installation retain their existing owners. The printer and allocator findings below retain Q39 and their conditional owner.

* Two findings.
  * **At the pin `riscV/TargetPrinter.ml` has no arm for `Pld_arg`, the load `Asmgen` emits for `Mgetparam`'s read of a stack-passed parameter, so `ccomp` fails with `Failure "not implemented"` on any function that reads one.** [The purecap ABI](contracts/purecap-abi.md) passes argument 8 and later in stack slots, a function with twelve pointer arguments meets the same failure in M1.2's `-S` baseline above, and [SECOMP#31](https://github.com/secure-compilation/SECOMP/pull/31) adds the arm. M1.2b's float deletion edited this file. M1.2d-ii's 270-argument call was emitted by `ccomp -S -fverifiedos-typed`, as the producer receipt its retained target replay binds by digest, [`/root/build/lane-unblock-20260921-lowering/large-final-d1d70bd-1/result.json`](retained-evidence/root/build/lane-unblock-20260921-lowering/large-final-d1d70bd-1/result.json), SHA256 `d5e162ebe337c44f1446d79707a16418d2c36d75aa5a116b7ef12dcc49c474bb`, records, and its callee reads parameters past the eighth; which printer that route takes is unrecorded. Open: Q39 reads the contained printer at the accepted revision for the arm that emits a stack-passed parameter's load, where it has none names the printer the typed route takes and adds #31's arm merged against M1.2b's edit, and replays through its rebuilt compiler a call that reads a parameter past the eighth, M1.2d-ii's 270-argument call being the candidate; a rebase onto a SECOMP revision carrying #31 reconciles its arm with the contained one. F-523.
  * **At the pin `backend/Regalloc.ml` requires every argument of a builtin other than an annotation or debug record in a register, so a builtin of an external or runtime function with more arguments than the allocatable registers fails an assertion.** Such builtins arise only under `-interp` and `-interp-asm` and in the back-translation, and only the last two reach the allocator, since `-interp` interprets C without compiling it. Compiled output carries none, and `riscV/Asmexpand.ml`, which runs after the allocator, would fail an assertion on one, its builtin expansion ending in `| _ -> assert false`; [SECOMP#32](https://github.com/secure-compilation/SECOMP/pull/32) lets their arguments stay in stack slots. M1.2b's float deletion edited this file. Open, owed only if the contained compiler takes `-interp-asm` or the back-translation, or rebases onto a SECOMP revision carrying #32: that change merged against M1.2b's edit. F-524.

Landed: Tier A, by the integrator's full read and independent review of the ABI and kind contracts, child landing evidence, retained target and recursive proof receipts, integrated acceptance and remaining owners at `56b0f672`. The settled documentation batch supplies the required public hosted handoff.

<a id="m12d-i-locate-lost-capability-kinds-and-state-the-lowering-prerequisites"></a>

##### M1.2d-i · Locate lost capability kinds and state the lowering prerequisites

**Archived estimate** · M1 · 0.4 h actual · agent-parallel

The [kind handoff](contracts/compiler-kind-handoff.md) satisfies the [diagnostic predicate](contracts/compiler-prerequisites.md). Contained `f5a55d4cfa84b311a425d0c354e8a8439a3d33a6` retains the source/tool/configuration-bound campaign under `test/verifiedos-m12d/`, using compiler source `cd1d3adbea95b9d7e1a25d335c4dd48e22435a6d`.

Pointer/integer copies differ in Clight but become identical Cminor/Mach bodies; Cshmgen's access mode and `Mptr` chunk lose the kind, while `Xptr` survives extended signatures. Across-call pointers spill as scalars. Ten runs cover both optimization settings; two reproduce the integer ninth-argument printer failure. The pointer ninth-argument printer is unexercised. Hash-bound outputs and semantic refusal controls pass independently checked identity/boundary tests.

The handoff assigns value, slot, authority, cast, primitive and plan joins to g-ii/d-ii/e-ii/f. It preserves the scalar ABI, leaves the switcher undecided and claims no emitted purecap execution. Diagnostic artifacts remain under `/root/build/lane-easy-m12d-20260920`; the shared host gate is recorded with g-i.

Recorded actual: 0.4 h agent-parallel, including integrated review; initial scouting is excluded.

Landed: Tier A, by a full read of the diagnostic, retained outputs, refusal
checks and handoff against their acceptance contract.

<a id="m12d-ii-realize-typed-frame-call-and-primitive-lowering"></a>

##### M1.2d-ii · Realize typed frame, call and primitive lowering

**Archived estimate** · M1 · 7.5 h retained estimate, actual n/a · agent-parallel

The scalar compiler preserves payload kinds/authority roles through the real lowering pipeline. Mandatory stage checks refuse unsupported kinds; frame/call/primitive operations, stack spills, globals, closed compatible indirect calls, typed copies, large frames and stack arguments follow the selected ABI. Exact primitive identity/signature/profile checks precede emission; M1.2g-ii binds the producer pair.

Final target replays, actual-C boundary controls and timer interruptions pass. Bounded nested returns clear private stack/activation state and local return copies before publishing callers. Cleanup theorems and exact-loop certificates pass recursive checking under explicit installed-writable-authority, physical-store/machine-correspondence and local-return-copy confinement premises. Timer and Handle populations are distinct; scheduled kernel pauses are not performance measurements.

Firmware graph proofs bind actual installation to independently declared composition and public sealing handoff/policy. Snapshot reachability covers registers, special state and tagged memory; privileged returns require hardware-link ancestry and continuation sites. The retirement supplement passes full recursive checking and proves no selected activation's descendant or full-word return alias survives its post-pop checkpoints. Nonrecursive diagnostics are not substituted. Reset/firmware derive/install exact Seal-only and Unseal-only authorities and clear broad roots; public model/proof checks pass.

Acceptance is the selected bounded acyclic scalar composition. It does not establish arbitrary future writes/repeated activation, universal Sail simulation, physical timing, boot authentication or full installation. Production floating/vector/variadic conventions and M1.2f's complete component/program loop retain owners; compiler-specific receipts remain separate from hosted public validation.

Retained: [`/root/build/lane-unblock-20260921-lowering/target-final-d1d70bd-1/result.json`](retained-evidence/root/build/lane-unblock-20260921-lowering/target-final-d1d70bd-1/result.json); receipt SHA256 `02e4ad3a9b93a9cc14fb2d8e19827c33bd75ea0abac4a7781f1b0445354b6ce0`.

Retained: [`/root/build/lane-unblock-20260921-lowering/cleanup-final-d1d70bd-1/result.json`](retained-evidence/root/build/lane-unblock-20260921-lowering/cleanup-final-d1d70bd-1/result.json); receipt SHA256 `4cfd7a477e16fe0202ab1ca176ee9788c0eb737edae688f228756d60ba75c45a`. Certificate SHA256 `5e6d889b488e9ef01e04b78299e56b0abe5a16cdfa8717be8e8118295aca04c0`.

Retained: [`/root/build/lane-unblock-20260921-values/firmware-handle-profile-1/result.json`](retained-evidence/root/build/lane-unblock-20260921-values/firmware-handle-profile-1/result.json); receipt SHA256 `a37f0c267e152fcd9a8f246e65cda84b531ac706232ab50a8cf831e9ee7bde6c`.

Retained: [`/root/build/lane-unblock-20260921-values/retirement-final-2/result.json`](retained-evidence/root/build/lane-unblock-20260921-values/retirement-final-2/result.json); receipt SHA256 `5a81cdd7b634095107dacbc702c8617b6cc52bf08f2d6a9a871481d672724027`.

Calibration: original midpoint 7.5 h, range 5–10; retained planning weight, cumulative actual n/a. Interrupted/shared integration intervals cannot be reconstructed.

Landed: Tier A, with final hosted validation pending at publication, by the integrator's full read of typed lowering, source and primitive boundaries, final target observations, sealed-authority graph, return/cleanup proofs and their explicit premises.

<a id="m12e-land-the-exactly-representable-narrowing-side-condition"></a>

#### M1.2e · Land the exactly-representable narrowing side condition

**Archived completion**

[M1.2e-i's total plan-relative decision](#m12e-i-check-plan-relative-narrowing-requests) and [M1.2e-ii's mandatory emitter/provenance checks](#m12e-ii-enforce-plan-provenance-at-every-emitted-narrowing) close the selected scalar reference narrowing contract. [M1.2f's integrated acceptance](#m12f-close-the-acceptance-loop-both-ends) supplies the complete nonempty final-image census and actual-local operand join, including refusal of a statically valid request displaced from its declared local. The compiler-positive, Handle-positive and integrated kernel receipts bind matching narrowing decision, provenance and layout-audit sources.

The integrated kernel receipt SHA256 `878ddd52bd79f50e2e84c785f92b3f2678787c4ef1f75d403785f116c92849d2` reports successful compilation and recursive checking with unchanged inputs; its bound proof receipt is SHA256 `83d5a3ab8a46ff93709163a2c43ad4ed9317ce65ffaa70c75c04617b787cfe9b`. The child entries own their detailed evidence and planning weights; M1.2f records the settled compiler campaign. Acceptance establishes exact-image census, checked operands and rooted ancestry at that finite boundary. Universal compiler/Sail preservation and production completeness retain their existing owners. R-15-007k remains the normative owner, with `CRAM`, `CRRL` and `CSetBoundsExact` unadmitted.

Landed: Tier A, by the integrator's full read and independent review of the child predicates, retained receipts, matching source bindings and integrated narrowing join at `56b0f672`. The settled documentation batch supplies the required public hosted handoff.

<a id="m12e-i-check-plan-relative-narrowing-requests"></a>

##### M1.2e-i · Check plan-relative narrowing requests

**Archived estimate** · M1 · 0.6 h actual · agent-parallel

Contained `1763baa14252d1e4fef96166eaa9446d54a18eaf` qualifies [plan-relative narrowing requests](contracts/compiler-prerequisites.md#3-plan-relative-narrowing-requests). The total decision checks declared parent/granule, byte fields, granule multiples, containment and endpoint addressability. Clause-equivalence, byte/granule, containment/exactness and bounds-round-trip theorems have closed audits and a recursively checked receipt.

Fresh requests include accepted/refused cases and explicit inexact controls; complete-roster/unique-index checks prevent vacuous Sail agreement. Every exported witness region has its own granule/base/length check. Independent source/proof/driver reviews passed. Contained `c105b35` integrates extraction and passes dependency/proof/extraction/compiler builds, retaining the inherited opacity warning.

Finite witness agreement is not universal MemoryPlan/Sail refinement. Actual-plan membership, request provenance and complete emitted-narrowing coverage remain e-ii; the parent stays open. Native integration/campaign artifacts remain under `/root/build/compiler-prerequisites-integration-20260920` and `/root/build/lane-easy-m12e-20260920`; g-i records shared host validation.

Recorded actual: 0.6 h agent-parallel, including independent and integration review.

Landed: Tier A, by full integrator and independent reads of the proof, generator,
source bindings and limitations against the qualification predicate.

<a id="m12e-ii-enforce-plan-provenance-at-every-emitted-narrowing"></a>

##### M1.2e-ii · Enforce plan provenance at every emitted narrowing

**Archived estimate** · M1 · 3.5 h retained estimate, actual n/a · agent-parallel

The mandatory emitter enforces the total narrowing decision against independent composition/layout/request inputs and actual authority origin. Final-byte census joins every executable narrowing both ways, refusing missing, duplicate, orphaned, stale or invalid obligations; code-local data is separately declared. Physical/type-authority coordinates remain distinct, and equal numeric bits supply no provenance.

The original-C positive executes and passes closed audits/recursive checking. Byte/lineage and owner controls pass as artifact controls, not target-mutant kills. The Handle image supplies a nonempty firmware join with actual reset/derivation, tagged transport and two-parent minting ancestry, plus installed-policy consequence and recursive acceptance. `cunseal` is not executed; the separate Handle-storage execution supplies no second ancestry-kernel result.

These are exact-image census, operand and ancestry results. Unobserved executions and whole-compiler correctness remain outside the receipts; M1.2f owns integrated backend acceptance. Shared build/model/proof/public-host evidence belongs to the preceding joins.

Retained: [`/root/build/lane-unblock-20260921-narrowing/compiler-profile-kernel-1/kernel.json`](retained-evidence/root/build/lane-unblock-20260921-narrowing/compiler-profile-kernel-1/kernel.json); receipt SHA256 `1c6f7b9ee17df4e41ceb1c365fa22c6dbdd1f019b6a4679c025ad2bbe39a01e9`. Generated proof SHA256 `b4ae32014bd3ed6beefafab534272c8191a66333ceabe05430cf92a87226bce8`.

Retained: [`/root/build/lane-unblock-20260921-narrowing/handle-profile-kernel-1/kernel.json`](retained-evidence/root/build/lane-unblock-20260921-narrowing/handle-profile-kernel-1/kernel.json); receipt SHA256 `c10201fab83e662d27d5705cea0232cb5d8a7dd5fbde1334ec19017957225a07`. Generated proof SHA256 `25ae1021c921dee959715ea37dd16309fa8c8b531843d936f1d1adcc2b7e51c5`. Checkpoint export `handle-profile-checkpoints-1/checkpoints.json` SHA256 `1887689073f4e97456f27785209732b410b2a23790f338eda35232667f4e91c2`.

Calibration: original midpoint 3.5 h, range 2–5; retained planning weight, cumulative actual n/a for unrecoverable interrupted/shared intervals.

Landed: Tier A, with final hosted validation pending at publication, by full integrator review of the plan-relative decision, source/build provenance, exhaustive final-byte census, runtime operand equations, root/derivation ancestry, decisive controls and finite scope.

<a id="m12f-close-the-acceptance-loop-both-ends"></a>

#### M1.2f · Close the acceptance loop, both ends

**Archived estimate** · M1 · 7 h retained estimate, actual n/a · agent-parallel

The integrated scalar backend closes the generated-C, actual-local narrowing and [component comparison](contracts/compiler-component.md) predicates at the 2026-09-25 reference scope. The GC-free authored-C component arm establishes finite functional agreement, not extraction, source refinement or secure compilation. The compiler remains separately licensed and contained; its accepted executable is SHA256 `ecaa5ce0cd29d1099016dc1b62a93d16ecab1fe1bcb3a0e363c2697f6294ddca`.

Seed 20260922 produces 70 accepted programs and 70 perturbed twins, each failing its selected check; ordinary sources agree with the interpreter and profile primitives use their target relation. Complete final-image censuses bind compiler/harness narrowings and installed authority; runtime controls refuse a statically valid request displaced from its actual local. The combined receipt has closed assumption reports and successful `coqchk`. The pre-closeout kernel record SHA256 `f7a52cb8808664b0af762cd3875b81a0f5c5663b40db43ff11c418108fe132d3` is separate from the campaign report's deliberately pending-kernel field. Real alias/parameter-assignment mutants compile, execute and are detected.

Fresh Wasm/purecap components agree at all 84 ordered checks; semantic mutants share the complete failing set and first failure 40. Crossed and single-position corruptions refuse agreement. Producer binding covers the legacy oracle export/libraries, source closure, preprocessed C, wrappers, model and executables before/after execution. Final source/target populations reissue finite joins, not historical universal-boundary/retirement proofs.

Contained `test/verifiedos-acceptance/acceptance-integrated-20260925.json` owns the refreshed records at `255923c89d40da68be5c42b90e585073aab5e2d7`; all campaign images/traces reproduce the preceding run. Independent audit SHA256 `5e5612afff908eacda2b77e7ddde12480666c2b4db416e95620e92047208b9ff` matches the bound integration sources. Simulator SHA256 `25196ad08c3e787363e078269b696476403d8e63348e68a9525f36e02484f793` is bound separately from its model source population. Native compiler/component artifacts remain under `/root/build/lane-backend-accept-20260925/` and `/root/build/lane-compiler-accept-20260925/component-vector-final/`. Host CI [36211211382](https://github.com/symbiogenesis/FreeHold/actions/runs/36211211382) passed checkpoint `2f64028d`; delivery owns final hosted handoff. No Guest CI pass is claimed here.

F-449/F-450/F-452/F-454/F-455/F-456 close at these finite boundaries; F-457 retains exact preprocessed-input binding. F-451 leaves the non-frame round trip to M1.7. Portable oracle bootstrap, universal source/target/security preservation, production completeness and downstream boot retain owners. Q34c allocator refinement and M4.4 kernel acceptance remain open.

Retained: [`/root/build/lane-backend-accept-20260925/campaign-kernel-integrated/kernel.json`](retained-evidence/root/build/lane-backend-accept-20260925/campaign-kernel-integrated/kernel.json); delivery records its exact hash. Integration source audit SHA256 `5e5612afff908eacda2b77e7ddde12480666c2b4db416e95620e92047208b9ff`.

Calibration: retained estimate 7 h, original range 4–10; actual n/a. Historical authoring, recovery and review intervals cannot be reconstructed; no measured calibration pair exists.

Landed: Tier A. The component-route ruling, concrete source correspondence, compiler fixes and final-artifact joins receive full review; source compilation and a green host gate alone do not decide those claims.

<a id="m14-extend-the-in-tree-assembler-and-composer-to-the-emitted-mix"></a>

### M1.4′ · Extend the in-tree assembler and composer to the emitted mix

**Archived estimate** · M1 · 13 h actual

The bring-up assembler/composer already existed; this item generates its dialect table from the Sail bundle and extends it to the admitted surface. Positional constructor binding joins mnemonic and encoding clauses; parsed guards decide field constraints, refuse unread guards and distinguish extension presence from runtime state. The model owns operand signs/ranges and per-operand guards. `fence` spelling remains authored because the emitted bundle lacks its structured operand run.

The composer emits link-map and entry/escape streams under the shared freeze schema. Emitter intent remains the backend's sidecar obligation; geometry is a run parameter and an empty dictionary reports verbatim escapes. It supplies no freeze admission decision. At the recorded gate, the differential corpus passes and every image is byte-identical to the prior encoder, independently reproduced from exported `8189229`. Host/tool/quarantine gates, type checks and mutation controls pass. **K-88** checks generated table bytes; derived admitted counts follow their owner.

The findings retain configuration-union/site-ID ownership gaps, explicitly refused forms and ignored-output limitations. Generated artifacts and owner references replace transcription mechanisms; the hardened replacement M1.4 remains separate.

  * Seventeen findings.
    * **Repeated mappings need argument-sensitive keys.** Joining `bool_bit` by name alone silently mislabels atomic acquire/release bits; comparison with the prior encoder detects it.
    * **Execution clauses own operand interpretation.** Decode width and printer spelling alone do not establish signedness/range; generation reads execution semantics without changing emitted bits.
    * **Substring scans confuse `signed`/`unsigned` and name prefixes.** Word-bound matching and immediate-only queries close the false register restriction.
    * **`fence` spelling remains authored.** Sail emits its assembly body as unstructured text, although encoding resolves normally.
    * **Generation makes the complete vector table affordable.** No register/profile/plan entry decides whole-surface versus declared-scope encoding; the widening is reported.
    * **Configuration admission has no normative owner.** The generator takes the union of its three declared configurations; that choice remains reported.
    * **Unsupported forms refuse explicitly.** The recorded twelve cover unread vector guards, unsupported bfloat16 operand shapes, forbidden unsigned doubleword and disabled `clmulr`.
    * **Composer site IDs are not yet joined to backend IDs.** Stable unit/ordinal names alone do not establish sidecar correspondence.
    * **Emitted bundle/slot values do not decide FD-2.** The run declares geometry and exercises alternatives rather than inventing a default.
    * **An empty dictionary honestly yields zero hits and verbatim escapes.** FD-1 has no default arm and the composer does not select one.
    * **Untracked build output changes selftest membership.** Ignoring `/build/` keeps disposable emission out of its sandbox corpus.
    * **Producer availability must follow the input schema.** Freeze prose now derives which streams remain absent rather than repeating obsolete ownership claims.
    * **Tests must control ignored-output state.** Forced absence and an independent producer/analyzer join replace a host-dependent literal verdict.
    * **Generator work is paid per selftest sandbox.** Host load/power variation supplies no portable wall-time comparison.
    * **Quarantine release depends on an explicit emission run.** A fresh clone and emitted ignored tree can report different missing-input counts at one revision.
    * **Generated/vector scope changes invalidated corpus prose.** The owning corpus document is repaired; no rule decides prose claims about a Python module.
    * **Restated generated counts need owners.** Document claims derive from the table header; the docstring carries no hand-maintained count.

  * Landed: Tier B under **K-88**, which holds the generated table byte-for-byte against the generator that writes it, running that generator at the gate and not trusting the index. The rule id this item was priced against stays unspent and is not named here, on S14's own ground: [check-rules.md](../../tools/check-rules.md) registers a rule when a check carries it, so an id written in a document and registered nowhere is a citation no reader can resolve. Extending the generated table with a `host` lane is one edit where a rule of its own would have been three and a mutant, and the rule that already exists is the one whose subject this extends.

<a id="u-26-i-compare-validation-sources-and-specify-the-record-interface"></a>

#### U-26-i · Compare validation sources and specify the record interface

**Archived estimate** · M1 · 0.12 h actual · agent-parallel

On 2026-12-12 at `4b80dc39f`, the [validation comparison](../assurance/encoding-validation.md) traced the object, encoding, linkage and image boundaries to the in-tree assembler, fixed composer and machine logic. The [licence review](../../THIRD-PARTY.md#post-compcert-validation-references) read both exact artifacts and declined incorporation. The proposed interface binds the fetched instruction and all operands to the installed bytes, tagged authority and checked step.

The Q35d spot check at `3fe55add` matched the probe, source and function hashes. At `0x800018e0`, changing one byte preserves the `addi` opcode and changes its immediate from 8 to 9. U-26-ii must reject that substitution with the checked instruction rule. The Gallina instance, canonical agreement and full producer remain open.

Landed: Tier A.

<a id="m15-run-the-certicoq-to-wasm-oracle"></a>

### M1.5 · Run the CertiCoq-to-Wasm oracle

**Archived estimate** · M1 · 3 h actual

**Original landing tier** · unrecorded

The [Wasm oracle](../../tools/wasm-oracle/) runs Gallina `demo.v` through released CertiRocq 0.9.1+9.1 and stock Node, returning `true`. The release replaces the prior source pin/compatibility patch and carries the Wasm backend; this refresh is qualified only by the same demo round trip. Its Rocq 9.1.1 dependency is separate from the contained compiler's Coq 8.20.1 environment.

The native switch package/dependency closure was exercised. The container recipe's amd64 base/repository configuration was not tested on the arm64 host. Environment effects were addressed through repository-scoped WSL keepalive and the required proxy trust root. The later WSL Containers GA review kept that route declined: checkout filesystem placement, proxy trust and native hosted toolchain coverage remain the deciding boundaries. [The tool guide](../../tools/README.md#the-lane-as-a-fact-list-and-what-no-provisioner-reaches) owns that posture.

<a id="m16-stand-up-gc-free-lowering-routes"></a>

### M1.6 · Stand up GC-free lowering routes

**Archived estimate** · M1 · 7 h actual · agent-parallel

The GC-free route stands up but forks: the proof-transport exit emits non-capability RV32I, while the C-printer/contained-compiler exit lacks a printer theorem and emitted plain RV64 in this measurement. Neither produced an admissible purecap artifact. The route is therefore directed to word/buffer parsers; CompCert-C/VST remains the default, and purecap completion belongs to M1.2.

The supervision-model measurement finds higher-order specification as the blocker, not general recursion or difficult datatypes. The target has neither function values nor indirect calls; most definitions do not cross unchanged. That model is an oracle rather than shipped control-plane code. Register/spec route and proof-transport gaps are reported, not repaired through checklist prose.

The isolated toolchain installs with its own compiler after the `ocaml-system` attempt fails through findlib shadowing. Package licences are read in [THIRD-PARTY.md](../../THIRD-PARTY.md); coq-riscv is BSD-3-Clause, the other incorporated packages MIT. Rust erasure and MCQC are precedents rather than qualified target routes; Rust purecap lowering remains absent. Host/tool/proof/model-typecheck gates passed. No compiler source or probe artifact was incorporated; the measured fork supplies no certified end-to-end lowering claim.

  * Ten findings.
    * **Neither exit combines admitted target and proof transport.** Verified encoded RV32I violates the profile; C printing reaches a candidate backend without a printer theorem.
    * **Higher-order specification blocks the subset.** Structural recursion and nullary enums are cheap, but function values/indirect calls are absent from the target.
    * **The supervision artifact is the oracle, not the shipped control plane.** A successful lowering of it would not decide image correctness.
    * **Replacing a route must re-read its consumer allocation.** The plan is re-pointed to the word/buffer consumer its route list assigns.
    * **Register proof-transport/admission criteria assume both route properties.** The measured split leaves that register act open.
    * **The arena/extraction consumer statement is stale.** The control plane belongs to Vélus; the reserved normative route list needs its owner's act.
    * **`ocaml-system` findlib prioritizes incomplete distribution packages.** A switch-local compiler avoids the observed Zarith shadowing failure.
    * **Shipped datatype examples do not establish lowering.** Many carry no `Derive` or compilation lemma; per-constructor effort is forecast rather than measured.
    * **The derived loop reaches all its required capability-printer stubs.** The contained backend's plain output does not establish purecap admissibility.
    * **Neither exit emits the claimed Clight intermediate.** One goes directly to RISC-V words, the other prints C source; the register/specification gap remains open.

  * Landed: Tier A.

<a id="m17-boot-purecap-gallina-hello-world-on-the-m0-emulator"></a>

### M1.7 · Boot purecap Gallina hello-world on the M0 emulator

**Archived estimate** · M1 · 9 h retained estimate, actual n/a · agent-parallel

The [maintained hello recipe](../../tools/bedrock2-lowering/HELLO.md) derives Gallina through Rupicola to Bedrock2, checks closed assumptions/kernel acceptance, and compiles emitted C plus the client with the accepted purecap backend. Its theorem ends at Bedrock2; printer/compiler/source-to-binary refinement is not claimed. No external runtime/helper body enters distributed assembly.

Recorded native runs store/reload intact tagged pointers in all dedicated image-data slots, excluding frames. The exact corpus predicate passes with `Hello, world!` plus newline, successful HTIF and no failed check. Independent integration reproduction gives assembly SHA256 `e126ecf0e0ef047c2669881fc5cd18955f0900d87d86ee4a32897c1c14b97975` and ELF SHA256 `bb5ccdfae4b64bfcc30c95d125477ca7d7fc8a3820da710598e0b770790811d0`; source/tool/model/output/trace identity and freshness are checked.

All three greeting/tag/store mutants compile, execute and are detected. Focused host tests hold receipt/trace handling, including separate terminal output and successful process exit; a corrupted trace was not accepted by refreshing its digest.

Calibration: original estimate 9 h, range 6–12; retained estimate, actual n/a. Historical trace-check intervals are missing; the later fan-out interval supplies no cumulative actual.

Landed: Tier A. Review read the generated client, derivation boundary, slot
ownership and exact corpus predicate. Host CI and both Guest CI lanes are the
settled batch's validation handoff; a pending Guest CI run supplies no verdict.

<a id="m18a-the-instrument-its-two-renderings-its-gate-and-the-checker-rule"></a>

#### M1.8a · The instrument, its two renderings, its gate, and the checker rule

**Archived estimate** · M1 · 9 h actual

**Original landing tier** · unrecorded

The [freeze instrument](../../tools/quarantine/freeze.py) and [report](../../tools/quarantine/freeze-report.py) implement the declared corpus, recipe, decision variants, joins and predicates. Both renderings derive from one record; absent operands name pending symbols. Value, n/a, pending and fixture are distinct, and synthetic fixtures cannot clear measurement predicates. The ordered recipe/decision passes remain explicit.

**K-77** checks contract/instrument enumerations and declared relations in both directions, with relation floors and mutants; column schema/predicate behavior is held separately by tests. The recorded report decides four predicates and defers eight with all three producer inputs absent; none rejects. Host/tool/typecheck gates and seeded predicate controls pass. No WSL/model evidence was taken.

Geometry break-even arithmetic directs later measurements but supplies no observed acceptance. Missing defaults/selection predicates and producer transport remain contract obligations; this instrument does not invent verdicts for them.

  * Eleven findings.
    * **The instrument is derivable before backend milestones.** The contract owns its schema/corpus/thresholds; a backend supplies transport.
    * **Recipe order and decision order differ in granularity.** Both are implemented; normative prose could name the distinction explicitly.
    * **Per-site image interpretation needs composer geometry.** Bytes plus entry/escape table preserve the joint measurement without assuming FD-2's answer.
    * **Break-even geometry arithmetic is not observed acceptance.** The 64-bit candidate fails the stated break-even bar, 256-bit clears it, and 128-bit needs low realized packing loss.
    * **Deferred predicates need active negative controls.** Each seeded defect must reject by name; fixture/deferred output alone demonstrates no body.
    * **Prose column paragraphs mix vocabularies.** Tests own column schema; K-77 cannot treat every backticked token as a column.
    * **FD-2 states no default.** The instrument reports n/a rather than treating the reference geometry as a decision.
    * **Relations need union-quantified comparison.** Equal ID rosters alone miss undeclared pairings; declared parameters bind per decision.
    * **Document floors do not detect a removed rule comparison.** Relation-size floors and separate mutants protect both joins.
    * **Checker ownership follows the index.** Shared parsing must use `Context.text`, not an off-corpus file left on disk.
    * **No declared CI predicate checks S6 re-selection inside each variant.** The record exposes it; adding the predicate belongs to the contract.

<a id="m19-two-class-static-memory-plan-and-placement-wcet-delta"></a>

### M1.9 · Two-class static memory plan and placement WCET delta

**Archived estimate** · M1 · 13.5 h actual

[MemoryPlan.v](../../proofs/MemoryPlan.v) states static placement, representability and second-class code WCET deltas as admission inputs. The completion audit adds whole-plan `plan_timing_admission`: a complete region roster, per-slot accumulation and one charged-frame admission. The older one-region probe is not a whole-plan verdict. Lemmas establish accumulation/charged-frame obligations; computed controls cover combined overruns, exact budgets, separate slots and omitted/nonexistent members. Source-path fetch evidence and executable integration remain producers' obligations.

Historical acceptance at `81892291` compiled the artifact without axioms or admissions and killed all 461 seeded weakenings, none surviving/stillborn. The vector oracle contributed no kills because it did not reach this artifact; the prover supplied the result. Host/mutation/typecheck gates passed. That campaign does not validate the new whole-plan definitions; their recorded validation is `run.py proofs`, focused memplan tests and the host batch.

No lowering/emulator execution or whole-system verification is claimed. Composition magnitudes remain explicit witness fields, and register-owned enumeration, placement, pool, live-range and disjointness gaps retain their findings. The completeness/range repairs close decision-procedure bypasses without inventing those normative inputs.

  * Eleven findings, seven of them register gaps reported rather than closed.
    * **The complete region-kind enumeration is unspecified.** Its inductive follows named/by-criterion register arms; closure belongs to R-15-247s.
    * **Per-region versus per-task delta ownership is unspecified.** The historical probe priced one region; R-15-247j owns the norm for multi-region tasks.
    * **Hard-task reachability of cold second-class code is unspecified.** A region-kind placement rule supplies no call-graph guarantee; R-15-247j owns it.
    * **Origin-pool member regions are not enumerated.** The ceiling theorem quantifies over supplied rosters; R-14-015/R-14-009 own the missing norm.
    * **The live-range ordering/unit is unspecified.** The artifact uses nat intervals without claiming a unit; R-08-011 owns it.
    * **R-08-014's literal disjointness quantifier opposes the intended sharing rule.** The two readings are refuted by distinct witness plans; the register act remains open.
    * **Composition magnitudes are explicit fields.** Demo witnesses make no physical composition claim.
    * **The vector oracle reaches none of this artifact.** Every historical mutation kill is the prover's, not independent generated-vector evidence.
    * **Unrelated proofs were recompiled per mutant.** Dependency-closure compilation later answers the tool cost without changing this campaign's result.
    * **Interrupted whole-population attempts provide no complete verdict.** The accepted operator partitions cover exactly the full population; lease/incremental-report repair belongs to tools.
    * **An unowned line-count figure was miscounted.** Closing evidence re-measured it; no rule derives proof-source line counts.

  * Landed: Tier A.

## M2 · Fast emulator, struck

Sail is the development executor. [S4's throughput campaign](#s4-measure-sail-emulator-throughput-against-the-m2-gate) met the needs of the work through M6. Reopen the emulator decision if M7.1's composed boot exceeds S4's boot budget. R2 owns the independent RVFI-DII cross-check against Verilator and the multi-instance checks. The historical upstream editions are retained in [the licence record](../../THIRD-PARTY.md#compiler-and-emulator-references).

<a id="m21-fork-cheri-qemu-and-narrow-compressed-capabilities"></a>

### M2.1 · Fork CHERI-QEMU and narrow compressed capabilities

**Archived disposition** · struck

**Original landing tier** · unrecorded

The separately contained format/library experiment pins compressed-cap `78a34ba5` and CHERI-QEMU `d0bb921c` (QEMU 7.0.0). Its 64+1-bit instantiation agrees with 21,546 Sail-generated vectors and all format properties; the narrowed library passes its complete existing suite. The [historical upstream references](../../THIRD-PARTY.md#compiler-and-emulator-references) preserve the selected source editions.

The library implements the profile's explicit exponent, enumerated permission lattice and 36-bit address inside a 64-bit capability. Unsupported fields/accessors remain absent so consumers fail compilation rather than receive invented defaults. Full `qemu-system-riscv64cheri` never linked; consumer adaptation/configure dependencies remained M2.2 work. The Rust device-model option was refused at that old base, pending a future re-pin.

[THIRD-PARTY.md](../../THIRD-PARTY.md) owns the QEMU GPL and separate BSD-2-Clause library readings. Emulator code remains in its own repository as a development instrument; no shipped image embeds it and no part is vendored here. The milestone and follow-up emulator work are struck.

  * **Finding, about the algebra rather than either implementation: `setCapBounds`'s containment property holds over a domain that nothing states.** The domain is a requested top at or below 2^36; above it the decoded top wraps below its own base, so the derived region does not contain the requested one. The model does the same and the cross-check agrees, so it is no divergence, and it is unreachable with a tag: `CSetBounds` clears the tag on precisely the test that fails there. Owed: **R-15-007a's representation-correctness proof states the condition** rather than carrying containment unconditionally, and the format's `$[test]` harness reaches that edge. Reported, not closed: no register entry governs this item.

<a id="m22-implement-the-frozen-decode-surface-and-bespoke-machine"></a>

### M2.2 · Implement the frozen decode surface and bespoke machine

**Archived disposition** · struck

**Original landing tier** · unrecorded

Struck with the development fork. The format-library comparison in M2.1 ends before integration of the emulator's decode and device surface.

<a id="m23-add-vlen4096-rvv-matrix-and-fec-datapaths"></a>

### M2.3 · Add VLEN=4096 RVV, matrix, and FEC datapaths

**Archived disposition** · struck

**Original landing tier** · unrecorded

Struck with the development fork. [S7's reconnaissance](#s7-reconnaissance-passes-on-r1b-m44-m62-and-m23) records the candidate datapath work and the pending matrix-profile decision.

<a id="m24-reach-corpus-lockstep-with-m0-and-boot-m1-hello-world"></a>

### M2.4 · Reach corpus lockstep with M0 and boot M1 hello-world

**Archived disposition** · struck

**Original landing tier** · unrecorded

Struck with the development fork. R2 owns the independent model/RTL lockstep through the shared RVFI-DII trace format.

## M3 · Boot chain

<a id="m31-add-rot-configuration-and-peripherals-to-the-curated-sail-tree"></a>

### M3.1 · Add RoT configuration and peripherals to the curated Sail tree

**Archived estimate** · M3 · 13 h actual

**Original landing tier** · unrecorded

Added RoT lifecycle/fuse, entropy, counter and watchdog register slaves plus a same-model RoT composition. K-65 checks cross-configuration consistency and K-78 checks core-class features against the model. Build, properties, corpus, validator refusals, devicetree and host checks passed. The watchdog correction tests inclusive expiry, large advances and absorbing bite; independent event-source/reset wiring belongs to M3.5. Deterministic entropy replay/source qualification retain S5/S6 owners, and tools still lacked a configurable RoT loop at this landing.

  * Eight findings.
    * **`vlen_exp` cannot say *vectorless*.** The knob is Sail **type**-level and constrained `3 <= vlen_exp <= 16`, so zero cannot mean *no vector register file*; and every `Zvl` rung is gated on `sizeof(vlen_exp)` **alone** with no vector-support conjunct, where the eight vector-crypto flags are each refused by name at load.
    * **The seeded PRNG evades the deterministic-replay obligation rather than discharging it.** R-15-241 requires every draw accounted for in the replay nondeterminism record, R-16-015 puts every draw from the entropy root in that record's secret class, and R-16-017 requires a secret draw be recorded as a sealed commitment and **never as a value**.
    * **One validator arm was dead the moment it was written, and firing the seeded refusals found it.** The noise-source *ceiling* is the type's, `plat_rot_noise_sources` being read at `range(0, rot_max_noise_sources)` which the emission writes into the schema as a maximum, so an over-wide declaration is refused at schema conformance before `config_is_valid` runs.
    * **The watchdog carries no ratio to the spine, and that is a requirement, not an omission.** R-15-196 makes the RoT's independent slow clock one of exactly three genuinely asynchronous boundaries, *none modeled as fixed-latency*.
    * **The two fail-closed seams compose, as a consequence and not a third rule.** The pet's challenge comes from the entropy root, a predictable challenge being one a wedged core can compute ahead of time (R-15-240), so a latched health-test failure leaves no challenge to answer and the watchdog bites.
    * **The corpus member's ground differs from M0.8c's.** M0.8c installed its region inside the property because no shipped configuration had the structure; here every configuration has the four windows, so a C-class program reaches them from the outside and every check is a refusal.
    * **The attested tree's device windows ride R-15-002b, not R-09-007**, and the memory sequencer's node was already in that position.
    * **The model stops at the gate, and R-15-078 says so.** *The Sail model carries the gate rather than a model of the debugger* is that entry's criterion, so what is here is the predicate its RTL refinement obligation quantifies over, `no DM transaction reaches the fabric in the production state`.

<a id="m32-specify-rot-firmware-in-gallina"></a>

### M3.2 · Specify RoT firmware in Gallina

**Archived estimate** · M3 · 3.7 h actual · agent-parallel

[RotFirmware.v](../../proofs/RotFirmware.v) specifies measured boot, lifecycle, entropy failure, attestation and debug liveness, with inhabited parameters and discriminating alternative constructions. Native audit accepted 476 file constants with empty assumptions; host checks passed. The 244 mutation detections came entirely from prover refusal: vector and QuickChick harnesses reached none of this file. This accepts a specification, not executable firmware; M3.5 owns realization and target joins.

  * Five findings, every one a register gap reported rather than closed.
    * **Where the entropy verdict is extended against R-09-029's boot-target latch is unfixed.** R-09-037 fixes the lifecycle extension first and R-09-006a the verdict before any measured stage draws; neither orders the verdict against the latch, which R-09-029 measures *like every other input* without saying where.
    * **Whether the chain measures each stage before running it or the payload up front is unfixed.** R-09-002 fixes only the pairwise precedence and R-09-006 has the ROM place the verified M-mode image before releasing the boot core, the front-loaded shape for one stage and silent about the rest.
    * **What a successful boot does to the boot-attempt count is unstated.** R-09-028 states the counting with automatic revert and R-09-006a takes the entropy halt out of it as a §16 fault class consuming no attempt; no entry says whether a success clears the count, so the outcome enumeration here is that entry's two failure classes and nothing models a success.
    * **What the reference integrity manifest covers where it differs from the quote is unstated.** R-09-026 makes it the dual *covering the same vector*, so the appraisal is stated over whatever vector the quote covers and no manifest-side enumeration is invented.
    * **Whether R-09-025's *this set* is four terms or five is unfixed, and this file takes a side.** The MUST has attestation cover the chain and the discipline both; the criterion says *the quote's vector*, which is not the quote, and *this set*, which can name the four terms the colon introduces.

  * Landed: Tier A.

<a id="m33-specify-m-mode-firmware-in-gallina"></a>

### M3.3 · Specify M-mode firmware in Gallina

**Archived estimate** · M3 · 6 h actual

[MModeFirmware.v](../../proofs/MModeFirmware.v) specifies initialization refinement, root derivation, quiescence and initial entry, including a build-time/installed-state counterexample. Native audit accepted 132 file constants without assumptions; seeded weakenings and host checks passed. It executes no firmware. M3.5 retains initialization, capability installation and real kernel handoff.

  * Six findings, every one a register gap reported rather than closed.
    * **Which codepoint names which permission set is unfixed.** R-15-007b enumerates the lattice *at freeze time* and no artifact in this repository carries the enumeration, so every W^X obligation is stated of an arbitrary decode.
    * **R-14-002's normative clause states the mechanism its own criterion demotes.** The MUST line grounds the invariant on monotonicity plus a machine-checked absence of Store and Execute *in the static initial capability distribution*; the criterion discharges it **at the permission encoding** and keeps the distribution check only as redundant confirmation, and R-15-007l goes further, R-14-003 no longer needing monotonicity for the intra-capability half.
    * **What *running kernel state* comprises is unstated.** R-07-028 obliges the firmware to instantiate exactly the composed cap graph as running kernel state, and no entry says whether the partition contexts R-07-015 restores and the schedule table R-11-024 swaps are inside that phrase or beside it.
    * **What completes a core's root set is unstated.** R-07-019 has the firmware derive each core's partition-bounded root and R-07-006 fixes the bound; R-15-007p makes it a permission-split set over the image's text and data extents, and no artifact here distinguishes text from data at a region.
    * **R-07-024's criterion audits an inventory no artifact carries.** Nothing enumerates the resident-code inventory, not the register, the prose, `proofs/`, the model or the corpus, which is R-07-031a's shape one entry over and closes the way R-07-031b did.
    * **R-05-091's Tier-0 proof has no owner.** The entry puts the no-ambient-state obligation on the firmware as ordinary Tier-0 proof over its statically planned state; no artifact here is that proof and no item authors one.

  * Landed: Tier A.

<a id="m34-integrate-verified-cryptographic-artifacts"></a>

### M3.4 · Integrate verified cryptographic artifacts

**Archived completion**

The reference integration includes SHA-3, SHA-256, HMAC-DRBG, AES-GCM, ML-KEM and ML-DSA, together with the ROM signature-verification statement and tracked Fiat-Crypto field emission. The children record native proof and kernel acceptance, vector and oracle comparisons, and exact emission provenance where applicable. M7.1f supplies executable boot signature verification and M3.5b records its measured-boot integration. Production reduction, target refinement, masking and constant-time obligations stay with their named consumers. [Licence dispositions](../../THIRD-PARTY.md) · [Executable boot crypto](#m71f-realize-the-boot-verifiers-executable-crypto) · [PQ security-premise qualification](../assurance/pq-reference-contract.md#security-premise-qualification)

Landed: Tier A for the functional references and emission.

<a id="m34a-the-cryptography-licence-reads-and-sha-3-in-gallina"></a>

#### M3.4a · The cryptography licence reads, and SHA-3 in Gallina

**Archived estimate** · M3 · 6 h actual · agent-parallel

Read the crypto/oracle licences at their pinned sources and authored [Keccak.v](../../proofs/Keccak.v)'s SHA-3 functional reference. Native audit accepted 186 file constants without assumptions; all 166 live weakenings and host checks passed. Licence dispositions remain in [THIRD-PARTY.md](../../THIRD-PARTY.md). This supplies functional statements, not binary constant time, masking or target implementation; unresolved suite/oracle and permutation obligations remain findings.

  * Twelve findings, eight of them acts owed elsewhere and reported rather than closed here.
    * **The VST opam route does not avoid the term it is chosen to avoid, and does not carry the developments it is chosen for.** Read at `f384d2db`: `coq-vst.opam` depends on `coq-compcert >= 3.15 < 3.17~`, declared `"coq-compcert" {>= "3.15" & < "3.17~"}`, so the opam route installs a CompCert into its switch exactly as the CertiRocq oracle's package does; what the route avoids is *tracking* `compcert/` and `compcert_new/`, not conveying the term.
    * **No entry fixes the oracle pair for an authored SHA-3.** R-15-058 names FIPS 202 and the ACVP vectors as the differential oracle for the *Sail* unit and `Zvbb`/`Zvbc` software Keccak as the reference; the parent cell wants two oracles of independent verification lineage; nothing decides which two an authored Gallina primitive takes.
    * **The item's own title named one classical signature and the frozen suite carries none.** R-05-058c splits by verifier with SLH-DSA at every ROM-verified object and ML-DSA above it, and R-05-058a freezes the parameter sets at Category 5 throughout.
    * **Which AEAD the Gallina module owes is unfixed between two documents.** The parent cell has both AEADs authored in Gallina; R-10-024 freezes the cipher to AES-GCM, "one cipher and not a menu", with ChaCha20/Poly1305 the frozen-out alternative.
    * **R-05-059's acceptance audits a crypto inventory no artifact carries.** The entry wants three evidence entries per primitive and a primitive missing any layer not shipped.
    * **R-05-060's acceptance has nothing to audit, and the pin is not the trace.** The entry wants every field-arithmetic implementation to trace to a Fiat-Crypto derivation; pinning the tree and reading its terms is not a derivation, no generator has been run and no emission is tracked, so no field-arithmetic implementation exists for that clause to audit.
    * **A hash-separation field stated at the chain's scale, not a total one.** [RotFirmware.v](../../proofs/RotFirmware.v)'s Machine declares `extend_separates_on_the_chain`, the finite instance of R-05-058c's computational hash-only assumption at the scale the chain uses it: at each of the seven digests the chain extends from, the seven item codes extend to seven distinct digests.
    * **Theta's invertibility is the one clause of the artifact's own permutation claim it leaves open, and no register entry owes an act for it.** R-15-056's acceptance reads whole "it clears all five admission tests; its correctness is a Sail invariant (fixed theta/rho/pi/chi/iota rounds, no tables, no secret-dependent control flow) riding RTL ⊑ Sail".
    * **A differential pair whose two halves are held together by nothing is two transcriptions, and the obstacle to holding them was imaginary.** Both files ship the same published constants and each gate, green on its own copy, decides its own transcription against that copy and says nothing about the copies agreeing, so a constant edited on one side alone leaves both passing with the pair's purpose gone.
    * **The Gallina vector harness reaches no artifact of this item, so the whole mutation score is the prover's.** `tools/quickchick/Vectors.v` and `Properties.v` compute nothing this file defines, the shape M3.2 met one artifact earlier: what killed a weakening here was a shipped statement, never a generated input, and the validation half is not priced as generated.
    * **The ACVP repository states its terms in a README because it carries no licence file**, and the conditions are three, not the two the parent cell stated: notice retention, a change notice on a modified work, and explicit acknowledgement of NIST as the source.
    * **The recorded actual is not an outturn against the deliverable the estimate was taken over.** This item shed four of the parent cell's deliverables into a new sibling at exit, not at entry, so the 9.5 h estimate was priced over a scope this landing did not carry and M3.4c was priced at 14 h of it.

  * Landed: Tier A.

Related findings: F-187.

<a id="m34c-the-rest-of-the-classical-suite-and-the-fiat-crypto-generator-run"></a>

#### M3.4c · The rest of the classical suite, and the Fiat-Crypto generator run

**Archived completion**

The aggregate classical-reference/emission scope is covered by M3.4c-i and M3.4c-ii; AES-GCM belongs to M3.4d. Children retain their evidence and costs, with no duplicate parent actual. The signature artifact supplies no executable SLH-DSA verifier. Target refinement/timing remain consumer work, while assembled interface, Wasm validation and F-205g hash binding stay open. F-205d's suite disagreement still requires register disposition.

Landed: Tier A.

<a id="m34c-i-sha-256-hmac-drbg-sha-256-and-the-boot-verifiers-signature-statement-in-gallina"></a>

##### M3.4c-i · SHA-256, HMAC-DRBG-SHA-256 and the boot verifier's signature statement in Gallina

**Archived estimate** · M3 · 7 h actual

**Original landing tier** · unrecorded

[Sha256.v](../../proofs/Sha256.v) and [HmacDrbg.v](../../proofs/HmacDrbg.v) supply classical functional references; [RomVerifier.v](../../proofs/RomVerifier.v) supplies the frozen signature's substrate and verifier statement, not SLH-DSA's algorithm. SHA-256 and HMAC-SHA-256 follow FIPS 180-4 and FIPS 198-1. HMAC-DRBG follows SP 800-90A with R-15-241d's seeding discipline as a theorem premise. The ROM verifier statement uses M3.4a's SHAKE256 reference. The VST acquisition routes were refused on prover compatibility and available content. Native audit accepted 216/145/163 constants with empty assumptions and kernel recheck; published answers, survivor-driven statements and host checks passed. No binary, target refinement, constant-time, masking or computational reduction is accepted.

  * Five findings, two of them register acts reported rather than closed here.
    * **R-09-005a's permutation figure is not convicted or discharged by a call count.** The census bounds permutations from below and never from above, so a lower bound of 764 calls neither establishes the entry's figure nor refutes it, and the `Example` that computes it says calls in its own name, not permutations.
    * **The comment at [proofs.py](../../tools/vos/cli/proofs.py):435-437 justifies its ordering on a promise the ordering does not keep.** It puts rocqchk last because a witness the artifacts do not carry is "worth reporting in seconds rather than after a re-check of the whole tree", but `scan_witnesses` runs inside the compile loop and its verdict is reported only after every file has compiled.
    * **[THIRD-PARTY.md](../../THIRD-PARTY.md)'s Fiat-Crypto build section stated two claims false against the tree it measured.** `rewriter` does carry licence texts, `COPYRIGHT` naming three arms with `LICENSE-MIT`, `LICENSE-APACHE` and `LICENSE-BSD-1` beside it, so only a search for a file named exactly `LICENSE` finds nothing; and a zero of built objects was stated over `bedrock2/src`, a path the recursive checkout does not carry at all, where the tree `SKIP_BEDROCK2` declines is `rupicola/bedrock2/bedrock2/src`, present with 151 `.v` files and no `.vo`, beside `rupicola/src` with 66 and none.
    * **A thirty-two-bit shift probe spelled as one `nat` literal is a unary numeral the evaluator materializes before it shifts.** That reading took the guest VM down twice before the cause was found.
    * **The proof gate's runtime now exceeds the default command timeout an agent session applies to a foreground command, and its failure under a kill is silent.** The gate reports 5,180 constants over 21 files where it reported 4,656 over 18, and a killed run prints neither a `FAIL:` line nor a rocq diagnostic, so it reads as a proof defect.

<a id="m34c-ii-the-fiat-crypto-generator-run-and-its-tracked-emission"></a>

##### M3.4c-ii · The Fiat-Crypto generator run and its tracked emission

**Archived estimate** · M3 · 2.4 h actual · agent-parallel

[The emission record](fiat-crypto-emission.md) binds the Fiat-Crypto pin, reviewed nested licences, successful build/generator identity and two incorporated 32-bit 25519/P256 headers. Independent execution of the same generator reproduced every raw/wrapped byte; this was not an independent toolchain build. Both interfaces compiled and 6,786 results agreed with an integer oracle; focused source/mutation checks passed. Unexercised helpers, complete protocols, target refinement, constant time and WCET remain outside acceptance. The 2.4 h cost is a conservative overlapping upper bound, excluded from calibration.

Landed: Tier A.

<a id="m34d-the-aead-in-gallina"></a>

#### M3.4d · The AEAD in Gallina

**Archived estimate** · M3 · 4 h actual · agent-parallel

[AesGcm.v](../../proofs/AesGcm.v) supplies the AES/GHASH/GCM functional reference with published answers and discriminating alternatives. Native audit accepted 242 file constants without assumptions; host checks and the declared sample of 40 weakenings passed. Its prover was the whole mutation oracle because the vector harness reaches none of this file. MixColumns bijectivity and the Sail/Gallina table join remain open; binary constant time, masking, target execution and computational security are not claimed.

Calibration: no original estimate was recorded; excluded from the fit.

  * Twelve findings, eight of them register acts reported rather than closed here.
    * **No entry fixes the symmetric key length.** R-10-024 names the cipher and stops.
    * **No entry fixes the tag length.** SP 800-38D admits 128, 120, 112, 104 and 96 bits generally and 64 and 32 for named applications only; R-10-022 makes the tag the stored checksum and fixes no t.
    * **No entry fixes the nonce length or which initial-counter construction is taken.** SP 800-38D splits the two at a 96-bit nonce, the short arm a concatenation and the long one a GHASH of the nonce and its length.
    * **No entry carries the per-key invocation bound.** SP 800-38D bounds the invocations of the authenticated encryption function under one key, and no entry in this register states a bound of any kind; R-05-126b's linear nonce grade forces freshness and not a count.
    * **What a per-extent AEAD authenticates besides the extent is unstated.** R-10-022 and R-10-022a say where the nonce and the tag live and say nothing about the associated data, where an extent sealed with none and one sealed with its own address open differently against the block services R-10-021 puts below the integrity line and leaves free to move a block.
    * **One entry names two tag constructions and another freezes one of them out.** R-10-022 writes *the Poly1305/GHASH tag serving as the stored checksum* where R-10-024 freezes the cipher to AES-GCM and ChaCha20/Poly1305 out.
    * **The constant-time entry's enumeration names a primitive the frozen suite does not carry.** R-05-067 lists Keccak, AES, ChaCha and the lattice NTT and samplers as the control-flow-heavy primitives hardened and then verified on the artifact, and ChaCha is what R-10-024 freezes out; those two entries are the only two in the register that name it.
    * **No entry fixes the oracle pair for an authored AEAD**, as none fixes it for an authored hash: R-15-058 names FIPS 202 and the ACVP vectors for the model's Keccak unit and nothing names anything for this one, while M3.4's own cell wants two oracles of independent verification lineage and decides neither.
    * **The differential pair this file claims is held by no rule.** One file derives the tables the curated model transcribes and each gate decides its own side, so a table edited on one side alone leaves both gates green and the pair silently reduced to two transcriptions.
    * **MixColumns is the one step map not shown a bijection**, so the composite claim that AES is one is an obligation this file states of itself and leaves open: no prelude-only proof of the linearity step between the algebraic unit and the spanning-set round trip was found inside this item.
    * **A published literal is recomputed before it is written down, or it is a transcription and not a known answer.** Every constant this file quotes was produced twice and held equal before either reached the file; a single-source literal makes the check that quotes it a check against the transcriber's memory.
    * **Three seeded weakenings survived across two samples, and every one was a site nothing above it decided.** The key expansion's *Nk greater than six* guard is the first: `6 < Nk` and `7 < Nk` agree at 4, at 6 and at 8, so no key length FIPS 197 admits can part them and every published vector accepts the six one higher.

  * Landed: Tier A.

Related findings: F-205d.

<a id="m34b-ml-kem-and-ml-dsa-in-gallina"></a>

#### M3.4b · ML-KEM and ML-DSA in Gallina

**Archived estimate** · M3 · 5.1 h actual · agent-parallel

[The functional reference](../assurance/pq-reference-contract.md) supplies PqArith transforms/codec inverses, ML-KEM-1024 and ML-DSA-87. Native audits and kernel rechecks accepted their closed statements; official/hash/refusal campaigns, generated signatures and independent OpenSSL comparisons passed. Twenty-one compile-valid semantic mutants were detected with no survivor or stillborn. [ML-KEM](../../proofs/campaigns/MLKEM-README.md) and [ML-DSA](../../proofs/campaigns/mldsa-reference.md) own pins, hashes and replay limits. No general multiplication correspondence, security reduction, universal failure bound, binary constant time, masking, production entropy, target refinement or Wasm integration is accepted. The 5.1 h overlapping session bound is excluded from calibration.

Landed: Tier A.

<a id="m35-reach-the-machine-mode-kernel-through-measured-boot"></a>

### M3.5 · Reach the machine-mode kernel through measured boot

**Archived completion**

M3.5a accepts the host release predicate and M3.5b the finite target chain. The final target campaign releases through the RoT, measured M-mode bytes and kernel verifier under [the boot-handoff contract](contracts/boot-handoff.md#9-the-target-chain). Child records own their tested revisions, receipts, retained estimates and limits; no earlier partial checkpoint substitutes for the final chain evidence.

Landed: Tier A.

Retained evidence: [`/root/build/lane-bootchain-20260927/boot-release-target/report.json`](retained-evidence/root/build/lane-bootchain-20260927/boot-release-target/report.json.archive.gz).

Related findings: F-443, F-434, F-435, F-436, F-437, F-438, F-439, F-440, F-441, F-442, F-394.

<a id="m35a-bind-real-signatures-to-the-measured-host-release"></a>

#### M3.5a · Bind real signatures to the measured host release

**Archived estimate** · M3 · 3 h retained estimate, actual n/a · agent-parallel

The [release harness](../../firmware/README.md) uses actual SLH-DSA-SHAKE-256s over disposable lifecycle roots, including signed-prefix race and release ordering. At code revision cda686d1, all 28 cases and 102 SHAKE comparisons passed; the separate crypto campaign passed 140 records. Source/emulator identity and abnormal-process refusals were reviewed. The stage runs on the host; the cut-off RoT target trial is not a pass, and M3.5b owns actual target execution. Historical authoring intervals are irrecoverable; the 3 h estimate, range 2–4, remains a planning weight with actual n/a.

Calibration: split estimate 3 h, range 2–4; retained estimate, actual n/a.

Landed: Tier A. Independent review read the callback, race, source binding,
failure handling and capability producer. The settled batch retains the Host CI
requirement and both Guest CI lanes; a pending guest run is not counted as passed.

Retained evidence: [`/root/build/critical-fanout-20260926/boot-final/report.json`](retained-evidence/root/build/critical-fanout-20260926/boot-final/report.json) (SHA-256 `b7fe77239e81f8c3e896674af35936e1f0a15654c03875052a8f134a5b4fc889`).

<a id="m35b-lower-and-compose-the-remaining-measured-boot-chain"></a>

#### M3.5b · Lower and compose the remaining measured boot chain

**Archived estimate** · M3 · 8.5 h retained estimate, actual n/a · agent-parallel

[The target chain](contracts/boot-handoff.md#9-the-target-chain) executes ROM measurement/signature release, runtime watchdog/reset/A-B recovery, separately signed M-mode verification and main-die kernel verification. [Run 37103959681](https://github.com/symbiogenesis/FreeHold/actions/runs/37103959681) passed all fifteen cases at 46c9ecef, with joined source/crypto identities reviewed. Receipt fields remain milestone_acceptance: open; this note records acceptance against the contract. [Section 9.15](contracts/boot-handoff.md#915-what-the-predicate-does-not-decide-and-findings) retains concurrency/privacy, response-authentication, timing, production reset, counter clearing/root enrollment/reset-vector, item-7 and kernel-acceptance limits. The 8.5 h estimate, range 6–11, remains retained because complete cross-session authoring intervals were not captured.

Calibration: split estimate 8.5 h, range 6–11; retained estimate, actual n/a. The contract, model, RoT, M-mode and campaign lanes ran as agent-parallel worktrees across sessions whose authoring intervals were not recorded, and the hosted campaign's wall-clock time is execution rather than effort.

  * Three findings.
    * **The eleven shards of one run built eleven distinct simulators from one model source map.** Every shard's simulator and build-receipt digests differ, where the runs F-720 records agreed within each run.
    * **The main-die ML-DSA-87 runs nearly reach section 9.14's sizing.** They took 404 to 568 s, the slowest at 95% of the 600 s per verification the section sizes and 32% of the 1,800 s main-die timeout; the boot runs that release took 6,930 to 7,224 s, at most 60% of the 12,000 s boot timeout.
    * **The watchdog challenge read after arming is one value in every boot run that arms.** All five read 14413068468049837094, the composition's seeded entropy source giving every boot the same value, so the campaign shows the challenge nonzero and not that it varies between boots.

  * Landed: Tier A. The integrator read every shard receipt against section 9.12's table and the joined receipt's freeze against the crypto manifest before recording acceptance. The landing revision follows the Host CI and Guest CI handoff; a pending guest verdict is not counted as passed.

Retained evidence: [`out/boot-chain-target/37103959681/report.json`](retained-evidence/out/boot-chain-target/37103959681/report.json.archive.gz) (SHA-256 `67c0ecdb285f2e3c31479e344393ae9af2fc3621f6f180852ead68a847dd84fa`); [`out/boot-chain-target/37103959681/cold-boot/report.json`](retained-evidence/out/boot-chain-target/37103959681/cold-boot/report.json.archive.gz); [`out/boot-chain-target/37103959681/recovery-latched/report.json`](retained-evidence/out/boot-chain-target/37103959681/recovery-latched/report.json.archive.gz); [`out/boot-chain-target/37103959681/revert-past-bound/report.json`](retained-evidence/out/boot-chain-target/37103959681/revert-past-bound/report.json.archive.gz); [`out/boot-chain-target/37103959681/entropy-halt/report.json`](retained-evidence/out/boot-chain-target/37103959681/entropy-halt/report.json.archive.gz); [`out/boot-chain-target/37103959681/lifecycle-raw/report.json`](retained-evidence/out/boot-chain-target/37103959681/lifecycle-raw/report.json.archive.gz); [`out/boot-chain-target/37103959681/runtime-signature-corrupt/report.json`](retained-evidence/out/boot-chain-target/37103959681/runtime-signature-corrupt/report.json.archive.gz); [`out/boot-chain-target/37103959681/runtime-digest-mismatch/report.json`](retained-evidence/out/boot-chain-target/37103959681/runtime-digest-mismatch/report.json.archive.gz); [`out/boot-chain-target/37103959681/mmode-below-floor/report.json`](retained-evidence/out/boot-chain-target/37103959681/mmode-below-floor/report.json.archive.gz); [`out/boot-chain-target/37103959681/mmode-signature-corrupt/report.json`](retained-evidence/out/boot-chain-target/37103959681/mmode-signature-corrupt/report.json.archive.gz); [`out/boot-chain-target/37103959681/main-die/report.json`](retained-evidence/out/boot-chain-target/37103959681/main-die/report.json.archive.gz); [`out/boot-chain-target/37103959681/watchdog/report.json`](retained-evidence/out/boot-chain-target/37103959681/watchdog/report.json.archive.gz).

Related findings: F-738, F-745, F-721, F-722, F-746, F-756, F-758, F-762, F-766, F-770, F-771, F-772, F-773.

<a id="m36a-state-and-refute-the-ordered-sequence"></a>

#### M3.6a · State and refute the ordered sequence

**Archived estimate** · M3 · 5 h actual

[DischargeSequence.v](../../proofs/DischargeSequence.v) states reset hold, tag discharge, worst-corner dwell, single completion read, fail-stop and sanitization order. Inhabited parameters and generated alternatives discriminate those obligations. Native audit accepted 76 file constants without assumptions; seeded weakenings and host checks passed. It is a statement artifact without device execution; the register subsequently answered the five reported decisions.

  * Five findings, every one a register gap reported and not closed; the register has since taken all five.
    * **R-15-247d's data-plane disjunction had no arm selected, and the §11 budget read differently on each.** The entry has the data plane deterministically cleared *or* its discharge confirmed, R-15-247b commits both planes atomically at the granule so one pass would satisfy it, and R-17-024a insists the two are two boundaries.
    * **The completion indication's arity against the bank staggering was unstated, and the silence was observable rather than harmless.** R-15-247f states a single read and R-15-247g stages the discharge in phases over banks; one read per transition, one per phase and one per bank are three §11 terms and three degrees of partiality visibility.
    * **R-15-247d's acceptance clause is a necessary condition and not its criterion, found by writing the proof.** *No path admits a partially sanitized bank* is stated of a bank the pass reached and did not finish, so a bank nothing reached satisfies it, and the reader that **is** that clause is shown to admit an undrained domain.
    * **R-15-247h's reset hold had no scope, and R-15-190 was where the two readings parted.** The entry held every application core, DMA engine and capability-bearing fabric initiator in reset while the sequencer ran; R-15-190 keeps exactly one island live across standby with R-15-192 running paging reception on it as an admitted hard task, and R-15-190a admits a bulk domain taken OFF at that transition.
    * **Where the fail-stop latch lives was unstated.** R-15-247f and R-15-189n both latch on a negative reading and neither said in which power domain the latch sits, which matters because R-15-247q puts the discharge on the path that collapses the rail.

  * Landed: Tier A.

## M4 · Kernel

<a id="m41-decide-revocation-sweep-quanta"></a>

### M4.1 · Decide revocation sweep quanta

**Archived estimate** · M4 · 1.5 h actual

**Original landing tier** · unrecorded

Declined quiescent-point sweep restructuring and retained R-08-007's incremental/preemptible background-slot discipline. [The alternatives record](../background/architectural-alternatives.md) owns grounds and reopening evidence: bitmap revocation is not reachability tracing and this design claims no mutator-overlap property for the proposed rule to discharge. Decision review/checker passed without a register/co-read change.

<a id="m41a-decide-the-kernel-specification-provenance-fork"></a>

### M4.1a · Decide the kernel-specification provenance fork

**Archived estimate** · M4 · 1 h actual

**Original landing tier** · unrecorded

Chose an authored kernel specification derived from this repository's design. Reviewed seL4 spec/proof objects are GPL-2.0-only and were not translated or incorporated; [THIRD-PARTY.md](../../THIRD-PARTY.md) records object-level terms and declined arms. The decision preserves clean specification ownership rather than importing incompatible derivative content.

<a id="m41b-decide-the-kernel-c-provenance-fork"></a>

### M4.1b · Decide the kernel-C provenance fork

**Archived estimate** · M4 · 0.4 h actual

Chose authored kernel C against the local Gallina specification. S7's file-level licence read rules out incorporating CHERI-seL4/CHERI-Microkit kernel sources under this tree's terms. [THIRD-PARTY.md](../../THIRD-PARTY.md) records the refused source and alternatives; implementation forfeits the maintained-code start-from. This is a provenance decision, not completed C implementation.

  * Landed: Tier A.

<a id="m42a-the-partition-context-the-switch-and-the-cyclic-executive-schedule"></a>

#### M4.2a · The partition context, the switch, and the cyclic-executive schedule

**Archived estimate** · M4 · 9 h actual

**Original landing tier** · unrecorded

[PartitionContext.v](../../proofs/PartitionContext.v) and [CyclicExecutive.v](../../proofs/CyclicExecutive.v) specify scalar restore/pending state, switch costs and schedule admission with arbitrary composition parameters and non-vacuous refutations. Native audit accepted 85 file constants without assumptions; seeded weakenings and host checks passed. Neither artifact executes a switch. S1's later register decisions are carried back at S25.

  * Eight findings.
    * **R-07-031a's acceptance criterion audits an artifact that does not exist.** The criterion reads *the invocation list is enumerated and closed*, and no artifact here carries that enumeration: not the register, the spec, `proofs/`, the model or `corpus/`.
    * **R-07-029 and R-07-037a state incompatible things about the same act, and R-12-096 adds a third voice.** R-07-029 makes IPC synchronous endpoints; R-07-037a makes a compartment run to completion *with no blocking call*; R-12-096 has a ring consumer *sleep*, a word the register defines nowhere.
    * **Whether the R-07-037b rotation swaps R-07-044's pending bits is unstated, and the silence is observable rather than harmless.** R-07-037b has the intra-slot step *swap register and partition context* and R-07-044 states its discipline at the switch; neither says what the rotation does with the interrupt-file pending bits.
    * **A same-label group member begins its reaction on state the rotation does not clear, and no entry says what it may assume about it.** [The profile](../hardware/isa-profile.md) makes the vector CSRs zeroize rather than save, R-07-014c makes `vmclear` the one instruction that clears them, and R-07-037b's intra-slot step omits that pass; its ground for the omission decides confidentiality rather than this, and R-07-014b's sink-before-yield is scoped to a computation that spans slots.
    * **R-11-023's criterion enumerates the admission check's inputs more narrowly than R-11-006 and R-11-009 state the check.** The criterion says the interval arithmetic quantifies over *widths and offsets and never occupants*, while R-11-006 states it over slot WCETs and each task's period and R-11-009 requires the switch-duty ratio counted explicitly.
    * **R-15-220 fixes partition-switch cost at three terms and names neither the total restore nor R-07-044's pending swap among them.** Its terms are `fence.t`, one `vmclear` pass and OPP relock, and R-18-009 treats those as the whole of it.
    * **The surviving object count is five in the prose and three or four in the register, and nothing enumerates the five.** [The spec](../spec.md) and [the inspirations](../background/inspirations.md) each speak of five surviving classes without naming them and disagree on what happens to them; R-07-027 enumerates three, R-07-031a names four ABI groups one of which is not an object, and R-08-004d puts the grant table outside the restored classes, while R-07-020's criterion quantifies over an *object inventory* nothing enumerates.
    * **The rule registry has a gap at K-64 that nothing records and no rule can see.** [The registry](../../tools/check-rules.md) runs K-63 straight to K-65 with no struck row and no retirement note, and the id occurs nowhere else in the tree.

<a id="m42b-endpoint-and-notification-ipc-and-the-surviving-object-inventory"></a>

#### M4.2b · Endpoint and notification IPC, and the surviving object inventory

**Archived estimate** · M4 · 9.5 h actual · agent-parallel

[EndpointIPC.v](../../proofs/EndpointIPC.v) specifies the closed invocation/object inventories, rendezvous/refusal IPC and pending visibility while leaving undecided ABI/magnitude choices as parameters. Native audit accepted 471 file constants with empty assumptions; all 274 live mutants and host checks passed. This accepts statements/refutations, not executable IPC; the nine register questions remain reported.

  * Nine findings, every one a register gap reported and not closed, at a through g and i and j of the artifact's own header; a tenth lettered entry records that every composition magnitude is a field and is not an open question. **Two of the nine are new, and each is a question this artifact's own first draft decided by fiat and this version reports instead.**
    * **The badge width of the message transfer shape is unfixed.** R-07-031 fixes the transfer and R-15-007 the bit budget, and nothing joins them, so the transfer is stated over an arbitrary width.
    * **What a typed refusal's type enumerates is unfixed.** R-07-029a requires the refusal and names no cause set.
    * **Which of the closed five invocations may refuse is unfixed**, owed at R-07-029a or R-08-004c.
    * **The ABI numbers themselves are fixed nowhere.** R-07-031b closes the surface at five and numbers none of them; the artifact exhibits a second numbering over the same five that passes the same check, so the choice is exhibited rather than argued.
    * **What a re-offer costs and how many are admitted is unfixed**, owed at R-07-042 or R-11-010.
    * **Whether a notification word is per partition, per endpoint or per ring is unfixed**, owed at R-12-096 or R-08-032.
    * **Whether an endpoint's readiness is one bit or one per offering peer is unfixed**, owed at R-07-029.
    * **What carries the compositor's request for a focus rebinding, a rung selection or a suspension is unfixed, and so whether the three trap.** R-07-031b names the three as kernel-enacted at a major-frame boundary without saying what carries the request, so the trap surface is a parameter and the one result that would otherwise turn on the gap is proved of every admissible value.
    * **Which of create, derive and revoke each surviving object class has is unfixed.** R-07-027a states the lifecycle only negatively of the two tables, R-07-031a deletes the derivation invocation and R-07-031b's closed five carries no create, so the artifact states the distinction the entry does draw and exhibits a second map discharging both obligations while disagreeing at cells no obligation reads.

  * Landed: Tier A.

<a id="m43-exercise-capability-lifecycle-ipc-and-slot-faults-through-wasm"></a>

### M4.3 · Exercise capability lifecycle, IPC, and slot faults through Wasm

**Archived estimate** · M4 · 4 h actual · agent-parallel

Added generated IPC vectors/properties and the first real repository client staged through CertiRocq to Wasm. The oracle passed 84 checks and its deliberate wrong-source control failed; 31 property sets and the generated vectors passed. Twelve decider mutations were stillborn at prover compilation, so the Wasm oracle measures compiled-pipeline agreement rather than additional decider-defect coverage. The statement artifact's separate 274 live mutants were detected.

  * Landed: Tier A.

<a id="m44a-execute-the-bounded-scalar-kernel-composition"></a>

#### M4.4a · Execute the bounded scalar kernel composition

**Archived estimate** · M4 · 10 h retained estimate, actual n/a · agent-parallel

[The finite target recipe](../../kernel/README.md#finite-compiled-target) compiles scalar C, consumes authenticated boot output and checks descriptor/authority, timer-separated slots, exact restored values/tags and revocation completion. At cda686d1, all ten observations/fourteen executed defects had expected decisions; corrupted switch output and missing fence fail independent traces despite HTIF success. Corpus regeneration matched released bytes and passed 22 checks, digest 96176f2ae55df528. This is finite trusted-text evidence, not general ownership/admission/reuse or multi-hart proof. The 10 h estimate, range 6–14, is retained with actual n/a because historical C authoring intervals were not recoverable.

Calibration: split estimate 10 h, range 6–14; retained estimate, actual n/a.

Landed: Tier A. Independent source review verified the input/output boundary,
descriptor equality, protected authority and restore protocol repairs. The
broader parent remains open under M4.4b. Host CI and both Guest CI lanes form
the settled batch's hosted handoff; pending guest evidence is not a pass.

Retained evidence: [`/root/build/critical-fanout-20260926/kernel-final/report.json`](retained-evidence/root/build/critical-fanout-20260926/kernel-final/report.json.archive.gz) (SHA-256 `48ef22ca4918dfc5bf0e5be5acaa0d5e70ee9a6e318c0d58cf97e420c1c93a3e`).

The bounded scalar acceptance checks partition-root and shared-window
authority, exact merged-register and tag restoration, and one entry per
declared slot in frame order. The accepted scalar subset has an empty
partition-nameable CSR roster. The handoff reader preserves declared save
areas and refuses malformed lengths and capacities. Static slot-duration
bounds remain with the cyclic executive. [Kernel findings F-418–F-429](../assurance/findings-register.md#m4--kernel) · [Scalar restore emitter](../../kernel/README.md#scalar-final-restore)

At `8c9c437a`, the host comparison matched 1,668 generated kernel decisions,
110 release expectations, 15 fixed controls and 290 trace verdicts. All 42
compiled mutants were killed. The focused restore campaign at `67bc3562`
passed four valid tag patterns, six executable defects and six host controls.
The independent trace check refused duplicate restoration and a missing fence
after successful HTIF exit. The source-bound target report has SHA-256
`45ddf0833a6dff9c950869eb25357ecd0f128040658659a4cb27b1d78b57e566`.
[Scalar restore campaign](retained-evidence/root/build/progress-fanout-20260925/kernel-restore-final/report.json.archive.gz)

<a id="m44b-i-bind-scalar-restart-and-service-effects"></a>

##### M4.4b-i · Bind scalar restart and service effects

**Archived estimate** · M4 · 4 h retained estimate, actual n/a · agent-parallel

[The scalar integration](contracts/boot-roster.md#2a-scalar-integration-and-producer-joins) joins the real non-ASR supervisor, lifecycle consumer and copy service. The three-case target aggregate passed on code c8a7234e63b44252a8fd43f990b589c452585336 and source/model manifests remained current at 6daf827225308987fbc885ef1196e6c3f3cca028. Restart, stale grant and incomplete completion controls check actual release timing, clearing and saved-context retirement. The holder set has no external loans and zero joined protected-call depth; supplemental depth-two/private-loan fixtures do not extend it. Instruction-tick source bounds establish no physical WCET. M7.1 owns authenticated boot/full roster, M4.4b-ii group/elastic and general pending/CSR duties, and M4.4b-iii V/M restoration. Original estimate 4 h, range 2.6–5.4, actual n/a because component/review/integration intervals were inseparable.

* Landed: Tier A. Independent holder and timing reviews cover the settled
  composition, its refusal controls and the remaining scope above.

Retained evidence: [`/root/build/scalar-join/report.json`](retained-evidence/root/build/scalar-join/report.json.archive.gz) (SHA-256 `dc203e82975804680726910504d08e46d0e56f834e07b0a656b349cd2c1f7b0b`); [`/root/build/fanout-20260926-integrated/kernel-effects-settled/report.json`](retained-evidence/root/build/fanout-20260926-integrated/kernel-effects-settled/report.json) (SHA-256 `f76726e2814a1a9fe5a2f104dd62cc659ad012d761e8821d7d7f14a0ec92895d`); [`/root/build/lane-scalar-effects-20260926/kernel-protected-final/report.json`](retained-evidence/root/build/lane-scalar-effects-20260926/kernel-protected-final/report.json.archive.gz) (SHA-256 `530b6c06ac0676bba84612e09725dff6b0ea7349214789658d073f8322ec4e0a`); [`/root/build/fanout-20260926-integrated/copy-loan-final/report.json`](retained-evidence/root/build/fanout-20260926-integrated/copy-loan-final/report.json) (SHA-256 `b45634083b3a73aabec0fb6fa59bbf11b522f6320168cc91600cdcc3bbf9c308`); [`/root/build/supervisor-target/report.json`](retained-evidence/root/build/supervisor-target/report.json.archive.gz) (SHA-256 `0ada634502d5d22c38bc5ab20a9656b75945b5836df6ee99ff78092bbd5d7c8e`); [`/root/build/fanout-20260926-integrated/lifecycle-refusals/report.json`](retained-evidence/root/build/fanout-20260926-integrated/lifecycle-refusals/report.json.archive.gz) (SHA-256 `c8a12f36e182fa54ccfa34d9c5f1bbfa770ed8021171137a0313dc19099f8b60`).

## M5 · Storage and objects

<a id="m51-specify-l0-recovery-and-the-l1-abstract-index"></a>

### M5.1 · Specify L0 recovery and the L1 abstract index

**Archived estimate** · M5 · 6 h actual · agent-parallel

[JournalIndex.v](../../proofs/JournalIndex.v) supplies abstract L0 recovery/L1 index statements, not a B-tree implementation. Structural admission checks node completeness, bounds, occupancy and terminating height, with general walk bound and cycle refusals. Both recovery disciplines are exhibited without choosing a normative arm. Native audit accepted 390 file constants without assumptions; all 210 live mutants and host checks passed. No code was extracted or run against storage hardware; M5.3 retains executable storage.

  * Eight findings, every one a register gap reported rather than closed.
    * **R-10-002 states no property of a commit.** It is a four-layer roster and a prover-provenance criterion, so the multi-block atomicity obligation is owed at R-10-036, whose acceptance clause is the one saying no partially updated region is ever committed.
    * **No entry chooses a recovery discipline.** R-10-002 names the GoJournal lineage and states no recovery rule; R-10-001a states the enumerate-and-select rule of the root copies and not of the log.
    * **No entry of §10 states a block-reuse rule.** R-10-010's refcounted extent sharing is the nearest thing and states no obligation over the allocator; R-10-021 leaves the allocator below the integrity line trusted for availability, and R-10-027 gives the subvolumes one free-space pool without saying who may take from it.
    * **No entry fixes an atomic write unit for the persistent medium.** R-15-181 and R-15-247b fix one for the main-memory array and R-12-026 a per-page code for NAND; R-10-001a speaks of a torn write costing a copy without saying at what unit a write is atomic.
    * **No entry says an L0 record is self-verifying.** R-10-001a says it of a root candidate, and a log that cannot tell a torn record from a whole one has no recovery point at all.
    * **No entry names what ends a transaction.** R-10-036 commits a checkpoint as a single L0 transaction and names no mechanism for the commit itself.
    * **The word fanout occurs in no entry**, and no entry fixes a node's minimum occupancy or whether an empty index is a legal tree.
    * **Every composition magnitude is a field**, the demo instantiating each with a witness value that carries no claim.

  * Landed: Tier A.

<a id="m52-specify-l2-semantics-and-l3-confidentiality"></a>

### M5.2 · Specify L2 semantics and L3 confidentiality

**Archived estimate** · M5 · 8 h actual · agent-parallel

[KeyspaceDomains.v](../../proofs/KeyspaceDomains.v) instantiates the shared abstract index for typed-key/delta, transaction, snapshot, sealing and durable-state freshness statements. Native audit accepted 397 file constants with empty assumptions; all 377 live mutants and host checks passed. This is specification completion: no host/emulator execution, executable authentication or crypto/storage join is accepted. M5.3 owns implementation and two-instance/crash acceptance.

  * Nine findings, every one a register gap reported rather than closed.
    * **R-10-005 does not close its list of typed key kinds.** It names four things L2 represents, and R-10-005b adds *typed attribute value* without saying whether an attribute is a fifth kind or a component of the four.
    * **Whether a stored extent's existence is observable to a reader holding no key for its domain is unstated.**
    * **Whether an extent's plaintext length is observable is unstated, and no entry bounds the leak.** This is the largest-consequence gap of the nine: a file-length channel is the residual a disk-encryption design ordinarily books explicitly.
    * **Whether the confidentiality-domain label of a stored extent is observable is unstated.**
    * **Whether the rescan-required marker occupies a slot of the declared queue bound or stands beside it is unstated.**
    * **Whether a recorded right may be persisted into a key is unstated**, where R-10-005b forbids a capability and R-08-037a admits exactly one durable record that names rights and confers none.
    * **R-10-005c names no order over its deltas.**
    * **What a `Fresh` region's version is, and what unit a region is, are unstated.** R-10-013c computes one root over *the version of every `Fresh` region* without saying whether that version is a counter, a content digest, or R-10-005's own snapshot version, and R-10-035 does not fix a region's extent in the keyspace.
    * **Every composition magnitude is a field**, including the kind roster and the snapshot's declared cost.

  * Landed: Tier A.

<a id="m53a-generate-and-execute-block-device-payload-families"></a>

### M5.3a · Generate and execute block-device payload families

**Archived estimate** · M5 · 0.3 h actual · agent-parallel

[The payload campaign](../../model/test/unit_tests/block_payload.cpp) runs the generated Sail model under the landed contract. At d9489c76, generated pattern/write/read/staging families compare the entire allocated medium and returned bytes; a deliberate wrong byte fails. Canonical model build/wait and integrator review passed; combined receipts are recorded with M5.3c. Host-image persistence and authentication remain M5.3d's work.

Landed: Tier A.

<a id="m53b-execute-every-block-device-reset-boundary"></a>

### M5.3b · Execute every block-device reset boundary

**Archived estimate** · M5 · 0.3 h actual · agent-parallel

[The reset campaign](../../model/test/unit_tests/block_reset.cpp) derives boundaries/buffers from model owners and exercises 516 resets plus stale responses, tears, corruption, priority and complete volatile cleanup. Both deliberate controls fail their intended comparisons. Canonical build/wait and focused campaign/control tests passed at 9b17f499. This covers explicit modeled reset, not process-exit persistence; M5.3d retains that join.

Landed: Tier A.

<a id="m53c-exercise-block-device-capability-refusals-through-htif"></a>

### M5.3c · Exercise block-device capability refusals through HTIF

**Archived estimate** · M5 · 0.4 h actual · agent-parallel

[The authority generator](../../tools/vos/block_authority.py) emits the purecap corpus from permission/composition/exception owners. At 00eec542, valid accesses and 24 capability refusals pass 10 HTIF groups; wrong-byte/refusal/cause variants assemble and fail, so compilation is not credited as detection. Corpus digest verification, focused host/guest controls, typechecks and combined build validation passed. Finite device evidence supplies neither kernel authority distribution nor the complete storage image; M5.3d retains both.

Landed: Tier A.

The [validation receipt](retained-evidence/out/evidence/block-integration-validation.json.archive.gz)
includes the host summary and negative controls. The [composition baseline](retained-evidence/out/evidence/block-authority-compose-baseline.json)
and [native model build receipt](retained-evidence/root/logs/model-build-block-integration-20260919.json)
bind the test inputs.

<a id="m55-prove-witness-policy-continuity"></a>

### M5.5 · Prove witness-policy continuity

**Archived estimate** · M5 · 1.1 h actual · agent-parallel

[WitnessContinuity.v](../../proofs/WitnessContinuity.v) proves policy/history intersection, qualifying epoch continuity, recovery and unique terminal destinations with explicit authentication/durable witness assumptions. Native audit at ba6de0b89c75c13122c79c067226495270f38a42 accepted 283 constants with empty assumptions and kernel recheck. Bounded policy/quorum qualification, behavioral cases and Python/Gallina decisions agreed; independent review passed. No mutation verdict is claimed. U-20 owns crypto foundations, M6.2c executable reader/refinement and M5.4 transaction integration.

  * Three findings.
    * **F-389:** the recovered draft over-quantified symbolic-signature authentication. Restricting it to received certificates and jointly constructing the complete safety premises closes the vacuity.
    * **F-390:** the recovered predicate ignored malformed or duplicate extras and policy validity. Strict whole-certificate admission now guards every client transition, checked by generated cross-model decisions.
    * **F-391:** checkpoint-prefix compatibility left the destination policy unconstrained. Full terminal-statement uniqueness and recovery refusal cover alternate destinations.

Landed: Tier A. The read accepts the actual reference model and quantified theorem under the stated external assumptions; release-level independent specification review and the local executable reader remain separate obligations.

## M6 · Userland spine

<a id="m60a-decide-the-control-plane-compiler-provenance"></a>

### M6.0a · Decide the control-plane compiler provenance

**Archived estimate** · M6 · 1 h actual

**Original landing tier** · unrecorded

The control-plane route uses Vélus as a contained build-time producer under its separately read Inria non-commercial grant. [THIRD-PARTY.md](../../THIRD-PARTY.md) owns the licence reading, including use restrictions, reciprocal distribution and termination. CompCert's grant does not extend to Vélus.

This route supports the proof of concept and requires new terms for changed commercial use. Obtaining separate terms and authoring the control plane directly in Gallina remain untaken alternatives; the latter forfeits Lustre's structural WCET, determinism and causality argument.

<a id="m60b-author-the-typed-idl-profile"></a>

### M6.0b · Author the typed IDL profile

**Archived estimate** · M6 · 7.5 h actual · agent-parallel

[The typed IDL profile](../languages/idl-profile.md) specifies the type/wire mapping, declared parameters and Gallina skeleton boundary. WIT supplies the type-layer start-from and FIDL the bytes-plus-out-of-band-authority discipline; their actual permissive licences are read in [THIRD-PARTY.md](../../THIRD-PARTY.md), with no source copied. The Wasm Canonical ABI and FIDL's unverified marshalling are not adopted.

The profile specifies bounded constructors and packed canonical encodings. Ring schema content lives inside this mapping; [the reference declaration](../../interfaces/ring-reference.json) and [ring generator](../../tools/vos/cli/ring.py) supply its present Gallina artifact. Verified parsers, marshalling, systems-language bindings, admission behavior and register-owned decisions remain unsupplied. R-12-013 excludes the kernel ABI; interpreted Wasm stays within its embedding boundary.

The repair's focused document/checker, mutation, type and tool evidence passes. K-89 holds generated equality, not semantic agreement with the profile. Recorded actual is agent-session wall-clock, excluding the review-gate repair charged at M6.4.

  * Twenty-four findings, nineteen of them owed acts reported rather than closed: seventeen are register gaps, and the other two are a coverage cell this item leaves stale and the crown-jewel row it reports ready and does not flip.
    * **The component model states its terms through a one-line pointer and the forge reports its licence as `NOASSERTION`.** A reading that stopped at the forge would have carried no instrument at all, and one that stopped at the announcement would have missed that the pointer defers to subdirectory licences; the tree carries none, so the deferral resolves.
    * **Fuchsia's own `LICENSE` is `BSD-2-Clause`, not the three-clause instrument the common characterization carries.** There is no *Neither the name of* clause.
    * **No register entry pins this document or names its version.** R-05-135a pins the language document by name and R-05-135b makes a bump a review-gate event; R-12-010 says fork-and-frozen and names no artifact, so an amendment to the constructor set or to the wire-format mapping is not a register edit and the gate never reads it. References: F-190a.
    * **The start-from is unnamed in the register.** Only the specification's §12 prose and [inspirations.md](../background/inspirations.md) say what the fork is a fork of, and neither is the audited artifact, so naming it is a maturity claim under R-18-001a with no register owner.
    * **Fork-and-frozen has no freeze act here.** R-15-014a gives the ISA profile a two-act freeze with a closed nine-item delta and an instrument per row; no entry says when this profile freezes, what its delta is, or what a post-freeze change costs beyond R-18-034's general amendment.
    * **No entry closes the type-constructor set.** R-12-012 restricts without enumerating what constructors exist, so §2's table is closed by the document and by nothing the gate audits.
    * **Whether a floating-point type is admitted is unstated, and it bears on canonicity.** NaN payloads and signed zero give one value several encodings, which R-05-051b forbids of any descriptor on an identity-bearing path.
    * **`string` has no admitted encoding and no statement of what its bound counts.**
    * **Which result type carries the relevance grade is unstated.** R-05-098's closed list names IDL call outcomes as one member and R-12-093 admits a per-operation closed refinement variant beside the common status set; whether each refinement is graded at its own definition in R-18-016's sense or inherits the common set's grade is undecided.
    * **The grade has no stated wire consequence.** R-18-016 places it at the definition and R-05-097 makes it a typing property, and nothing says whether it is carried on the wire, so a mapping that encodes it and one that does not are both admissible.
    * **The flow-label lattice has an owner and no enumeration, and the narrower claim is the true one.** R-07-025 fixes the confidentiality-label lattice at build with the composed topology, R-08-024 makes the fixed graph fix the lattice and the declassification points, and R-07-026 forbids either sanctioned transfer from adding a label, so the lattice is owned and composition-time, which answers the wire-or-composition question R-12-011 leaves open.
    * **Whether the IDL's own wire format is a member of the R-05-042 wire-format inventory is unstated.** R-12-024f puts translator content formats in it and R-05-046 makes each descriptor its own crown jewel; the mapping is row 3 under `CJ-IDL` rather than row 10 under `CJ-FORMAT`, and whether its descriptor is also a row-10 member, and so separately conferred, is undecided.
    * **Whether the mapping is on an identity-bearing path, and so owes an R-05-051a canonicity theorem, is undecided.** R-13-003 puts the interface descriptor inside the content-addressed manifest, which makes its encoding look identity-bearing, while R-05-051c's enumerated site list names the pack reader, the typed manifest, the content address and the deterministic-reuse key and does not name a live IDL call.
    * **The receiver-validation declaration has no vocabulary.** R-12-012a requires the IDL to declare which received values carry the index, length, offset or selector obligation and says nothing about whether that is a per-field marker, a per-operation clause, or a type of its own.
    * **One constructor has two readings and no entry says whether that is one constructor or two.** R-12-010 maps resources to capabilities and R-12-006 with R-12-007 admit only session-table indices on the data plane, so `resource` carries a control-plane reading and a data-plane reading with nothing deciding whether they are one former.
    * **Nothing bounds the size of a declaration.** R-05-143 bounds every recursive former and R-12-012 bounds every list and string, both bounds on values; the number of operations, types, fields, or worlds a declaration carries is not a runtime value and no entry bounds it.
    * **The Coq subset has no stated boundary.** R-12-010's criterion is that the admission checker verifies each Tier-1 proof is stated against the matching skeleton and R-18-037 requires conformance among four generated artifacts (the client, server, parsers and skeleton), and no entry says what a skeleton contains, so what a Tier-1 proof is stated against is undecided by the register.
    * **Two coverage cells read as though the profile existed.** `B-03` by `P-7` reads mode `proved` over R-12-010 and R-12-013a and `B-03` by `P-6` reads `admission-rejected` over R-12-012 and R-12-013, and the profile those four requirements fix did not exist when either mode was written.
    * **`CJ-IDL`'s row 3 is ready to flip and is not flipped here.** The status column reads `not authored`, §4 is the mapping that row names, and the flip is a crown-jewels edit, Tier A for the author, re-entering R-05-150's review rather than being read by this lane; this item reports the row and does not take it.
    * **No entry gives an interface declaration an identity that moves when the declaration moves.** R-12-010's criterion has the admission checker verify each Tier-1 proof is stated against *the matching skeleton* and names nothing a match is decided on; a declaration name plus a profile version does not move when a declaration is edited in place, so a proof stated against the superseded skeleton would still match.
    * **The wire mapping's encoding shape has no register owner at three places.** The byte order of multi-byte scalars, the width ladder every length, count and discriminant is drawn from, and what a descriptor variant shorter than its declared slot leaves in it are each free: R-05-051b requires that one form be admissible and decides which at none of the three, and R-12-091 fixes the slot size without saying what fills it.
    * **An encoding table is not reachable from a mapping's obligations unless something states where each declared value rides.** Every obligation of §4.2 was stated over the descriptor, which R-12-092 restricts to scalars, buffer references, a tag, a deadline and a flag set, so four rows of the encoding table encoded nothing any obligation placed and an operation taking a record or a string had no stated place on the wire.
    * **K-82's count-word vocabulary stopped at twenty where the plan's own figure convention spells word forms to ninety-nine.**
    * **The convention for an identifier inserted between two others and the permanence of identifiers collide once an out-of-order block has landed, and permanence holds.** §4.3's obligations are numbered IDL-050 through IDL-068 and sit between IDL-028 and IDL-029, where the house rule wanted IDL-028a onward; renumbering them would break the stronger rule, which this document restates normatively and the register's preamble states unconditionally.

  * Landed: Tier A.

<a id="m61a-the-supervision-tree-as-a-gallina-state-machine"></a>

#### M6.1a · The supervision tree as a Gallina state machine

**Archived estimate** · M6 · 1.2 h actual

[SupervisionTree.v](../../proofs/SupervisionTree.v) states the finite reference supervisor, roster bring-up, grant/revocation distinctions, detector/action isolation, class policy and bounded reaction/backoff rules. Composition values remain parameters. Generated and isolated refutations make each obligation observable, including threshold and zero-width hysteresis boundaries.

Proof compilation, exact zero-assumption readings, host checks and the complete seeded population pass: 146 killed, zero survivors and stillborns. The generated vector oracle reaches none of this file; all kills are the prover's. This is a statement/reference artifact, with no lowered Lustre, target execution, timing/causality proof, memory model or lifecycle implementation. M6.1b retains lowering and its joins.

  * Seven findings, every one a register gap reported rather than closed.
    * **The re-grant's extent is stated three ways and they are not one statement.**
    * **A supervised unit has no lifecycle.**
    * **What *no residue crosses the restart* quantifies over is unclear.**
    * **The minimal recovery state is named and never stated.**
    * **The backoff index's scope is three different counters.**
    * **Two ladders carry one name.**
    * **A hysteresis band may be zero-width.**

  * Landed: Tier A.

<a id="m61b-i-decide-the-supervisor-target-route"></a>

##### M6.1b-i · Decide the supervisor target route

**Archived estimate** · M6 · 1.5 h retained estimate, actual n/a · agent-parallel

The [bounded trial](../../components/supervisor/route/README.md) selects the existing C producer for M8a. Its [source-bound result](../../components/supervisor/route/result.json.archive.gz) binds Vélus `27ba860c2624ba232816591290c6c119b9ead88a`, CompCert `22c33b91d42c7df986c97b13b6cd630866a56494`, licences, toolchain and products. The real node compiles in Vélus, but the accepted purecap frontend refuses its printed parameter alignment. No target assembly, image or comparison verdict exists; this refuses the tested exchange, not every Vélus route.

The frozen C/Gallina baseline passes, and prepared start/restart rows do not replace missing target execution. M6.1b-ii retains complete Vélus delivery after M8a; M7.1b keeps actual privilege, handoff, fault and restart joins.

Accounting: original midpoint 1.5 h, range 1–2; retained planning estimate, actual n/a, excluded from calibration. The observed trial stays within its two-hour bound, but preparation and integration/review intervals were not isolated into a complete actual; approval waiting is excluded.

* Landed: Tier A. The integration review reads the failed predicate, emitted
  interface, provenance and unchanged downstream obligations. Hosted validation
  follows the batch handoff; component evidence does not assert a guest-gate verdict.

<a id="m61b-iii-normalize-the-vélus-clight-exchange-and-repeat-its-bounded-exchange-trial"></a>

##### M6.1b-iii · Normalize the Vélus Clight exchange and repeat its bounded exchange trial

**Archived estimate** · M6 · 2.5 h retained estimate, actual n/a · agent-parallel

The [alignment normalizer](../../components/supervisor/route/normalize.py) and independent [token comparison](../../components/supervisor/route/token_compare.py) pass their declared erasure/refusal checks. [The frozen result](../../components/supervisor/route/exchange-result.json.archive.gz) records native node/oracle agreement, then the first failed target predicate: the accepted typed route refuses Clight `switch`. Check 5 is not reached. The switch-free control compiles but its straight-line driver exceeds the text window; neither driver has a target run. C remains the M8a route.

Review tightens pointer-alignment refusals; retained equivalence evidence confirms repaired tools reproduce every trial product/report. Frozen identities remain unchanged. The source-bound result owns the separate post-verdict observations and provenance limits, including the licence-read attestation. Route tools pass direct pinned type/lint checks.

Calibration: original estimate 2.5 h, range 1.5–3.5, class X; retained planning weight, actual n/a. Interrupted review passes have no recoverable exclusive active intervals; completed pass durations do not establish full effort. Integration review and hosted validation are additional.

* Five findings.
  * **The accepted typed purecap route refuses every Clight `switch`, and Vélus prints each Obc conditional as one.** No Vélus node with a conditional reaches the target through the normalized exchange. Open: M6.1b-iv declares a second exchange rewrite that lowers the printed `switch` shapes and repeats the target legs; Clight `switch` typing in the contained compiler would change a build other products bind, so a shape no declared rewrite carries is priced as a separate compiler-side cell. F-472.
  * **The control driver's single straight-line `main` does not fit `compiler-diff program`'s text window.** It compiles to 242,568 bytes of text against 32,768 and is refused at layout. The unchanged probe check 4 names has the same form; its size is unmeasured because of F-472. Open: M6.1b-iv splits both row sets into programs that fit, generated from the same rows. F-473.
  * **On the switch-free control program the erasure suffices for the accepted frontend.** The program compiles with every erased position and its member alignment, and the normalized node's diagnostics carry no alignment error. Standing: the exchange result records both. F-474.
  * **Vélus reports that it could not check semantic existence for the control program; the node compiles without that warning.** Standing: the result records it for M6.1b-ii's theorem-coverage record under F-467. F-475.
  * **Under `-nomain`, Vélus's Clight generation ignores `-lib`.** The no-main arm of ObcToClight `Generation.translate` makes every generated function public whether or not `-lib` is given, so no byte distinguishes `-nomain -lib` output. The normalizer therefore decides acceptance from the main-node markers it refuses. This is a reading of the pinned source, whose files the result binds by hash. Standing: the normalizer and the route README state it. F-476.

Retained evidence: [`/root/build/lane-m61biii-fix-20260928/equiv/equivalence.json`](retained-evidence/root/build/lane-m61biii-fix-20260928/equiv/equivalence.json.archive.gz).

* Landed: Tier A. The integrator's read covers the normalizer's enumerated positions and refusals against the cell, the token comparison's independence from the normalizer, the result's first failed predicate, its retained evidence and its `post_trial` amendments, the tool repair's equivalence record, the five findings against the register, and M6.1b-iv's cell, which takes the rewrite route and leaves the contained compiler unchanged. No checker rule was added; `test_supervisor_route` and `test_retained_evidence` hold the tools and the retained copies.

<a id="m61b-iv-rewrite-the-exchanges-clight-switch-and-repeat-the-bounded-target-legs"></a>

##### M6.1b-iv · Rewrite the exchange's Clight `switch` and repeat the bounded target legs

**Archived estimate** · M6 · 0.7 h actual · agent-parallel

The [switch rewrite](../../components/supervisor/route/switch_rewrite.py) lowers only declared Vélus printer shapes to `if` chains, refusing other shapes and preserving other bytes. Independent [token comparison](../../components/supervisor/route/switch_compare.py) detects moved labels/statements; generated probe/control splits fit the target window.

[The source-bound trial](../../components/supervisor/route/switch-result.json.archive.gz) at `1f90ae78` passes every frozen check: exact producer replay, declared-shape comparison/refusals, accepted typed compilation, native/target agreement and final rehash. All 576 probe rows and 576 control rows agree; a compiled perturbed probe fails on target. F-472/F-473 close for this tested exchange, without changing contained compiler switch typing. Translation-site/printer hashes remain `0edb3ffa…`/`25a3f848…`; rewrite soundness is an argument outside the compiler theorems (F-467). C remains the M8a route.

Calibration: 0.7 h agent-parallel actual against 3.5 h estimate, range 2–5, class X; integration review and hosted validation excluded.

* Eight findings.
  * **The checkout's profile no longer has the bytes M6.1b-iii recorded.** A later commit reformatted `model/config/verifiedos.json`. The simulator ran under the recorded bytes, written from `d590c463` into the native lane, and the profile reader parses the recorded and current files to the same value. Standing: the result records the substitution. F-724.
  * **The Vélus and CompCert records in [THIRD-PARTY.md](../../THIRD-PARTY.md) list Sections 2, 3, 4 and 7 of each selected licence and omit Section 6, whose publication credit both licences ask for.** Open: the licence record states Section 6's condition. F-725.
  * **The declared shapes are a subset of what the site could print.** A switch with no case, and an empty case body anywhere but the `else-only` position, are refused. Neither occurs in this trial. Standing: M6.1b-ii's complete producer declares or refuses any further shape it meets. F-726.
  * **Vélus's Obc passes decide which shapes reach the printer.** Switch normalization moves a complete switch's last branch into the default, the two-way default insertion prints `case 0: break;`, and fusion merges adjacent switches on the same scrutinee. Measured on the control program. Standing. F-727.
  * **Vélus emits no semantic-existence warning for the switch control program**, unlike the control program of F-475. Standing. F-728.
  * **Vélus ran on authoring drafts before provisioning.** The runs came after a recorded licence read, in the authoring lane. The accepted compiler and the simulator first ran after provisioning. Standing: the result records both reads. F-729.
  * **Each control driver resets the node at its start**, so the control program's state is exercised only over runs of 24 instants. Standing. F-730.
  * **The rewrite's soundness is an argument, not a proof.** It rests on Clight expressions having no side effects and on the site's layout having no fall-through. The rewritten text, like the printed text, stays outside every theorem (F-467). Standing. F-731.

Retained evidence: [source-bound result](../../components/supervisor/route/switch-result.json.archive.gz) freezes 38 inputs, the tracked [orchestration](../../components/supervisor/route/switch_trial.py) and 15 tool identities at `1f90ae78` before provisioning. The tool identities include clang's `libclang-cpp` and gcc's `cc1`. Checks 1 to 5 pass in the 52 s after provisioning, 2026-10-03 01:53:45–01:54:37 UTC ([`/root/build/lane-m61biv-switch-20261002/trial/state/trial.json`](retained-evidence/root/build/lane-m61biv-switch-20261002/trial/state/trial.json).

* Landed: Tier A. The integrator's read covers four things:
  * the declared shapes against the translation site and the printer;
  * the comparison's independence from the rewrite, since it neither imports nor repeats the rewrite's parser and reads clang's tokens;
  * the rewrite's refusal set and its lowering;
  * the result's stages, retained copies, profile substitution and findings, checked against the register.

  No checker rule was added; `test_supervisor_switch` and `test_retained_evidence` hold the tools and the retained copies.

<a id="m62a-specify-the-composition-time-admission-path"></a>

#### M6.2a · Specify the composition-time admission path

**Archived estimate** · M6 · 12.4 h actual · agent-parallel

[AdmissionPath.v](../../proofs/AdmissionPath.v) specifies generation-wide composition admission for the golden-model roster, thin discharge records, tier obligations, move routing and ordered refusal phases. Refuting machines independently expose wrong evidence moves, phase order, partial generations and uncovered shared-service output.

Compilation, zero-assumption readings, host checks and the complete seeded population pass: 369 killed, zero survivors/stillborns. This supplies specification completion only: no serialized proof is decoded, instruction typed or hash computed. M7.1 owns executable roster admission and image-bound decisions; M6.2b separately owns the on-device CIC checker/refinement. Recorded actual sums competing author/review/repair sessions and is inflated by lane contention, rather than exclusive attended labor.

  * Eight findings, every one a register gap reported and not closed.
    * **Two enumerations this file depends on are closed nowhere in the register.** R-05-135a pins the language document, whose §8.4 fixes seven judgment forms and whose TAL-074 closes and orders six checker phases; the review gate audits the register, so an eighth form or a seventh phase is not a register edit.
    * **Tier 0's and Tier 1's evidence is stated in a vocabulary the eleven do not carry.** R-13-011 names functional refinement, non-interference, handler termination and information-flow theorems, and R-05-030 puts those outside every type system; R-06-009 hands the type-checker Tier 1's memory and ABI half and no more.
    * **No entry pairs a judgment form with the facet it discharges.** The judgment block fixes the forms and R-05-029 fixes the obligations, and nothing joins them, so the checker requires a form to be recognised and nothing about which one it is.
    * **A tier-local admission check sits outside every enumeration.** R-13-012 adds manifest consistency to the Tier-2 certificate and calls it not one of the eleven, so it is a required check no list carries.
    * **No entry says whether a roster may name one identifier twice.** R-13-001's content addressing and R-13-007's deduplication suggest an identifier is a key, and neither says a roster with two packages at one identifier is malformed.
    * **Which side of the admissible-versus-current line the composition-time act stands on is undecided.** R-11-005 makes proofs generation-scoped and R-11-005a separates admissible from current without saying whether composition compares against the versions the composer targets or the versions the device runs; and TAL-072 adds a decoder version to a verdict's key that no register entry names.
    * **Two facet partitions of the same eleven rows are in force and neither document says which one a derivation's records name.** R-05-036's move table gives thirteen and TAL-012 gives sixteen; the three extra splits take their rows' moves, so no verdict turns on it.
    * **No entry assigns a component to a tier.** R-13-011 defines the three and every roster below chooses its own, so a composed generation's tier assignment is a composition magnitude.

  * Landed: Tier A.

<a id="m62b-0a-i-charge-the-native-recursive-fixture-and-check-composed-credits"></a>

#### M6.2b-0a-i · Charge the native recursive fixture and check composed credits

**Archived estimate** · M6 · 0.11 h actual · agent-parallel

At `22401f34d` on 2026-12-21 the [native differential](../assurance/cic-checker-qualification.md#native-wire-differential) passed with `cic-corpus wire --credit-laws` on build `e902f74a64c33a914fcd742ac3f220ab074f874e956d1597f098534d2ef5998d`. Each reader agreed with Rocq on 116 conversion probes and accepted the original proof, refused the sealed dependency and accepted the restored environment. Malformed neighbors and budgets at and below the required allowances produced the expected verdicts.

The credit client `da5dc3e67e6bdb915c93b2433368d51011351dc8beb09fa617b9a48b7a31f579` passed kernel replay with closed assumptions. All four focused wire cases passed. The decoder and conversion trial takes 2–6 h of the 16–64 h estimate and the other half of Q48g-i's joint interval. M6.2b-0a-ii still requires the full judgment, independent environment, serializer proof and instantiated soundness. M6.2b-0b remains closed.

Landed: Tier A.

<a id="m62b-0a-iii-rebuild-the-recursive-wire-prefix-without-imported-declarations"></a>

#### M6.2b-0a-iii · Rebuild the recursive wire prefix without imported declarations

**Archived estimate** · M6 · 0.21 h actual · agent-parallel

On 2026-12-21 at `054481105`, [isolated prefix replay](../assurance/cic-checker-qualification.md#isolated-prefix-replay) rebuilt nine declarations from the 2,030-byte recursive export in a second Rocq process without preloaded declarations. Under both index-universe policies, the original and restored proofs passed and sealing `Nat.leb` prevented conversion. All three readers agreed on 116 conversion probes. The focused `cic-corpus wire --credit-laws` trial passed including kernel replay and closed credit assumptions, as did the five wire tests. Build identity `cf5af7b12e0e34ee32bf6d722dc2fe2cb0f63b57f328de336e6ad380ecf40b9d`.

The prior 14–58 h assigns 2–6 h to native declaration reconstruction, 1–3 h to wire scope, shape and corruption controls and 1–3 h to process isolation and binding. M6.2b-0a-ii retains 10–46 h for PCUIC judgment, cost and proof obligations. The trial relies on native kernel operations and supplies no resident checker verdict.

Landed: Tier A.

<a id="m62b-0a-iv-check-two-serialized-recursive-proofs-with-a-standalone-bounded-cic-fragment"></a>

#### M6.2b-0a-iv · Check two serialized recursive proofs with a standalone bounded CIC fragment

**Archived estimate** · M6 · 0.23 h actual · agent-parallel

On 2026-12-28 at `f53331355`, the [independent judgment](../assurance/cic-checker-qualification.md#independent-judgment-on-the-serialized-proofs)
checked the nine-declaration prefix, transitivity and reflexivity without
linking Rocq. The original and restored cases passed. Sealing the definition
blocked conversion. Exchanged proofs, ill-typed applications, invalid guards,
malformed encodings and resource shortfalls were refused. Six focused wire
tests passed. The diagnostic `cic-corpus wire --credit-laws` replay used
Rocq 9.3.1 and OCaml 5.5.2, build
`7816d6aba4b5c133fd234a5843aa947c5efcfa3e1eab00d7c16bf1938ef231fb`.
The prefix cost 24,166 work units and each judgment pass 29,347. The two
passes with the prefix charged 82,860 units, 333,025 abstract arena bytes
and 37 stack slots. The measured credit client
`436310e21f74123aad53351adef98ec905e6b252f4d8491eeb2220d6614795c5`
passed the assumption and kernel checks on this toolchain.

Of the prior 10–46 h, 2–14 h covered the standalone fragment, reduction
and cumulative charge controls. This split had no independent prior
estimate. M6.2b-0a-ii retains 8–32 h including the unavailable locked
OCaml 5.4.1 replay, serializer and PCUIC correspondence, soundness,
witnesses and cost coverage. M6.2b-0b remains closed.

Landed: Tier A.

<a id="m62b-0a-v-reconstruct-serialized-proofs-and-check-opaque-dependencies"></a>

#### M6.2b-0a-v · Reconstruct serialized proofs and check opaque dependencies

**Archived estimate** · M6 · 0.21 h actual · agent-parallel

On 2026-12-30 at `5f74048d4`, the [independent serializer](../assurance/cic-checker-qualification.md#independent-serialization-and-opaque-dependencies)
rebuilt the proof, proposition and ordered closure from decoded values.
The diagnostic replay used Rocq 9.3.1 and OCaml 5.5.2, build
`4a89bfbc656eed3ff089cf1e1b190bee2e6b64bfbcd9ec2dd0cab62eadb674f4`.
The native readers, isolated kernel and standalone checker exercised
original, sealed and restored cases. Controls detected changed binders,
seals, opaque proofs, omitted non-strict constraints, reordered or
unused entries and insufficient resources. The focused CIC checks passed
19 cases, including the six wire cases.

Transitivity used nine declarations and 2,030 bytes. The cumulative
charge was 102,187 units, 379,032 abstract arena bytes and 37 stack
slots. Addition monotonicity used 17 declarations and 4,438 bytes
with 194,336 units, 635,994 arena bytes and 49 slots. The measured
credit client `0841777e21f4e7b121520cf21904d84ba4ace1a0cd939203b2c93ea985b18807`
passed the assumption and kernel checks for aggregate sequential charges.

No separate prior estimate. Of the former 8–32 h, 1–2 h covered this
serializer implementation and additional dependency checks. M6.2b-0a-ii
retains 7–30 h for correspondence, judgment, costs and soundness.
The locked OCaml 5.4.1 environment lacked `ocamlfind`. Its replay and
the M6.2b-0b entry decision remain open.

Landed: Tier A.

<a id="m62b-i-qualify-the-bounded-checker-and-its-refinement-contract"></a>

#### M6.2b-i · Qualify the bounded checker and its refinement contract

**Archived estimate** · M6 · 2.4 h actual · agent-parallel

The [CIC qualification](../assurance/cic-checker-qualification.md) refuses MetaRocq `7d4f2fddb0e6b1ef03050999bce281237e2828f6` as an already usable admitted checker. Licence/configuration probes execute, but the actual SafeChecker entry lacks checked guard correctness, preservation/normalization and abstract-environment foundations plus a bounded wire reader. Import scanning is not a transitive assumption audit; no serialized-proof campaign is accepted.

M6.2b-0 owns the separately priced real-corpus partial-checker/metatheory qualification under unchanged exact assumptions. M6.2b-ii remains blocked on that checker and lowering foundations. No opaque callback or broader axiom allowance substitutes for them; general normalization is not promised.

Accounting: the recorded 2.4 h is a conservative non-exclusive upper bound counting the shared four-trial qualification and enclosing batch review whole. Overlapping bounds are not independently spent hours; calibration is n/a. The recovery report retains settled revision-bound gate receipts.

Landed: Tier A.

<a id="m63a-specify-the-package-composer-and-typed-graph"></a>

#### M6.3a · Specify the package composer and typed graph

**Archived estimate** · M6 · 7.5 h actual · agent-parallel

[HandlerGraph.v](../../proofs/HandlerGraph.v) specifies finite typed graph/template composition, deterministic descriptor-only construction, recomposition on install/uninstall, fail-closed routing, bounded pool outcomes and unconditional verified-parser requirements. Composition magnitudes and unresolved stage/intent sets remain fields. Isolated refutations and boundary witnesses distinguish each obligation from well-formedness and from neighboring obligations.

Compilation, zero-assumption readings, host checks and the complete seeded population pass: 382 killed, zero survivors/stillborns, all prover kills. This supplies specification completion, not executable graph/image production, parsing, signing or nodes. M7.1 owns executable composition and accepted/refused reference comparison; M6.3b the router/cache, M6.2a admission and KeyspaceDomains.v resolution. Relevance grading stays with IDL/TAL owners. The source is authored rather than imported from the GPL-tagged CHERI-seL4 implementation.

  * Fifteen findings: nine register gaps reported and not closed, one question the entries in scope decide, and five methods the next artifact of this kind pays for or avoids. One more is raised in the prose above and indexed with them: the survivor's own lesson.
    * **No entry closes a media template's stage set.** R-12-024c names templates, pools and the four admitted quantities and names no stage; only the spec's parenthetical names four, and a parenthetical the register does not carry is not an enumeration the review gate audits.
    * **No entry says whether a graph may carry two edges matching one intent.** A deterministic selector is deterministic over an ambiguous or an unambiguous graph, and the two disciplines differ observably on the ambiguous one, so the file exhibits both.
    * **No entry enumerates the intent variants R-12-013a calls closed.** That entry fixes that an intent is a closed variant and not an executable name or command string and closes no variant set anywhere, so the intent count is a field and an intent is a finite index below it.
    * **Whether the graph may carry a node for the shared service compartment is unstated.** R-13-010b's duplication pass emits one shared service compartment into the composed image in place of a library linked into each consumer: a compartment, and no package the composer's roster names.
    * **Whether R-05-050's hand-transcribed exception reaches a graph node's format is decided, and by three entries the item's own scope names.** R-12-024f requires a Narcissus verified parser of every content format a translator or media node parses and carries no exception clause; R-05-042's exception is R-05-050's and permits one cellular grammar, which is none of the five families the graph admits; R-12-084a decides the media case by name.
    * **At what granularity the graph is re-signed is unstated.** R-12-024b has it rebuilt and re-signed with the generation and calls it a configuration object carried by the generation root; whether that is one signature or a second one over the graph is not fixed, and the difference is observable on R-10-030's retained roots when R-11-002 pins a prior one.
    * **Whether binding a template consumes a schedule slot the composition reserved is unstated.** R-12-024c requires the four quantities admitted under section 11 before a node may be bound, and R-11-008's two standing reservations name neither a node pool nor a template, so whether a binding is free against an already-admitted schedule is undecided.
    * **Whether an edge's declared limit is compared against the caller's bound at selection or at binding is unstated.** R-12-013a declares the transformation's resource limits and the spec makes routing selection under the caller's requested bound, and neither puts the comparison on a side; the file compares at selection and says so as a reading.
    * **Whether a typed signed configuration object carries one of the three assurance tiers is unstated.** R-13-011's acceptance clause gives every admitted artifact exactly one tier and its required evidence, and R-12-024b admits the graph on the ordinary install path; a configuration object is data and not code, so either it is not an admitted artifact in that sense or it carries evidence nothing names.
    * **Every composition magnitude is a field.** The package count and roster, each package's declared edges, script, manifest width, origin, admission time, admitted quantities and label, the type, intent and world counts, the wire-format inventory and its parser flag, the two pool capacities, the ring depth ceiling, the template's stages and declared end types, the declared inter-level channels, the ambiguity discipline and the graph's identity are fields the demo instantiates with witness values carrying no composition claim.
    * **A witness built by a field setter carries one figure where a witness written out carries ten, and the seeded population is counted in figures.** References: F-191.
    * **A scope a cell cites no id for is derived, and the derivation is the one sentence a reviewer can check, so it says which of its steps is a reading and which a judgment.** "The neighbours those four cite" is checkable and so has to be true of each entry, and five are reached by a noun and not by a citation; the three-step form above separates them.
    * **An entry's sentence is read for the clause it leads with as well as for the prohibitions after its colon.** R-08-047 leads with the verdict being relevance-graded under R-05-097's discipline and then lists three things it cannot be; a count taken off the list alone is short by one, and the leading clause's owner is elsewhere (the fourth obligation above), so this file names it and does not state the grade.
    * **An alternative construction refutes one obligation only once every obligation it does not break is stated of it, and a comment asserting it does is not the statement.** Three of the file's refuting families carried their keeps-theorems and the composer's did not, leaving two composers that might have read the ambient and run the script as well.
    * **Every figure in a note is measured at the revision the note ships, and a population figure taken before the last statement landed is the one that survives an edit unnoticed.**

  * Landed: Tier A.

<a id="m64-author-the-ring-contract-schema-and-generate-the-reference-bindings"></a>

### M6.4 · Author the ring-contract schema and generate the reference bindings

**Archived estimate** · M6 · 7.5 h actual · agent-parallel

[The reference declaration](../../interfaces/ring-reference.json) owns ring constants and operation records; [the generator](../../tools/vos/cli/ring.py) reads register-owned status/lifecycle/cancellation enumerations and emits [RingContract.v](../../proofs/RingContract.v). K-89 holds byte identity. The schema belongs to [the IDL profile](../languages/idl-profile.md); later K-99 holds its encoding binding.

Generated campaign obligations compile with empty assumptions, and repaired host/tool/type checks pass. The seeded result is a sample: 28 killed, four surviving and zero stillborn out of 32 sampled mutants. The full population is owed and unrun, and the independent vector oracle reaches none of this file. Survivors vary unconstrained flow labels, marked-scalar/cancellation-point counts or an emitter-owned derived count; session generation remains unread by the statements. Completion capacity, batch size and commit-point inequalities still absorb incremented constants. These are recorded limits, not claimed coverage.

This supplies Gallina reference bindings and admission arithmetic, not an instantiated ring, implementation SPSC/lost-wakeup/typestate proof, verified parser or admitted on-device checker. Systems-language bindings remain M1.2's; IDL-068 preserves both missing implementation boundaries.

  * Fourteen findings, eight of them owed acts: seven are register gaps reported and not closed, and the eighth is a binding owed in the tools. Seven were raised by the review gate's own reading of this landing and not by the authoring, and four of those are closed by the repair the cell records above.
    * **R-12-091 names an index width and no entry says what it counts.**
    * **R-12-091's constant list is not the set a ring declaration must fix.** This declaration fixes fourteen ring constants where that entry names six.
    * **Nothing joins R-12-094's six states to R-12-097's cancellation answers.** That entry decides the answers by where a target stands against its declared points and never says which of the six lifecycle states are live to cancel, so the mapping of its four situations onto the six is the profile's and not the register's.
    * **No entry says which of R-12-093's eight statuses are refusals.** R-12-092's criterion has a malformed descriptor produce *one of the defined refusal completions* that closed set names, and the set is one vocabulary with no refusal subset marked, so the checker reading a refusal has nothing enumerated to read.
    * **R-12-101 names the terms of the joint bound and no inequality.** It requires the composition to prove that capacity, batch size, polling cadence, slot budget and device latency jointly prevent overwrite and meet the declared progress bound: five quantities and no relation, so the arithmetic the campaign decides is this document's and the register audits none of it.
    * **The guest lane failed mid-item and the failure is the machine's, not the tree's.**
    * **The artifact shipped a width rung the profile's own declared-parameter table says this profile does not have.** §8 states the ladder as one, two or four bytes with no eight-byte rung and names what would add one, a declaration needing a bound at or above 2^32, which does not exist; a second ladder in the emitter ended in that rung anyway, under a comment attributing both to IDL-023, and a shipped theorem machine-checked it.
    * **A figure computed as the difference of two ordinal positions reads no order at all.**
    * **Nothing held the emitter's own statement of the wire encoding against §4.2, and I15 has since written the binding.** The emitter writes IDL-023's ladder as a Gallina literal and §4.2's packed rule as three encoded sizes; **K-89** holds what it writes against the emitter and the declaration, which is agreement with the artifact's owners and not with the mapping, so a row edited in the profile moves neither.
    * **A rule claiming three fail-closed places had two.** The checker caught the emitter's own refusal and nothing else, and [check.py](../../tools/check.py) carries no `except` at all, so an owner shaped in a way no guard named ended the whole run.
    * **A seeded population figure is read by no rule, and this one was measured against a working copy and not against the artifact that landed.**
    * **Where a value outside R-12-092's enumeration rides is undecided by the register.** That entry enumerates what a descriptor carries and says nothing about a value the enumeration does not admit or about how a delegated buffer's payload is encoded, so reading the enumeration as a placement and not as a deletion is a decision; IDL-023a took it inside a §4.2 requirement before §8 carried it.
    * **Two entries disagree about whether a descriptor carries a session generation.** R-12-092 enumerates **exactly** six members and no generation is among them; R-12-099 binds every descriptor to a session generation and refuses every old-generation one, and R-12-092's own criterion has a stale generation produce a refusal completion, which a server cannot decide without reading the descriptor's own.
    * **What the sample does not reach is what the register states no relation over.** The four survivors are none of them a defect in the statements: a flow label, which nothing can constrain while the lattice has no owner anywhere; the count of an operation's marked scalars, which nothing bounds above while the receiver-validation declaration has no vocabulary; the count of a cancellable operation's declared cancellation points, which R-12-097 requires to exist and bounds in no direction; and a derived count the emitter writes, which the prover cannot reach and **K-89** does, a hand-edited count no longer being what `run.py ring emit` writes.

  * Landed: Tier A.

<a id="m65a-specify-the-copy-based-service"></a>

#### M6.5a · Specify the copy-based service

**Archived estimate** · M6 · 8.5 h actual · agent-parallel

[CopyRingService.v](../../proofs/CopyRingService.v) uses generated [RingContract.v](../../proofs/RingContract.v) as its sole schema owner. It states arbitrary-interleaving SPSC invariants, drain-arm-recheck notification, capacity/cleanup/progress accounting, copy-once staging against a Byzantine buffer and independent partial-batch acceptance. Isolated refutations and bridge theorems connect sequence-number algebra to wire indices.

The repaired artifact compiles with zero assumptions and witnessed records. Its final sample kills all 40 selected mutants with zero survivors/stillborns; two operators remain unreached, the full population is owed and unrun, and the vector oracle reaches none of this file. Host arithmetic checks await the integrator's derived repair; the baseline selftest's refusal supplies no passing host verdict.

This is specification completion only. M7.1 owns target copy/notification behavior, M6.5b DMA authority/quiescence and bindings remain separate. No ring, byte copy, notification store, device or implementation Ztso proof is supplied here. The critical-chain residue is repaired without changing those boundaries.

  * Fourteen findings, eleven of them register gaps reported and not closed and the other three methods the next artifact of this kind pays for or avoids.
    * **No entry says which agent resets the notification word or at which point.** R-12-096 requires a binary armed state with a *defined* reset and defines none, and IDL-059 restates the requirement.
    * **R-12-100's bounded-segment discipline is stated of zero-copy DMA and reaches a copying service only through R-12-101's per-variant record.** That entry's sentence is about the session-table capability, the validated extent and the fabric throughout; what obliges a service that copies to bound its segments is a record field every operation variant must carry.
    * **A copy-based service has no device contract to import a device-service bound from.** R-12-101 requires that import, so the largest term of this service's per-operation WCET is a figure with no named owner.
    * **Which of R-12-094's six states make a request identifier live is unstated.** R-12-092 requires the identifier unique among the session's live requests and R-12-094 rejects reuse of a live one; Submitted and Accepted are forced and Free and Reclaimed are excluded on pain of no identifier ever being reusable, and Writing and Terminal are the declaration's.
    * **Whether the accounted latency includes the queueing delay of the requests ahead of a submission is undecided.**
    * **The polling cadence is declared nowhere.** It is one of the five terms of R-12-101's joint bound, it is not among the constants R-12-091 enumerates, and it is not among the fourteen the ring declaration fixes, so the term the arithmetic turns on has no owner.
    * **Nothing maps R-12-008a's four ownership phases onto R-12-094's six lifecycle states.** R-12-094's acceptance clause says the lifecycle refines those transitions without weakening them and gives no map, and four and six do not pair by counting.
    * **R-12-096 gives the producer a predicate it cannot evaluate.** *Signals only when the consumer may sleep* names the consumer's own recheck, and the only cell R-12-091's header gives the producer is the notification word, so either the armed word is that predicate or the clause names something no header cell carries.
    * **What a copy-based service copies into has no owner.** R-05-124 has a copy-once parser write its fixed destination buffer whole and no entry gives a server a staging buffer, a size for it, or a lifetime.
    * **No entry excludes a server re-reading a delegated buffer after validating it.** R-12-092 puts the validation before eligibility and says nothing about a second read, and R-12-100's *never reinterpreted after* is stated of the DMA extent alone, so the time-of-check defect a copying service is exposed to is excluded by no entry and is refuted here by construction.
    * **Every composition magnitude of this service is a field.** The accepted ceiling and its two slacks, the batch and its slack, and per operation the segments, the staging buffer, the cleanup cost, the released-reference count, the three reproduced costs, the accounted latency, the progress slack and the progress bound; and with them the live state set, the reset owner, the counter flag, the cadence, the accounting arm, the charging rule and the identity.
    * **A strict comparison between two positions in a list is weakened with nothing to notice.** The two orderings agree everywhere except where both operands are absent, which a generated family of reorderings never reaches: every member it produces still carries both acts.
    * **An obligation stated as arithmetic over a contract's ranks licenses every construction the arithmetic admits, not the ones the contract's relation names.** Lawfulness here read *one rank more or two ranks more*, which is `lifecycle_malformed_ok`'s own arithmetic; the contract's `lifecycle_malformed` is a partial relation answering at Submitted alone, so the arithmetic licensed a second skip at all six states.
    * **A header's roster of hand-authored refutations is prose no gate reads and it drifts.**

  * Landed: Tier A. **Nothing holds what this artifact created**, which is why the tier is not B: the proof gate is not a rule of [check-rules.md](../../tools/check-rules.md), no rule reads a `.v` file's statements, and the readings the header takes of R-12-096, R-12-100 and R-12-101 are register readings a reviewer checks by hand. The rules the landing does touch, **K-36**, **K-37**, **K-82** and **K-96**, hold the plan's arithmetic and the findings index, not the artifact.

## M7 · Full emulated system

<a id="m71a-i-observe-and-replay-exact-fixed-package-images"></a>

#### M7.1a-i · Observe and replay exact fixed-package images

**Archived estimate** · M7 · 3 h retained estimate, actual n/a · agent-parallel

[The fixed-package observer](contracts/boot-roster.md#fixed-package-image-observation) binds the stored objects, loaded ELF, model configuration, selected entry, ordered package entries, `tohost` export and every issued instruction. It launches Sail with private copies of the checked ELF and configuration. At `08c3582f`, `test --only test_boot_fixed` passed all 13 host cases, including transient declared-byte replacement and staged-byte drift with reviewed digests preserved.

The [retained copy-service replay](retained-evidence/m71a-retained-copy-fixed-replay-20261129/manifest.json) and [bounded capability-handoff replay](retained-evidence/m71a-copy-activation-20261129/manifest.json) passed again at `08c3582f`. With assembly disabled after construction, both translated copy layouts reported HTIF 0, reproduced the recorded image, console, event and trace digests, and independently matched all 6,873 retired service words at each placement. The campaign refused an omitted service or substituted stored bytes. The bounded authority run refused a retained bootstrap root and a store through a read-only destination. The local replays are recorded in `out/plan-staged-boot-20261129c/report.json` (SHA-256 `34e39803c09fe0c187f3a50273e8ebe980fa238432c3c76463ede483a048619f`) and `out/plan-staged-activation-20261129c/report.json` (SHA-256 `971dbf4f31df3d561de9ba6cbcc67180c4ca45f6d607471ba96ba87b72683f94`).

The scope is the fixed-package observer and bounded development artifacts. Qualified compiler and complete model evidence, installed authority wiring, authenticated handoff, production admission and full-roster replay remain with M7.1a-ii and its producers. Hosted verdicts are pending.

Calibration: the prior M7.1a estimate was 18 h, range 12–24. Fixed composition observation and reproducible replay carry 3 h, range 2–4. The authenticated roster retains 15 h, range 10–20. Earlier observer and fixture authoring intervals are unavailable, so the completed weight retains its estimate and the actual is n/a.

Landed: Tier A.

<a id="m71a-iii-qualify-the-staged-signed-fixture-handoff"></a>

#### M7.1a-iii · Qualify the staged signed-fixture handoff

**Archived estimate** · M7 · 2 h retained estimate, actual n/a · agent-parallel

The [staged chain runner](../../tools/vos/boot_chain_target.py#joined_case) forwards the observed ROM capture, runtime window, handoff record and release response after checking each stage. The retained cold and recovery-latched runs at `332572e4` released R1 and passed R2 and R3 through the signed kernel-entry fixture. The kernel-digest control reproduced the cold R1 capture and R2 response and received the R3 refusal verdict 76. The entropy-halt and raw-lifecycle controls withheld the later stages. The runtime-only stall ended with a watchdog bite. These runs bind Q39's sealed compiler at `916797e3` and the source-matched Sail build. [Signed-chain reports](retained-evidence/m71a-current-model-signed-chain-20261204/manifest.json) · [Entropy refusal](retained-evidence/m71a-current-model-entropy-20261204/manifest.json) · [Lifecycle and watchdog controls](retained-evidence/m71a-qualified-rot-controls-20261204/manifest.json), SHA256 `a99c05bb53d3e019800250b95f9364f80d19e836b240c63502972152d8359725`.

The separate A/B replay at `ffdf86b9` uses the same compiler and model sources and a different Sail binary. With the fixed 160 ms tick period and a transient 30% CPU quota, it selected B after A exhausted its attempts, recorded one accepted watchdog pet and three skips, and passed all three stages. Unrestricted execution finished verification early, recorded four skips and withheld R2 and R3. This run qualifies observed-byte forwarding after the watchdog comparison succeeds. Platform timing qualification remains open. [A/B replay](retained-evidence/m71a-staged-revert-past-bound-20261204/manifest.json), SHA256 `381f7a1bb997c62d32db9aea7c3868bea7e51abd771f9621620ddd1a9f507c64`.

At `9fc52e4f`, all 21 focused `test_boot_chain` controls passed, including stale intermediate capture refusals. The review verified retained report hashes and checked each recorded source and model inventory against its producing revision. M7.1a-ii retains the complete restaged campaign, installed authenticated roster, boot measurement, expected digests, replay and corpus verdict.

Calibration. The 10–20 h range assigns 1–3 h of the authenticated target bring-up and observation work to exact fixture-stage transport with the qualified inputs. The remaining installed-roster range is 9–17 h. M3.5b retains its earlier campaign. Complete authoring intervals for the new transport and controls are unavailable.

Landed: Tier A.

<a id="m71a-iv-clear-the-standalone-copy-caller-on-a-terminal-service-fault"></a>

#### M7.1a-iv · Clear the standalone copy caller on a terminal service fault

**Archived estimate** · M7 · 0.2 h actual · agent-parallel

On 2026-12-13 at `8ff35275e`, the [standalone caller](contracts/boot-roster.md#terminal-copy-service-cleanup) passed paired Sail capture and replay at both placements. The normal runs returned HTIF 0. At every call site a control spilled the tagged return link, discarded the stack pointer and attempted a forbidden MTDC read. All six fault pairs recovered the trusted frame, cleared the stack, private slots, MEPCC and MTDC, returned HTIF 156 and refused digest refresh. All four focused copy activation cases passed. [Retained observations](retained-evidence/m71a-copy-cleanup-20261213/manifest.json), SHA256 `64980a4d2df1fb4c23862839d22381f99f304f95442db995b6cf135944eb7d3b`.

The historical simulator and compiler stream cover synchronous terminal cleanup. The campaign records differing build inputs including SoftFloat. M7.1a-ii retains current qualification, the installed switcher, phase and descriptor checks, nested and timer aborts, reuse, restart and authenticated replay. The prior 9–17 h assigns 1–2 h to this control and 8–15 h to the remainder.

Landed: Tier A.

<a id="m71a-v-replay-the-qualified-copy-fixture-on-current-sail"></a>

#### M7.1a-v · Replay the qualified copy fixture on current Sail

**Archived estimate** · M7 · 0.2 h actual · agent-parallel

On 2026-12-21 the [fixed copy replay](../../tools/composer/README.md#current-copy-handoff) at `8e5ff3033` bound the retained qualified lowering to the unchanged source closure and a focused simulator built from the model at `d96600bf1`. At each placement HTIF reported success after 6,753 service instructions. Each normal run replayed 207 RAM reads and 3,536 stores. At each of three call sites per placement the injected fault returned HTIF 156 and refused digest refresh. All eight capture and replay pairs agreed on normalized effects and matched the earlier transfer observations. No live RAM tag survived cleanup. Both focused host cases passed.

[Current Sail copy replay](retained-evidence/m71a-current-copy-replay-20261221/manifest.json), SHA256 `d5df645d4b46e46fa01f1cdad76bb6fc5d5c2a6bc32b5f61e2f04c32ec88138e`.

The prior 8–15 h assigns 0.5–1.5 h to this source-bound capture and replay. M7.1a-ii retains 7.5–13.5 h including the installed switcher, real authority distribution and authenticated roster replay. The fixture uses a private caller and lacks TAL and CIC evidence. The simulator build ran profile validation only. Full model acceptance remains pending.

Landed: Tier A.

<a id="m71a-vi-exercise-protected-copy-calls-from-an-unprivileged-client"></a>

#### M7.1a-vi · Exercise protected copy calls from an unprivileged client

**Archived estimate** · M7 · 0.31 h actual · agent-parallel

On 2026-12-23 at `d768387cd`, the [protected copy campaign](contracts/boot-roster.md#protected-copy-calls) repeated the qualified lowering and installed the same service object beside separate switcher and client artifacts. The focused Sail simulator used the model at `1b212ca3c` and passed profile validation. At each placement initialization, submission and take returned to the unprivileged client. HTIF reported success after 22,463 retired instructions. The store and register histories agreed with the protected frame, import, continuation and cleanup checks. No live RAM tag survived cleanup.

At both placements a wrong source, exhausted depth, missing link, displaced stack cursor, untagged argument, wrong phase or wrong return edge ended with HTIF 91 and no digest refresh. All 16 capture and replay pairs agreed on normalized effects. The focused `test_copy_switch` and `test_copy_replay` modules passed, including grant substitution and omitted cleanup.
[Protected copy calls on Sail](retained-evidence/m71a-protected-copy-20261223/manifest.json), SHA256 `cce67c890798ac6f9b219c411a25c9503430238728b6c459804dcf2c6fedf7e4`.

The 7.5–13.5 h range allocated 0.5–1.5 h to this fixture. M7.1a-ii retains 7–12 h for the actual roster, installed kernel, authenticated boot and replay. Nested activation, preemption, restart and production admission remain outside the fixture. Full model acceptance remains pending.

Landed: Tier A.

<a id="m71a-vii-check-pre-entry-refusal-of-changes-to-every-installed-roster-load"></a>

#### M7.1a-vii · Check pre-entry refusal of changes to every installed roster load

**Archived estimate** · M7 · 0.26 h actual · agent-parallel

On 2026-12-31 at `4306ed045`, the [development boot comparison](../../tools/composer/README.md#refusal-of-changed-physical-loads)
reproduced HTIF 0, 38 events and 10,753,259 retired instructions. The
loader compared 326,449 pairs covering 2,611,522 bytes. The same run
observed 55 grant slots over six supervisor dispatches. For each of
25 physical loads a separate changed image exited with HTIF 93 at the
expected comparison before kernel entry. Six focused load and grant
controls passed. The [retained campaign](retained-evidence/m71a-installed-loads-20261231/manifest.json)
uses the trusted development snapshot. Signature verification retains
its earlier, separate verdict.

The 7–12 h estimate assigns 0.1–0.5 h to the reusable load comparison.
M7.1a-ii retains the actual boot chain, root distribution, complete image
and corpus. The boot session built one focused Sail simulator for boot,
storage and RTL comparison. Elapsed savings were not measured.

Landed: Tier A.

<a id="m71b-i-qualify-the-generated-manifest-on-the-scalar-target"></a>

#### M7.1b-i · Qualify the generated manifest on the scalar target

**Archived estimate** · M7 · 3.5 h retained estimate, actual n/a · agent-parallel

The [supervisor target and copy-service join](../../components/supervisor/README.md#joined-scalar-manifest-consumer) use the checked generated C and JSON policy, the contained supervisor, and the kernel's lifecycle effects. The retained 2026-12-03 campaign used the `qual-v2-1` compiler. All ten generated-manifest supervisor target controls passed. Both observers passed the four combined Sail cases for normal operation, stale grant, incomplete completion and a refused manifest write. The standalone and combined bounds were 159,440 of 262,144 steps and 3,678,764 of 4,194,304 steps, respectively. The reaction account charged all four backoff entries. The report binds the compiler and emulator and records per-case source, image and trace hashes. [Retained target report](retained-evidence/m71b-qualified-scalar-join-20261203/manifest.json), SHA256 `728234a19e213a63131c4701db407686183ed891f1789d9b50de26f676ba3d6a`.

The original receipts bind the scalar run to `59e9ff42`. Their input inventories match the Git blobs at that revision, including both generated manifest files and the model. The condensed report was recorded at `beee1f5d`. At review base `2bc15bf3`, the generated C initializer and JSON policy matched the run. The C binding comment, JSON binding metadata and model inputs had changed. Focused manifest and lifecycle controls passed in WSL, and scalar observer controls passed on Windows. M7.1b-ii still requires the authenticated installed manifest and full-roster lifecycle observations, including replay of affected cases on changed inputs. [Original supervisor and join receipts](retained-evidence/m71b-scalar-source-receipts-20261203/manifest.json), SHA256 `0c58bdf03bcc9b3cc8d023fffc86522bac6a5e245ab4ce5a44fa6c5d6964376c` · [Supervisor transport](contracts/supervisor-context.md#timing-faults-and-acceptance)

The previous M7.1b estimate was 7 h, range 4–10 h, class I, with two specified 2–5 h phases. The accepted scalar campaign and the open authenticated join each carry 3.5 h. The historical authoring and review intervals are unavailable, so the scalar campaign carries its estimate with actual n/a.

Landed: Tier A.

<a id="m71b-ii-a-bind-the-checked-manifest-reader-to-the-scalar-image-execution-path"></a>

#### M7.1b-ii-a · Bind the checked manifest reader to the scalar image execution path

**Archived estimate** · M7 · 0.19 h actual · agent-parallel

On 2026-12-06 at `4962c29c5d5799a5c98fd535e8a20fc510b92525`, the [scalar image-manifest execution path](../../components/supervisor/README.md#read-only-manifest-in-the-target-image) used the shared placement-aware manifest reader before executing either prepared image. Focused controls refuse a changed image identity, placement, load permissions, nonzero padding and changed C or JSON projection before launch. `run.py test --only supervisor_image` passed three Windows cases; `run.py test --only lifecycle_target` passed eight Windows (one guest-only skip) and nine WSL cases, including native layout. Selected-file Python preparation passed. An exact-source model receipt was unavailable, so `run.py model build --fast --offline --background` and `run.py model wait --fast` completed locally in the isolated lane solely for this target replay, with no corpus, census or full gate.

The Q39-qualified `supervisor target --image-manifest` run passed both normal and existing manifest-write control cases. Both ELF and trace identities and all lifecycle facts reproduce the prior scalar run exactly. The report binds the checked C and JSON projection digests and the physical read-only manifest reservation to each image. [Retained report and model build identity](retained-evidence/m71b-manifest-reader-20261206/manifest.json), SHA256 `15ff043a2301525ece21a58acc929bbe0e794f2413ad9f904044ef080bd486cf`.

The merged source and regenerated projection at `202c6d77695e4ebeaf86843ebe0948a1356189ef` required refreshing the target evidence. The same compiler and simulator receipt passed both cases again, with identical ELF digests, trace digests and observations and agreement with the newly bound C and JSON projection hashes. The affected focused `lifecycle_target` check passed eight host cases (one guest-only skip) after resolving the integration lint finding. [Merged scalar manifest replay](retained-evidence/m71b-manifest-reader-merged-20261206/manifest.json), SHA256 `44262940530c3a2d28fd98ff19493c900321c419d83dec06552666376aa4ed17`.

This qualifies the shared reader at the actual scalar image launch boundary, not an independently authenticated installed roster or production admission. M7.1b-ii-b retains the actual composition reservation, authenticated boot and complete lifecycle observations. The original 2–5 h range divides into 0.3–0.7 h for this reader integration and 1.7–4.3 h for the remaining installed join. The agent-session interval was 11m11s, rounded to a hundredth of an hour.

Landed: Tier A.

<a id="m71b-ii-c-recover-a-native-client-across-interrupted-copy-publication"></a>

#### M7.1b-ii-c · Recover a native client across interrupted copy publication

**Archived estimate** · M7 · 0.22 h actual · agent-parallel

On 2026-12-23 at `00b22f153`, the [native recovery campaign](../../components/supervisor/README.md#native-recovery-during-copy-publication) tested five interruption points and five refusal paths at every one of 256 wire positions. The affected client observed the prescribed outcome once, rejected a delayed reply and completed a fresh transfer with the reused request number. The peer preserved its release schedule and delivered its own bytes. The focused `test_supervisor_copy_recovery` campaign passed with Clang C17 and sanitized GCC. All 12 compiled mutants were detected.

The client admits one exact-length transfer per generation. The fixture supplies clock samples, root identities and register scrubbing. This native checkpoint has no separate prior estimate. M7.1b-ii-b retains authenticated installation, actual target faults, hardware holder observations and full-roster release measurements.

Landed: Tier A.

<a id="m71b-ii-d-check-timer-visits-during-copy-recovery"></a>

#### M7.1b-ii-d · Check timer visits during copy recovery

**Archived estimate** · M7 · 0.34 h actual · agent-parallel

On 2026-12-28 at `01a5f088e` and `8aa45f3cd`, the
[focused recovery run](../../components/supervisor/README.md#timer-visits-during-copy-recovery)
with the pinned Q39 compiler passed all four cases. Both clock reads
followed the deadline by 59 logical ticks. The second visit saw the
fresh publication before notification. Each resume preserved the
registers and tags. The client received byte 124 once. Both supervisor
wiring cases passed. At `7538c3de8`, 21 scalar join tests passed,
including compiler identity drift during qualification. All four focused
cases passed again with the merged projections. Every image and
observation matched the retained run. Byte comparison of each trace
found only the expected change to the console path in its first line.
[Scheduled recovery observations](retained-evidence/m71b-scheduled-copy-20261228/manifest.json), SHA256 `55bc66487ec8a56408f12ebc08beb793c22d2bc921df0b593320c18050ef6b70`.

Of M7.1b-ii-b's 1.7–4.3 h, 0.3–0.7 h covered these scheduled observations.
The split has no independent estimate for calibration. The remaining
1.4–3.6 h retains authenticated full-roster recovery, external clients,
delayed replies, the other publication cuts and independent peer timing.
Both replays used the recovery lane's focused simulator.

Landed: Tier A.

<a id="m71b-ii-e-observe-copy-recovery-from-a-separate-target-client"></a>

#### M7.1b-ii-e · Observe copy recovery from a separate target client

**Archived estimate** · M7 · 0.52 h actual · agent-parallel

On 2026-12-29 at `2dcf2a80d` and `2e6581aa0`, the
[scheduled target client](../../components/supervisor/README.md#client-observation-across-target-recovery)
passed the four-case Q39 and Sail probe. The scheduled case kept session
11 and request 7 across generations. After observing byte 123 the
client received one restart result. It rejected repeated retirement,
the stale descriptor and the delayed reply. It delivered byte 124
once and refused the duplicate. Both timer reads followed their
deadlines by 59 ticks, with register values and tags preserved. The
client checks the visit byte after an early wait return. All 22
scalar join and two wiring cases passed.
[Scheduled recovery client](retained-evidence/m71b-scheduled-client-20261229/manifest.json), SHA256 `fd0a91007eadd215b76b69a85e92ae32dab112c717f278f76ac9c1ff167a8eea`.

At `af7d14d3b` the refreshed manifest projections changed provenance.
The installed manifest retained SHA256
`685b740bb8a8e2e875283c431bdf393ef31e350f05786212043cb34795562661`.
All four merged cases reproduced the worker's assembly, image and
observations. Trace bytes matched after accounting for the console
output path on the first line.

Of M7.1b-ii-b's 1.4–3.6 h, 0.2–0.6 h covered the separate client
and delayed reply. No independent estimate. The installed roster
still needs authenticated startup, independent submission, the other
fault cuts, holder checks and measured releases for an unaffected peer.

Landed: Tier A.

<a id="m71b-ii-f-exercise-kernel-refusal-of-malformed-installed-supervisor-policies"></a>

#### M7.1b-ii-f · Exercise kernel refusal of malformed installed supervisor policies

**Archived estimate** · M7 · 0.25 h actual · agent-parallel

On 2026-12-30 at `eff57879f`, the [kernel policy controls](../../components/supervisor/README.md#kernel-refusal-of-malformed-policies)
changed one word per case in the read-only manifest of the rebuilt
development payload. The Q39 compiler reproduced all 2,616,008 bytes.
On focused Sail all 44 cases across 39 fields reached the changed read
and refused initialization before dispatch. The adapter cleared the
private root slot, MTDC and the remaining registers except for the
failure word and the bounded HTIF grant. Exit code 1 took 302 to 1,083
retired instructions. Both host cases and the six member and rebuild
cases passed. [Kernel policy refusals and rebuilt development members](retained-evidence/m71b-policy-20261230/manifest.json), SHA256 `669d8bdba4d75328b61c16940c44be6eb6945c4b919727084138d428505777e3`.

At `3ac81ded4`, the combined sources reproduced the payload and all
44 policy records on the same simulator. Only source, descriptor and
projection identities changed inside the member export. Its new SHA256
was `7d995574704b107f5deb68c7f4c07d81e52f0c1e09206d668bc696daa0f50e1e`.
The controls entered the kernel directly with unsigned policies. The
[separate signature checks](../../components/supervisor/README.md#signed-scalar-image-handoff)
cover the matching development payload. Authenticated roster startup
and the remaining lifecycle checks stay with M7.1b-ii-b. No separate
prior estimate.

Landed: Tier A.

<a id="m71b-ii-g-compare-supervisor-decisions-across-scheduled-recovery-and-the-signed-scalar-image"></a>

#### M7.1b-ii-g · Compare supervisor decisions across scheduled recovery and the signed scalar image

**Archived estimate** · M7 · 0.32 h actual · agent-parallel

On 2026-12-31 at `c1ebfa30b`, the [lifecycle comparison](contracts/roster-measurement.md#comparing-supervisor-decisions-across-images)
matched start, retirement, restart, 13 static grants and one tick of
backoff. Five installed returns met the padded boundary. The retirement
refresh at instruction 3,272,282 and tick 3,896,849 consumed no request.
Only the scheduled client record showed reuse of request 7 and refusal
of the old delayed reply.

Both command output modes and 12 focused cases passed. Controls checked
all 448 installed context words, grant sites, clocks and observations,
including malformed entries after an earlier timeline difference.
The command passed again on the integrated manifest at `5335339d3`.
The comparison reuses retained evidence. Authenticated roster boot and
installed recovery with an independent peer remain open.
No separate prior estimate.

Landed: Tier A.

<a id="m71d-i-emit-the-scalar-package-graph-and-qualified-standalone-copy-product"></a>

#### M7.1d-i · Emit the scalar package graph and qualified standalone copy product

**Archived estimate** · M7 · 2 h retained estimate, actual n/a · agent-parallel

The source-owned inventories identify each scalar roster member in declaration order. Separate declarations describe startup, supervisor authority and service imports. At `1c0709ac`, `composer project` reproduced all five checked-in projections from the authored scalar composition. `composer compose` emitted a nine-member graph with zero object-intent routes, SHA-256 `42a24218f76404bcec789ce2edf8b03c296d76a3900fcad25cc3a479f7517497`. The source-predicate `composer compare` campaign passed four accepted edges, twelve spoiled edges and twelve dropped-conjunct controls. All ten `test_composition_packages` cases passed, including an accepted wrapped descriptor and refusals for wrong owners, targets, intents, bounds and source bindings. [Package inventories](../../tools/composer/README.md#source-owned-package-inventories) · [Projection contract](contracts/boot-roster.md#production-composition-input-and-projections)

The standalone source recipe assembles the complete C unit and both declaration-generated adapters through Q39's qualified compiler. The original lowering at `de3a92f1` produced 5,436 RX bytes matching the development product. At `1c0709ac`, `composer export-qualified-copy` reassembled the retained qualified stream with the same code SHA-256 `47c9ba774c0a27c26797f1fcc915305b9e95a25039c538e07032b25ddfdd9802` and all eight public ABI offsets at bases `0x80400000` and `0x81400000`. All twelve `test_composition_copy` controls passed, including drift and layout refusals. [Source preparation](../../components/copy-service/README.md#standalone-source-preparation) · [Qualified copy export](../../tools/composer/README.md#qualified-copy-service-bytes) · [Qualified emission](retained-evidence/m71d-qualified-copy-20261204/manifest.json), SHA-256 `7fe68bf301d3f1040595fe7644253451f7c1a6c0f9926b654ea5f2c3010331d9`.

M7.1d-ii retains the installed composition, activation and authority wiring, bindings to the final graph and image, and the handoff to M7.1c's independent admission.

Calibration. The prior 4–10 h range assigns 1–3 h to composing the source-owned scalar graph and checking the standalone copy export and 3–7 h to installed products and the final handoff. The earlier authoring and campaign intervals are unavailable.

Landed: Tier A.

<a id="m71d-ii-a-check-assembly-producer-bytes-against-installed-member-loads"></a>

#### M7.1d-ii-a · Check assembly producer bytes against installed member loads

**Archived estimate** · M7 · 0.1 h actual · agent-parallel

On 2026-12-06 at `0b379fc4e38831498965eda9ce8c1857edf208db`, the [installed assembly observer](../../tools/composer/README.md#placement-and-build-bindings) reassembled each digest-bound assembly member at its declared placement using the recipe's imported entries and `tohost` binding, and checked the entry, text and initializer bytes against the physical ELF loads. All seven `run.py test --only test_composition_assembly` cases passed with refreshed source bindings, including a six-member fixture with an independently encoded instruction and controls for changed source, loaded text/data, imports, entry, missing and extra regions, and input drift. Selected Python preparation passed. [Focused tests](../../tools/tests/test_composition_assembly.py).

This is an opt-in assembly-to-load check with the in-tree assembler, not independent encoder qualification, compiler semantics, an accepted installed roster or production admission. M7.1d-ii-b retains actual product and composition binding and the final handoff. The original 3–7 h range partitions into 0.5–1.5 h for the fixture correspondence and 2.5–5.5 h for the remaining target obligations. Actual agent time is rounded to a tenth of an hour.

Landed: Tier A.

<a id="m71d-ii-c-compose-the-assembly-image-with-its-immutable-supervisor-manifest"></a>

#### M7.1d-ii-c · Compose the assembly image with its immutable supervisor manifest

**Archived estimate** · M7 · 0.2 h actual · agent-parallel

On 2026-12-13 at `990034513`, the [assembly composer](../../tools/composer/README.md#placement-and-build-bindings) placed all six fixture products, the typed graph, the HTIF word and a read-only supervisor manifest. Both manifest addresses passed saved-record replay and physical assembly comparison. The [image controls](../../tools/tests/test_composition_assembly_image.py) independently checked instruction bytes, kernel and supervisor addresses, policy fields and padding. Overlap, consumer substitution, missing loads, input drift, output aliases and short writes refused. All twelve focused assembly and three supervisor image cases passed with regenerated source bindings.

The writer resolves addresses. M7.1d-ii-b still requires the real products, installed capability wiring and final image and admission handoff. M7.1b retains authenticated execution. The 2.5–5.5 h range assigns 0.5–1.5 h to composition on fixtures and 2–4 h to the remainder. Agent time is rounded to a tenth of an hour.

Landed: Tier A.

<a id="m71d-ii-d-check-the-standalone-copy-installation"></a>

#### M7.1d-ii-d · Check the standalone copy installation

**Archived estimate** · M7 · 0.25 h actual · agent-parallel

On 2026-12-22, `0482c575d` reconstructed the [copy installation](../../tools/composer/README.md#standalone-copy-installation)
at both addresses from the retained compiler product and Sail traces.
The two layouts bind the same 5,440 executable bytes including the guard,
all eight ABI entries, the private frame and post-bootstrap authority.
All six terminal cases preserve the prefix of completed calls.
The largest direct-call bound is 336 bytes in a 4,096-byte grant.
The installation, authority and replay suites passed five, two and two cases
respectively. The WSL exporter passed. Current preparation reproduced the
input bytes despite drift in `tools/vos/corpus.py`.

The [return-rights trial](contracts/production-admission.md#return-rights-in-the-copy-export)
at `976f4f6b5` passed both focused cases, including malformed transfers,
unequal joins, changed tag and link bits and incomplete execution.
At `862be1126` all five joined installation cases passed with identical
entry bounds under both analyses and checked transfers on both normal traces.
The trial remains unpriced. The actual covers the installation lane only.
There was no independent estimate for this subset. Fresh lowering, the
installed switcher, authenticated roster and production admission remain
with M7.1a, M7.1c and M7.1d-ii-b.

Landed: Tier A.

<a id="m71d-ii-e-reconstruct-the-protected-copy-installation-and-its-import-edges"></a>

#### M7.1d-ii-e · Reconstruct the protected copy installation and its import edges

**Archived estimate** · M7 · 0.11 h actual · agent-parallel

On 2026-12-23 at `ae0c4274d`, the [offline exporter](../../tools/composer/README.md#protected-copy-installation) reconstructed both normal images and all 14 refusals from [the protected executions](#m71a-vi-exercise-protected-copy-calls-from-an-unprivileged-client). It checked each retired instruction against the executable bytes and separated client imports from kernel-held service grants. Each successful placement executed 795 service sites with 29 matched link saves and reloads and a peak stack displacement of 240 bytes. The largest static entry bound was 336 bytes for batch submission.

All six `test_composition_copy_install` cases passed, including substitution of a service grant for an import and a changed physical instruction. Separate export and check invocations agreed on the canonical bytes. The prior 2–4 h allocated 0.3–0.7 h to this reconstruction. M7.1d-ii-b retains 1.7–3.3 h for the actual products and authenticated composition. Offline reconstruction supplies no fresh execution, whole-machine snapshot or production verdict.

Landed: Tier A.

<a id="m71d-ii-f-check-scalar-grants-and-protected-copy-accesses"></a>

#### M7.1d-ii-f · Check scalar grants and protected copy accesses

**Archived estimate** · M7 · 0.27 h actual · agent-parallel

On 2026-12-23 at `61335ff11`, the [scalar grant reader](../assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes)
checked assembled reset, trap, retirement, restart and restore sequences.
All 25 source changes in `test_supervisor_wiring` assembled and produced
the expected refusals, including a second owner of the interrupt window.
The host controls replaced the unexecuted C bodies with trap stubs.

At `1eb09c7aa` the [protected copy observer](../../tools/composer/README.md#protected-copy-installation)
checked client and switcher branches, grants and access effects on both
[retained placements](#m71a-vi-exercise-protected-copy-calls-from-an-unprivileged-client).
The three switcher cases and six installation cases passed at `08b54efb1`. Changing a depth
read to the edge selector failed even when both held zero. The controls also
detected skipped and extra reads, a missing guard, lost tag and wrong register
result. With the merged storage and scalar package identities at `f612dec2f`,
all 13 cases in `test_scalar_join` passed.

The two checks have no separate prior estimate. M7.1d-ii-b retains the
installed roster, authenticated wiring and fresh execution. Q49b-ii retains
independent stopped captures.

Landed: Tier A.

<a id="m71d-ii-g-rebuild-the-signed-development-image-and-check-installed-grants"></a>

#### M7.1d-ii-g · Rebuild the signed development image and check installed grants

**Archived estimate** · M7 · 0.27 h actual · agent-parallel

On 2026-12-27 at `7022cf7c6` and `1d7ac21f2`, the
[development roster rebuild](../../tools/composer/README.md#rebuilding-the-signed-development-roster)
with Q39 `qual-v2-1` reproduced the complete signed payload, SHA256
`5651cb335c16c9510b04983ab6ef02bbe0cf92b510142c1ca628c0ac97b6db5c`.
The assembled readers checked 20 kernel grants and 21 storage grants,
including selection of the two storage banks and the final transfer.
The focused rebuild controls passed, including changed payload and routing
refusals. The two original signature and execution records remain historical.
With the merged projections at `c01d0707c`, the fresh rebuild reproduced
all 2,616,008 payload bytes. The copy installation, roster signature,
supervisor wiring and rebuild tests passed all 14 cases. This comparison
checks installed bytes and grants without a fresh signature execution.

Of M7.1d-ii-b's 1.7–3.3 h, 0.3–0.7 h covered development image
reconstruction and installed grant checks. This split has no independent
earlier estimate for calibration. The remaining 1.4–2.6 h retains
production members, role coverage, final graph and admission bindings.
M7.1b-ii-b still owns fresh execution of the complete authenticated lifecycle.

Landed: Tier A.

<a id="m71d-ii-h-export-the-installed-copy-member-and-check-the-protected-callbacks"></a>

#### M7.1d-ii-h · Export the installed copy member and check the protected callbacks

**Archived estimate** · M7 · 0.28 h actual · agent-parallel

On 2026-12-28 at `c890ebc1b`, the
[installed copy export](../../tools/composer/README.md#exporting-the-installed-copy-service)
matched the qualified member and all eight ABI entries to the signed
development payload, SHA256
`5651cb335c16c9510b04983ab6ef02bbe0cf92b510142c1ca628c0ac97b6db5c`.
The reader checked 19 grants and three calls through protected return.
The copy and signature tests passed, including changed masks, return
addresses, roots, effects and missing scrub controls. At `7964071b0` the
[storage reader](../../tools/vos/roster_wiring.py#storage_sites) checked
both client imports through the common call and restore. All three
rebuild tests passed, including changed slot, argument and spill controls.
At `91b1b24e1` the three [copy preflight tests](../../tools/tests/test_tal_copy_checker.py)
passed with the private control-flow checks. With the merged sources at
`7538c3de8` and regenerated bindings, `boot rebuild-roster` reproduced all
2,616,008 signed payload bytes using the qualified Q39 compiler.
The binary manifest and graph matched the capture. The copy export had
SHA256 `93ab2a68bca57eb0b02885029d1f0776bf350eb61eb6903ed6f7472c601490e1`.
This rebuild did not execute the image.

Of M7.1d-ii-b's 1.4–2.6 h, 0.2–0.4 h covered the installed export and
callback checks. The split has no independent estimate for calibration.
The remaining 1.2–2.2 h retains production descriptors and root
distribution, complete grant coverage and the admission handoff. The
historical runs use development credentials and trusted reset authorities.

Landed: Tier A.

<a id="m71d-ii-i-export-the-installed-supervisor-and-check-its-authority-and-publications"></a>

#### M7.1d-ii-i · Export the installed supervisor and check its authority and publications

**Archived estimate** · M7 · 0.15 h actual · agent-parallel

On 2026-12-28 at `5ea9cf8e7`, `boot rebuild-roster --export-supervisor`
reproduced the 2,616,008 signed development payload bytes with Q39.
The [supervisor export](../../tools/composer/README.md#exporting-the-installed-supervisor)
checked the 65,536-byte executable, including the separately assembled
16,680-byte publisher, entry, guard and alignment. It checked five grants
and the retained lifecycle observations. The reaction account charged
154,074 of 200,000 steps. Both focused tests passed, including changes
to adapter instructions, grants, context and clock fields. The export
digest at that revision was `b9719fb9a90d155a9ab27c5274662187fb2b0873cb1c01c0a2b610d2d9481cca`.
No fresh lifecycle ran. Production authority, recovery and admission
retain M7.1b and M7.1d's estimates. No separate calibration estimate.

Landed: Tier A.

<a id="m71d-ii-j-export-the-resident-storage-and-crypto-members-of-the-signed-roster"></a>

#### M7.1d-ii-j · Export the resident storage and crypto members of the signed roster

**Archived estimate** · M7 · 0.09 h actual · agent-parallel

On 2026-12-28 at `3f25c683e`, the [storage export](../../tools/composer/README.md#exporting-the-resident-storage-and-crypto-members)
recovered the switcher, both banks, the 11,935-instruction client body
and the 7,415-instruction crypto body from the retained signed image.
Both focused tests passed, including changed import calls, entry points,
bank selection, initializers and per-window observations. Both current
descriptors differ from the capture. The record distinguishes them from
the historical inputs. The capture uses adapted imports and native lookup.
It predates the protected extent trial. The production role split and
admission handoff retain M7.1d's estimate. No separate calibration estimate.

Landed: Tier A.

<a id="m71d-ii-k-join-the-kernel-and-boot-wrappers-to-the-complete-signed-development-inventory"></a>

#### M7.1d-ii-k · Join the kernel and boot wrappers to the complete signed development inventory

**Archived estimate** · M7 · 0.25 h actual · agent-parallel

On 2026-12-29 at `748381563`, the [inventory reader](../../tools/composer/README.md#exporting-the-complete-development-roster)
covered 25 loads, 60 grant sites, six verifier grants and all 53 kernel
functions. The kernel body occupied 41,772 bytes and included twelve
adapter calls. Three member and three rebuild cases passed.
The joined Q39 `qual-v2-1` rebuild at `2d011a6c1` reproduced payload SHA256
`5651cb335c16c9510b04983ab6ef02bbe0cf92b510142c1ca628c0ac97b6db5c`.
The canonical member export had SHA256
`f0ed3e8ab6b23b361826e7ecdb942dc3ba47b82fa2257eef9e8870fc79d13f91`.

Only the supervisor descriptor matched the historical capture.
Rounding gave the public key, signature and snapshot 1,504, 3,565
and 1,578,296 excess readable bytes respectively. None reached another
load. The rebuild uses the historical execution. Production firmware,
the separate RoT, authority and final admission retain M7.1d-ii-b's
estimate. No separate calibration estimate.

Landed: Tier A.

<a id="m71d-ii-l-check-the-physical-recipients-of-bounded-development-grants"></a>

#### M7.1d-ii-l · Check the physical recipients of bounded development grants

**Archived estimate** · M7 · 0.23 h actual · agent-parallel

On 2026-12-29 at `e0161307e`, the [recipient check](../../tools/vos/roster_slots.py#resolve)
matched bounded development grants to store instructions, register operands
and initialized physical slots. The [signed inventory](../../tools/composer/README.md#exporting-the-complete-development-roster)
covers old and fresh kernel roots, supervisor restore, both resident
stacks and the copy switcher and client. Three roster-member and two
supervisor-wiring cases passed after regeneration. Substituting store
sources, masks, seals, offsets or aliased slots refused. The supervisor
diagnostic now identifies the excess grant on the installed roster.
Broad reset authority, live tags, production bindings and admission remain
with M7.1d-ii-b and Q49b-ii. No separate prior estimate.

Landed: Tier A.

<a id="m71d-ii-m-check-kernel-lifecycle-transfers-and-saved-supervisor-slots"></a>

#### M7.1d-ii-m · Check kernel lifecycle transfers and saved supervisor slots

**Archived estimate** · M7 · 0.15 h actual · agent-parallel

On 2026-12-29 at `7f00dd9bc`, the qualified Q39 `qual-v2-1` rebuild
matched all 2,616,008 bytes in the 25 sections of the signed development
payload, SHA256 `5651cb335c16c9510b04983ab6ef02bbe0cf92b510142c1ca628c0ac97b6db5c`.
The [context reader](../../tools/vos/roster_slots.py#context_cycle)
located all 33 slots and checked the separate save and restore frames.
The [adapter checks](../../tools/vos/scalar_wiring.py#roster_sites)
bound the timer, dispatch and failure paths. The 18 roster and two
supervisor wiring cases passed. Redirected branches and jumps within
the adapter and changed per-slot displacements failed. This static
rebuild leaves live tags, production roles and the final composition
with Q49b-ii and M7.1d-ii-b. No separate prior estimate.

Landed: Tier A.

<a id="m71d-ii-n-track-privileged-roots-across-the-storage-and-copy-handoffs"></a>

#### M7.1d-ii-n · Track privileged roots across the storage and copy handoffs

**Archived estimate** · M7 · 0.05 h actual · agent-parallel

On 2026-12-29 at `881944d65`, the
[privileged handoff reader](../../tools/vos/roster_roots.py#inspect)
identified four private slots in the signed development image and checked
their stores, loads and dispatches. The three signed-member cases passed
with changed slot, seal, frame, mask, halt and transfer controls. The
kernel retains its data root slot. The storage failure exit can halt with
the data root and copy sentry in registers. The successful copy dispatch
clears the incoming registers before client entry. These findings concern
static paths. Q49b-ii owns observed states and M7.1d-ii-b owns production
wiring and removal of excess authority. The merged rebuild at `568606bae`
using CheriAsm `81102de` matched the same signed payload and produced
member export SHA256 `64567b814663b5cf1f516681d08deea100bb2dc20e14720d143c97bf01354c80`.
All 18 roster checks passed on the combined sources. No separate prior estimate.

Landed: Tier A.

<a id="m71d-ii-o-clear-privileged-copies-at-scalar-dispatch-and-refusal"></a>

#### M7.1d-ii-o · Clear privileged copies at scalar dispatch and refusal

**Archived completion**

On 2026-12-30 the [adapter cleanup](../../tools/composer/README.md#exporting-the-complete-development-roster)
at `032b86a4d` and the [grant replay](../../tools/composer/README.md#observing-installed-grants-through-restart)
matched 38 events and commit digest `abed90c121d07480` over 10,753,259
retirements. Each of the four private slots held a tagged root or sentry,
supplied its final load and received a null store before transfer. In
the separate unsigned storage refusal, both live registers cleared at
order 37,440 before HTIF 91 at order 37,443. The target verifier accepted
the signed payload and refused the changed signature and snapshot.

The [shared rebuild](#m71b-ii-f-exercise-kernel-refusal-of-malformed-installed-supervisor-policies)
at `eff57879f` matched that payload and all four sites. The focused
cleanup and member cases passed with changed clears, loads, branches
and failure exits. The production root distribution and independent
stopped-state inventory remain open. No prior estimate or complete
agent-parallel interval survives for the original implementation.
Actual time is unavailable.

Landed: Tier A.

<a id="m71d-ii-p-observe-installed-grants-and-revocation-through-restart"></a>

#### M7.1d-ii-p · Observe installed grants and revocation through restart

**Archived estimate** · M7 · 0.30 h actual · agent-parallel

On 2026-12-30 at `366322181`, the [grant observer](../../tools/composer/README.md#observing-installed-grants-through-restart)
matched 195 instructions on the traced development wrapper. It covered
55 physical slots, 80 tagged stores, eight direct register writes,
74 null stores and 33 loads across startup and six dispatches.
The retired root was still tagged in memory but lost the register tag
after bitmap publication. The fresh root retained its tag. Retirement
occurred at order 2,975,500. The shared focused Sail simulator retired
10,753,256 instructions, reproduced 38 events and commit digest
`b0d4d70420ecd9eb`, and exited with HTIF zero. Four focused host cases
passed, including altered grant and ordering controls.
[Installed grant replay](retained-evidence/m71-installed-grants-20261230/manifest.json), SHA256 `06211db1df22b76a5191bae8174b8e6aadd540f21d482e8b04323f07415c1279`.

No separate prior estimate. The replay covers exercised sites. It leaves
the privileged adapter cleanup, complete stopped-machine inventory,
production boot and installed product correspondence open.

Landed: Tier A.

<a id="m71e-realize-the-copy-based-service"></a>

#### M7.1e · Realize the copy-based service

**Archived estimate** · M7 · 14 h retained estimate, actual n/a · agent-parallel

The [bounded C copy service](../../components/copy-service/README.md) passes the final joint scalar aggregate on 2026-09-27, bound by [M4.4b-i's record](#m44b-i-bind-scalar-restart-and-service-effects) to accepted code `c8a7234e63b44252a8fd43f990b589c452585336`. Typed C, declaration-generated offsets and the actual fenced/atomic notification adapter realize the finite [CopyRingService](../../proofs/CopyRingService.v)/[RingContract](../../proofs/RingContract.v) reference.

Target campaigns pass payload/capacity/wrap/notification cases with executed altered-answer, lost-publication and authority-refusal controls. The joint supervisor/kernel/copy campaign passes normal restart, stale-grant refusal and incomplete-completion refusal, with independent release evidence. The private copy allocation remains continuously owned; small-slot revocation does not cover the large ring. Callers keep source bytes stable while staging.

Complete C/ISA refinement, production IDL/admission, public-client redemption, physical WCET and full boot remain open. C does not discharge the safe-Rust requirement. [Host CI 36294896736](https://github.com/symbiogenesis/FreeHold/actions/runs/36294896736) passes at the accepted code; final documentation follows Host/Guest handoff without calling a pending guest verdict passed.

Accounting: original midpoint 14 h, range 9–19; retained planning estimate, actual/calibration n/a. Historical authoring and interleaved integration/review intervals do not establish a complete actual.

Retained evidence: [`/root/build/copy-target/report.json`](retained-evidence/root/build/copy-target/report.json.archive.gz), SHA256
  `8fd4c958f9eae4c959f3cbdfdf003da89f0575c654de2af1088d6d0892b2bdab`; [`/root/build/copy-notification/report.json`](retained-evidence/root/build/copy-notification/report.json.archive.gz), SHA256
  `5dabd8dd33e782da7707789ac45caadc52b6c32f1b3a0cb44ecc54acdb6be51b`; [`/root/build/copy-partition/report.json`](retained-evidence/root/build/copy-partition/report.json.archive.gz),
  SHA256 `96a83208d1bdf2f6c35503ceee0d350383c34cf6913fd917f85e768c68a08c0b`; [`/root/build/scalar-join/report.json`](retained-evidence/root/build/scalar-join/report.json.archive.gz).

Landed: Tier A.

<a id="m71f-realize-the-boot-verifiers-executable-crypto"></a>

#### M7.1f · Realize the boot verifier's executable crypto

**Archived estimate** · M7 · 13 h retained estimate, actual n/a · agent-parallel

[The executable verifier](../../firmware/crypto/README.md) supplies bounded C for SLH-DSA-SHAKE-256s, ML-DSA-87 and RoT release callbacks. The host campaign passes all 184 independent/reference comparisons. The local target run times out without an HTIF verdict and supplies no acceptance.

The separate [hosted target campaign](../../firmware/crypto/README.md#hosted-target-campaign), [run 36954830093](https://github.com/symbiogenesis/FreeHold/actions/runs/36954830093) at `b906dbdd`, executes all 57 selected cases under the staged manifest SHA-256 `bdd11e25e9dc00692d8f4cac17049c402c49f6062875a55bb45893a1164fbd05`; positive and applicable refusal families agree with no omitted case. Retained receipts bind source/compiler/stream/simulator identities. Guest CI does not run this campaign.

[M3.5b's chain campaign](#m35b-lower-and-compose-the-remaining-measured-boot-chain), [run 37103959681](https://github.com/symbiogenesis/FreeHold/actions/runs/37103959681) at `46c9ecef`, joins the same verifier sources/compiler to RoT stage-0/stage-1 and main-die ML-DSA stage-2 verification, with corrupt signatures refused at their stages. M5.3d owns the separate storage join, M7.1a the full roster. Constant time and masking remain deferred; a signature theorem alone supplies no executable-verifier acceptance.

Calibration: re-priced estimate 13 h, range 8–18; retained estimate, actual n/a. Historical authoring intervals across parallel host/target/staging sessions were unrecorded; hosted campaign wall-clock is execution, not effort.

  * Six findings.
    * **The campaign's receipts record no per-case timeout, and the join's shared keys omit it, so a join would accept interfaces run under different timeouts.** The 9,000 s value is read from the job logs, and the instruction limit appears only in each case's argv. A passing receipt is unaffected, every case having returned an HTIF verdict. Closed: each interface receipt now records its case timeout and instruction limit, and `boot-crypto join` refuses a shard lacking either or differing from the others in either; run 36954830093's retained receipts predate the fields. F-718.
    * **Hosted case runtimes vary by runner by up to 1.56 times.** Across runs 36349072848, 36907039358 and 36954830093 over the same staged manifest, `slh-tg29-tc399-wrong-root` took between 3,198 and 4,990 s; the longest case reached 55% of the 9,000 s case timeout and the slowest interface 40% of the execution step's 320-minute limit. Standing: only run 36954830093's receipts are retained. F-719.
    * **Identical model source maps built different simulators across runs.** Runs 36907039358 and 36954830093 record the same 756-file model map and different simulator digests, while the five interfaces within each run agree. Standing: each receipt binds its simulator and build-receipt digests. F-720.
    * **The ML-DSA interfaces executed on the RoT composition, while their consumer is the M-mode stage on the main die.** Closed: M3.5b's chain campaign, [run 37103959681](https://github.com/symbiogenesis/FreeHold/actions/runs/37103959681), verified the stage-2 image with ML-DSA-87 on the main die. F-721.
    * **No record holds M3.5b's release-target unit to the staged manifest's verifier identities.** [rot_release_target.c](../../firmware/harness/rot_release_target.c) compiles its own unit over `keccak.c` and `slh256s.c`, and the hosted campaign exercises `vos_slh256s_verify_internal` rather than the `vos_boot_slh256s_verify` callback. Closed: section 9.13's identity freeze held in that run, the chain compiling `vos_boot_slh256s_verify` and the ML-DSA binding from sources and a compiler equal to the staged manifest's. F-722.
    * **[The boot-handoff contract's open joins](contracts/boot-handoff.md#8-open-joins-and-findings) still read the target signature-verifier binding as unbuilt and its run as fixture-only**, where M3.5b's `boot-handoff release-target` campaign at `0f61470a` binds `vos_boot_slh256s_verify` through the contained backend. Closed: section 8 now states that binding, and section 9.13 the chain's identity equality. F-723.

Retained evidence: [`/root/build/lane-bootcrypto-20260927/host-common-final/report.json`](retained-evidence/root/build/lane-bootcrypto-20260927/host-common-final/report.json.archive.gz); [`/root/build/lane-bootcrypto-20260927/target-common-final/report.json`](retained-evidence/root/build/lane-bootcrypto-20260927/target-common-final/report.json.archive.gz); [hosted campaign](../../firmware/crypto/README.md#hosted-target-campaign) executes the [staged streams](../../firmware/crypto/README.md#staged-target-streams), which carry that receipt's five compiled assembly SHA256 values, one interface per runner with a 9,000 s case timeout; Guest CI does not run it. [Run 36954830093](https://github.com/symbiogenesis/FreeHold/actions/runs/36954830093) at `b906dbdd`, over the staged manifest with SHA-256 `bdd11e25e9dc00692d8f4cac17049c402c49f6062875a55bb45893a1164fbd05`, joined each interface exactly once and matched all 57 selected cases, the local campaign's population with identical per-case inputs, leaving none unexecuted: 11 `slh`, 9 `slh-internal`, 14 `mldsa`, 12 `mldsa-internal` and 11 `mldsa-mu`. `slh-tg29-tc399-wrong-root` refused in 3,198 s, and the longest case, `slh-tg36-tc491-message-flipped`, took 4,276 s. Its joined receipt is retained at [`out/boot-crypto-target/36954830093/report.json`](retained-evidence/out/boot-crypto-target/36954830093/report.json.archive.gz), SHA-256 `aaae5ece67b69a24328e39b74a41804077dcb3d58c9080e2825663a091df9c67`.

  * Landed: Tier A. The integrator held the chain campaign's freeze against this item's staged manifest and read its main-die ML-DSA runs before recording the join. The landing revision follows the Host CI and Guest CI handoff; a pending guest verdict is not counted as passed.

<a id="m71g-check-copy-service-block-and-register-certificates-from-installed-bytes"></a>

#### M7.1g · Check copy-service block and register certificates from installed bytes

**Archived estimate** · M7 · 0.18 h actual · agent-parallel

On 2026-12-28 at `7109834c4`, the [independent canonical decoder and certificate reader](../../tools/admission/README.md#copy-block-certificates)
matched the assembler's operation and operands for every word at both
protected placements and in the [signed development capture](retained-evidence/m71-single-image-20261227/manifest.json).
The signed member's 1,376 words formed 283 blocks with 355 successor
edges. The reader checked declared register initialization on every edge.
Seven focused copy cases and signed replay passed, including controls for
an omitted edge, a coherently rebound branch, an unjustified join and a
clobbered argument. The fixed-width preflight assumes the existing call
ABI. The production profile still needs slot decoding, remaining state
attributes and soundness. Estimate at `c863001fd` was 3–9 h.

Landed: Tier A.

<a id="m71h-follow-stack-arguments-across-compiled-copy-calls"></a>

#### M7.1h · Follow stack arguments across compiled copy calls

**Archived estimate** · M7 · 0.14 h actual · agent-parallel

On 2026-12-28 at `f731f8835`, the [frame analysis](../../tools/admission/README.md#copy-stack-arguments)
covered 1,359 body instructions and 3,524 distinct instruction and call
stack pairs, including 18 indirect access sites. The maximum frame chain
occupied 336 bytes. Both placements agreed. Three stack cases and three
preflight cases passed. The signed and target roster checks passed after
[regeneration](../../tools/composer/README.md) of the admission interface
bindings at `04c45d7d3`. The controls rejected an offset change in the
compiled body, partial and one-sided writes, access to saved slots,
expired pointers, ambiguous aliases and stores of stack capabilities to external memory.
External grants and externally loaded capabilities must exclude the stack.
Object bounds within a frame, other memory, erasure and metatheory stay
open. Estimate at `8add4a3f2` was 3–7 h.

Landed: Tier A.

<a id="m71i-check-instruction-and-frame-bounds-across-the-compiled-copy-loops"></a>

#### M7.1i · Check instruction and frame bounds across the compiled copy loops

**Archived estimate** · M7 · 0.14 h actual · agent-parallel

On 2026-12-29 at `636883ffb`, the [cost reader](../../tools/admission/README.md#copy-loop-and-frame-costs)
checked 28 public and private roots at each placement. The largest
frame chain occupied 336 of 4,096 bytes. The checker derived the slot
initializer's visit limit from its register counter and exposed that
limit to both consumers at `03ec33419`. Four focused cases passed,
including nested loops, overflow, clobbers, bypasses, recursion and
the independent frame comparison. Both return-analysis cases passed.
Five trip obligations remain under R-05-107. The counts use one unit
per instruction. Cycle latency remains open. Estimate at `4fdd9cc51` was 4–12 h.

Landed: Tier A.

<a id="m71j-bind-and-replay-a-canonical-copy-certificate-on-the-signed-installation"></a>

#### M7.1j · Bind and replay a canonical copy certificate on the signed installation

**Archived estimate** · M7 · 0.12 h actual · agent-parallel

On 2026-12-29 at `5dfc5e7aa`, the [offline certificate reader](../../tools/admission/README.md#signed-copy-certificate-replay)
bound eight categories of installed inputs and checker identity.
Three controls passed after the source refresh at `2b499cb74`,
including truncations, noncanonical forms, substituted bindings
and detached replay with the producer disabled. At `2d011a6c1`
the signed export covered 283 blocks and 355 edges in 4,473 bytes,
SHA256 `65bf6db4e2dd4f1bc71c8d7d06b7ec0d40fa20865f4ac9f956820502e4e29798`.
[Signed development capture](retained-evidence/m71-single-image-20261227/manifest.json), SHA256 `2dfb4d463fbb38f94fc8c656c2057fd659639c46fb5b3f6f427b58d68b84b289`.
Production admission, metatheory and qualified timing remain open.
Estimate at `4fdd9cc51` was 3–9 h.

Landed: Tier A.

<a id="m71k-bind-checked-packages-to-the-generation-across-reboot-and-native-slot-changes"></a>

#### M7.1k · Bind checked packages to the generation across reboot and native slot changes

**Archived estimate** · M7 · 0.35 h actual · agent-parallel

On 2026-12-29 at `14f94c252`, four WSL
[checked-state cases](../../tools/tests/test_checked_state_tx.py) passed,
including cuts around replacement and selection, linked slot refusal,
stale handles and fresh checks after relocation. At `44b65ad8d`, four WSL
[transactor cases](../../tools/tests/test_transactor.py) passed, including
a host-produced two-package snapshot, malformed signed inputs, floor,
witness and DAG refusals, native commit and fallback. All six existing
compiled transactor mutants were detected.

The [bounded handoff](contracts/object-transactor.md#checked-package-handoff)
uses trusted checker callbacks and a serialized external selector. Native
tests keep verdicts and inputs stable. Production proof checking, protected
publication and device power-loss recovery remain open. Estimate at
`a50f587a5` was 3–7 h.

Landed: Tier A.

<a id="m71l-check-payload-flow-and-memory-effects-in-installed-copy-calls"></a>

#### M7.1l · Check payload flow and memory effects in installed copy calls

**Archived estimate** · M7 · 0.18 h actual · agent-parallel

On 2026-12-29 at `fa5707d52` and `5bd5d9657`, the
[payload interpreter](../../tools/admission/README.md#payload-flow-on-installed-calls)
followed an opaque byte through initialization, publication and delivery.
Both translated runs matched every captured instruction and external
memory access. The [standalone captures](retained-evidence/m71a-current-copy-replay-20261221/manifest.json)
have manifest SHA256 `d5df645d4b46e46fa01f1cdad76bb6fc5d5c2a6bc32b5f61e2f04c32ec88138e`.
The [signed installation](retained-evidence/m71-single-image-20261227/manifest.json)
has manifest SHA256 `2dfb4d463fbb38f94fc8c656c2057fd659639c46fb5b3f6f427b58d68b84b289`.
At `af7d14d3b`, the signed replay checked 5,728 initializer instructions,
527 submission instructions and 499 take instructions. Across the
merged tests, changed code, grants, limits and ordering were refused.
At `ac2e115cb`, both the static and dynamic readers independently
refused an uninitialized reload. The certificate occupied
4,473 bytes, SHA256 `541e4eb2ae3df73f6a8299902e70e5b8ca88626c8d285ba37e174ac721ad895b`.

The standalone tests also covered cursor wrap, live duplicates, capacity,
each operation limit and every public entry. Larger payloads, partial
and mixed batches, arming and device checks used synthetic inputs.
The installed result covers the recorded public arguments and a single
arbitrary payload byte. Concurrency, other installed histories and
production admission remain open. Estimate at `1ae15dbfb` was 3–7 h.
The ordered adapter checks extended the same scope at `375ccfd28`.

Landed: Tier A.

<a id="m71m-infer-private-frame-counters-from-compiled-copy-loops"></a>

#### M7.1m · Infer private frame counters from compiled copy loops

**Archived estimate** · M7 · 0.12 h actual · agent-parallel

On 2026-12-29 at `60e871d0a` and `d5d3e46b0`, the
[loop reader](../../tools/admission/README.md#copy-loop-and-frame-costs)
derived five of the six visit limits on both translations. The live
request scan uses the occupancy result mask. The two batch loops
require distinct guard outcomes and a stable saved count. Six focused
cost cases passed, including a regression for the case where both
guard outcomes entered the loop. The checks rejected changed steps,
substituted limits and overwrites by a caller or a nested callee.
Detached replay at `af7d14d3b` reproduced the bounds for the
[signed installation](retained-evidence/m71-single-image-20261227/manifest.json),
SHA256 `2dfb4d463fbb38f94fc8c656c2057fd659639c46fb5b3f6f427b58d68b84b289`.

Staging retains the caller's length bound. External pointers must
exclude the private stack. These instruction counts establish no
cycle or concurrency bound. Estimate at `05860ad6d` was 2–6 h.

Landed: Tier A.

<a id="m71n-check-capability-origins-and-payload-use-across-copy-branches"></a>

#### M7.1n · Check capability origins and payload use across copy branches

**Archived estimate** · M7 · 0.15 h actual · agent-parallel

On 2026-12-29 at `454319328`, the [argument analysis](../../tools/admission/README.md#argument-origins-across-branches)
followed both arms of public branches with separate direct-call stacks.
All 29 copy cases passed. Both compiled placements gave matching relative
coverage. The signed export included the installed jump. Controls changed
field widths, capability reloads, batch stride, slot selection and secret
operands while regenerating the structural certificate. At `ccf093a03`
all four argument cases passed with a further check that the atomic swap
cannot publish its address as data.

The live argument extents, separation, slot lengths and bounded staging
remain assumptions. The [argument contract](contracts/production-admission.md#copy-arguments-across-branches)
leaves concurrent changes, faults and the full judgment to the executable
profile. Estimate at `d4b367d77` was 3–9 h.

Landed: Tier A.

<a id="m71o-replay-copy-argument-states-without-a-fixed-point-search"></a>

#### M7.1o · Replay copy argument states without a fixed-point search

**Archived estimate** · M7 · 0.12 h actual · agent-parallel

On 2026-12-29 at `ccf093a03`, the [argument records](../../tools/admission/README.md#detached-argument-records)
encoded differences from the first incoming state. On the merged sources at
`950d2c44b`, the signed certificate used 5,296 bytes including 823 bytes
of argument records. Across nine entries the reader visited 536 blocks
and checked 701 edges, counting each direct call context separately.
The certificate SHA256 was `4661d81cef013ee45cabff47152d4c59e434e26f5d4fa6c7e498f2504eff7309`.
The 29 focused cases passed across the joined run and the corrected
wire controls. The missing-link case preserves all later records.
The detached reader reproduced the producer verdict with argument joins,
state search, cost proposal and assembly disabled. It refused missing or
extra records, invalid locations, forbidden widening and a later incoming
edge that did not support the first predecessor's claims.

The private stack pass still performs a separate analysis. The certificate
requires the new encoding and current input bindings. Full TAL checking,
correspondence, timing qualification and production admission remain open.
Estimate at `a48cfcd26` was 3–7 h.

Landed: Tier A.

<a id="m71r-bind-submission-guards-and-slot-writes-to-the-original-request"></a>

#### M7.1r · Bind submission guards and slot writes to the original request

**Archived estimate** · M7 · 0.13 h actual · agent-parallel

On 2026-12-30 the [request analysis](contracts/production-admission.md#request-identity-through-the-copy-guards)
at `ef11707e1` followed both direct and batch submissions. The width of
each spill preserves or drops its field identity. The reader checked
operation, extent and payload limit on the original arguments and
required the checked length and request number at the slot stores.
The generated same-width substitutions and changes to the comparisons
and writes were refused. The [joined checks](#m71t-bind-delivery-to-the-acquired-tail-and-the-callers-capacity-check)
cover the installed jump. Caller stability and grant separation remain
premises. No separate prior estimate.

Landed: Tier A.

<a id="m71s-check-the-compiled-staging-loop-and-delivery-operands"></a>

#### M7.1s · Check the compiled staging loop and delivery operands

**Archived estimate** · M7 · 0.08 h actual · agent-parallel

On 2026-12-30 the [staging check](contracts/production-admission.md#staging-and-delivery-in-the-compiled-copy-loop)
at `ae1cc1fc4` checked the shared byte loop at both placements. The
reader rejected reversed comparisons, a bounded but shifted index, a
missing byte store, changed return results, capacity substitution and
wrong delivery metadata. The [joined checks](#m71t-bind-delivery-to-the-acquired-tail-and-the-callers-capacity-check)
cover detached replay. This recognizer covers the selected lowering
under the external buffer and stable slot assumptions. No separate prior
estimate.

Landed: Tier A.

<a id="m71t-bind-delivery-to-the-acquired-tail-and-the-callers-capacity-check"></a>

#### M7.1t · Bind delivery to the acquired tail and the caller's capacity check

**Archived estimate** · M7 · 0.07 h actual · agent-parallel

On 2026-12-30 at `207e98cd3`, the [take analysis](contracts/production-admission.md#the-acquired-take-slot-and-its-capacity-guard)
tracked the consumed cursor from its unique entry sample through the
mask and byte stride. The successful comparison of the slot length
and destination capacity supplied the staging fact. All eight argument
cases passed, including head substitution, a second sample, a smaller
mask, a changed stride and reversed or bypassed guards.

At `6cfdd5a55` all three [member cases](../../tools/tests/test_roster_members.py)
passed on the joined sources. After separating block checks from
diagnostics at `3ac81ded4`, all eight argument cases and three
[detached replay cases](../../tools/tests/test_tal_copy_wire.py) passed.
The [signed export](../../tools/admission/README.md#signed-copy-certificate-replay)
produced 6,192 bytes including 882 stack bytes and 837 argument bytes.
Certificate SHA256 `30e230a591caa21da55ec746a8f4f17e9d9396ef1d7a44ece7409d80b8538b83`.
The detached reader reproduced the result with the assembler and both
state searches disabled.

No separate prior estimate. This evidence assumes stable slots and
disjoint grants. It leaves queue membership, concurrent publication,
general machine correspondence and production admission open.

Landed: Tier A.

<a id="m71u-check-the-live-request-window-at-submission"></a>

#### M7.1u · Check the live request window at submission

**Archived estimate** · M7 · 0.15 h actual · agent-parallel

On 2026-12-31 at `4023e960f`, the [offline reader](contracts/production-admission.md#the-live-request-window-at-submission)
checked direct and batch submissions against the acquired cursors.
It checked generation and available space before the scan, the order
of live request comparisons and the producer index after exhaustion.
At both placements the [compiled calls](../../tools/tests/test_tal_copy_flow.py#_wrapped_window)
refused duplicates at all 63 positions of a wrapped, non-full window
without publication or notification. They accepted the old request
number after consumption. The [argument checks](../../tools/tests/test_tal_copy_origins.py#_window)
also rejected changes to the scan and refusal paths.

This result assumes a stable, well-formed ring and disjoint arguments.
No separate prior estimate.

Landed: Tier A.

<a id="m71v-check-publication-and-consumption-at-wrap"></a>

#### M7.1v · Check publication and consumption at wrap

**Archived estimate** · M7 · 0.08 h actual · agent-parallel

On 2026-12-31 at `41a9cc6b9`, the [cursor checks](contracts/production-admission.md#publication-and-consumption-at-wrap)
followed the private updates through fenced publication and consumption.
At each placement the [synthetic slot cases](../../tools/vos/tal_copy_flow.py#lifecycle)
checked 224 calls at slot and cursor wrap. They varied lifecycle state,
validation, reader presence and notification arming. The reader matched
the ordered effects, including refusal without writes or payload access.
These cases are separate from the three recorded calls in the signed image.

[Signed replay](../../tools/tests/test_tal_copy_wire.py#_signed) initially
stopped at a stale source binding for the [admission guide](../../tools/admission/README.md).
After the storage and admission bindings were refreshed at `80f8a52a3`,
the [composition projections](../../tools/composer/README.md#production-composition-checkpoint)
reproduced and all 40 focused copy cases passed.
The checks assume serialized access and external grants. They leave
arbitrary histories, multicore ordering and full correspondence open.
No separate prior estimate.

Landed: Tier A.

<a id="m71w-check-overlapping-copy-publication-consumption-and-sleep"></a>

#### M7.1w · Check overlapping copy publication, consumption and sleep

**Archived estimate** · M7 · 0.13 h actual · agent-parallel

On 2026-12-31 at `ff2fd304d`, the [overlap comparison](contracts/production-admission.md#overlapping-publication-consumption-and-sleep)
enumerated 912 feasible orders per placement. The initial direct replay
and the grouping by shared word agreed on the coverage checks. The
grouped replay found 204 orders with pending work after an empty
recheck. Each requested a signal. All 24 full-window refusals preserved
the queue and 380 submissions reused a slot after consumption. The
[controls](../../tools/tests/test_tal_copy_schedule.py) detected seven
changed instruction copies. Signed detached replay passed with the
restart checks at `1aa6ec9a5`.

The orders assume sequential consistency and disjoint private frames.
Device delivery, multicore correspondence and general progress remain
open. No separate prior estimate.

Landed: Tier A.

<a id="m71x-restart-the-decoded-copy-service-after-partial-publication"></a>

#### M7.1x · Restart the decoded copy service after partial publication

**Archived estimate** · M7 · 0.05 h actual · agent-parallel

On 2026-12-31 at `1aa6ec9a5`, the [restart replay](contracts/production-admission.md#restart-after-partial-publication)
checked 57 cuts before visibility and nine after publication at each
placement. With the optional drain this gave 75 recoveries. Each refused
the stale generation and delivered only the shorter new request after
reset. The comparison detected all four changed instruction copies.
All 43 focused copy certificate, adapter and flow cases passed, including
detached replay on the signed development bytes.

The test supplies quiescence, larger data grants and a fresh generation.
It leaves physical erasure, fault delivery and retirement open.
No separate prior estimate.

Landed: Tier A.

<a id="m71y-check-concurrent-copy-scans-and-identifier-reuse-at-every-partial-occupancy"></a>

#### M7.1y · Check concurrent copy scans and identifier reuse at every partial occupancy

**Archived estimate** · M7 · 0.14 h actual · agent-parallel

On 2026-12-31 at `922d7ed53`, the [decoded copy scan](contracts/production-admission.md#duplicate-checks-during-delivery)
checked 46,074 feasible orders over 63 partial occupancies at each
placement and in detached replay of the signed code. These included
756 refusals with the prior tail, 11,970 reuses after release, 6,888
other live refusals and 26,460 fresh publications. The recheck left
244 pending with a signal.

At two queued identifiers the grouped replay matched final memory and
multiplicities from the ungrouped enumeration. The focused schedule and
wire cases detected all four changed instructions. Sequential consistency
and the supplied initial window limit the result. No separate prior estimate.

Landed: Tier A.

<a id="m71z-check-interrupted-copy-takes-through-release-and-isolate-fresh-replies"></a>

#### M7.1z · Check interrupted copy takes through release and isolate fresh replies

**Archived estimate** · M7 · 0.08 h actual · agent-parallel

On 2026-12-31 at `14ff66793`, the [consumer interruption test](contracts/production-admission.md#restart-during-a-copy-take)
checked 84 cuts per placement and in detached signed replay. The producer
refused the same identifier at all 81 cuts before release. Each recovery
preserved the old outputs and delivered one shorter reply to disjoint
fresh grants.

Seven schedule and three wire cases passed. They detected seven changed
instructions, nine output pair aliases and a guard overlap. The fixture
supplies quiescence and separate grants. Fault delivery, old holder
erasure, client outcomes and multicore ordering remain open.
No separate prior estimate.

Landed: Tier A.

<a id="m71aa-check-decoded-copy-batches-and-interrupt-adapters"></a>

#### M7.1aa · Check decoded copy batches and interrupt adapters

**Archived estimate** · M7 · 0.09 h actual · agent-parallel

On 2026-12-31 at `5c0c264eb`, the [adapter checks](contracts/production-admission.md#batches-and-interrupt-requests-in-the-installed-copy-service)
followed the batch limit, individual arguments, results and signal
slots at both placements. They checked the default generation,
arm and recheck, interrupt guards, barriers and pending bit selection.
Detached replay binds the device declarations and reader sources.

All 11 origin cases passed. Seventeen changed instructions in test
copies failed the new checks even after certificate regeneration.
General instruction soundness and actual interrupt delivery remain
open. No separate prior estimate.

Landed: Tier A.

<a id="m71ab-replay-concurrent-batch-submission-and-interrupt-requests-at-wrap"></a>

#### M7.1ab · Replay concurrent batch submission and interrupt requests at wrap

**Archived estimate** · M7 · 0.14 h actual · agent-parallel

On 2026-12-31 at `1a793ed45`, [overlapping batch replay](contracts/production-admission.md#batches-and-interrupt-requests-in-the-installed-copy-service)
checked 15,974 feasible orders in 160 groups at each placement. All
2,430 orders with a late publication after an empty recheck required
a wake signal. An independent count agreed on the four pairs of batch
outcomes. Direct replay of 924 orders in one fixture agreed with
grouped replay on memory, delivery, signals and multiplicities.

Five adapter cases passed, including refusals of five changed
instructions. All three signed wire cases passed at `5335339d3`, including
detached replay and refusal of a changed interrupt layout. The test
supplies tagged inputs, sequentially
consistent header operations and a serialized device model. Multicore
ordering, installed delivery and production admission remain open.
No separate prior estimate.

Landed: Tier A.

<a id="m72a-reconstruct-the-swept-spans-from-the-loaded-image-and-stores"></a>

#### M7.2a · Reconstruct the swept spans from the loaded image and stores

**Archived estimate** · M7 · 0.06 h actual · agent-parallel

On 2026-12-28 at `99928f3f2`, [reconstruction of the scalar sweep](contracts/roster-measurement.md#reconstructing-the-two-swept-spans)
matched all 16,512 bytes per placement against the original loads and
3,153 lower or 49,985 upper stack stores plus four grant stores each.
The scan preserved 29 stack tags and cleared both saved grant tags.
Four focused measurement cases passed, including changed store, tag and
scan controls. The two selected spans had no separate prior estimate.
M7.2 retains its full installed inventory, allocation and schedule work.

Landed: Tier A.

<a id="m72b-check-observed-tag-destinations-through-the-reclamation-barrier"></a>

#### M7.2b · Check observed tag destinations through the reclamation barrier

**Archived estimate** · M7 · 0.09 h actual · agent-parallel

On 2026-12-30 at `969a2569d`, the [holder inventory](contracts/roster-measurement.md#independent-holder-and-slot-coverage)
tracked tagged writes across each timed copy placement. All 35 tagged
destinations fell within scanned writable memory. Of 33 tags present at
retirement, two old grant tags cleared and 31 survived. The retiring
base in X10 disappeared before the barrier. Controls exercised displaced
cursors, writes outside the sweep and a surviving retired register.
The two placement replays and five copy measurement cases passed.

No separate prior estimate. Initial tags, unobserved holders, the
installed allocator, background schedule and reservation comparison
remain open.

Landed: Tier A.

<a id="m73a-measure-isolated-partial-batches-on-the-native-executive"></a>

#### M7.3a · Measure isolated partial batches on the native executive

**Archived estimate** · M7 · 0.14 h actual · agent-parallel

On 2026-12-23 at `d9c6b59c1`, the [native burst harness](../../components/supervisor/README.md#partial-copy-batches-on-the-native-executive) ran 84 isolated bursts and 210 requests per compiler. All batch limits from one through eight drained within one scheduled visit across three arm and recheck placements and both credit cases. Clang and sanitized GCC produced identical observations. The analyzer rejected a one-tick deadline. All nine compiled mutants were detected by the focused `test_ring_measurement_native` campaign.

The fixture uses serial interleavings, synthetic roster identity, logical ticks, issue credits and declared costs. This native campaign had no separate prior estimate. M7.3b retains the complete 2–4 h installed measurement scope including actual charges and credit policy. The fixture supplies no target timing or WCET evidence.

Landed: Tier A.

<a id="m73c-measure-copy-response-through-the-callers-last-read"></a>

#### M7.3c · Measure copy response through the caller's last read

**Archived estimate** · M7 · 0.14 h actual · agent-parallel

On 2026-12-28 at `06ffd0d56`, the [copy response reader](contracts/roster-measurement.md#publication-through-the-callers-last-read)
matched arm and recheck, publication, atomic consumption, sends and
caller reads across 32 lower and 288 upper deliveries. Matched bursts
peaked at 3,226 ticks and the additional full queues at 77,880. A trial
limit of 77,880 passed and one tick less reported three late responses
without changing the allocation verdict. Two runner and thirteen ring
trace cases passed alongside the shared measurement checks at `99928f3f2`.
The retained executions supply no deployed deadline. This observation
had no separate prior estimate. M7.3b retains the other arm placements,
credits, installed roster and schedule.

Landed: Tier A.

<a id="m73d-attribute-retired-copy-instructions-to-calls-and-charged-visits"></a>

#### M7.3d · Attribute retired copy instructions to calls and charged visits

**Archived estimate** · M7 · 0.11 h actual · agent-parallel

On 2026-12-29 at `fa8e74dab`, the [visit observer](contracts/roster-measurement.md#retired-work-within-each-visit)
followed direct edges, continuations, loop visits and public calls
during the existing trace pass. With the shared decoded limit from
`03ec33419`, the replay at `2d011a6c1` attributed 44,839 service instructions
to 105 lower public calls with 907 nested calls. The upper run accounted
for 780,375 in 881 public calls with 15,387 nested calls, including
full queues and wrap. Matched visits agreed. Both runs met the trial
limits of 518 scan ticks, eight quarantine bytes and 77,880 response
ticks. The runner and prefix controls detected shifted windows,
redirected returns, extra iterations and missing calls.
[Timed copy captures](retained-evidence/m72-m73-copy-visits-20261224/manifest.json), SHA256 `a2bf6f643fccd315cc889cb31bbd7ac44c8bc8850c38b88ffe59a4412fd09ea4`.
The installed schedule and qualified latency remain open.
Estimate at `511be901a` was 2–6 h.

Landed: Tier A.

<a id="m73e-follow-copy-slots-across-delivery-and-reuse"></a>

#### M7.3e · Follow copy slots across delivery and reuse

**Archived estimate** · M7 · 0.07 h actual · agent-parallel

On 2026-12-30 at `bd6df77cf`, the [slot reader](contracts/roster-measurement.md#independent-holder-and-slot-coverage)
matched 320 deliveries across the two timed workloads. The upper
placement included four full-queue refusals and 224 slot reuses.
The reader followed resets, source and staged bytes, reader counts,
destination writes, head publication and the final tail store. Both
slot cases and both joint placement cases passed, including mutations
with fresh trace digests. No separate prior estimate. This replay
covers the timed fixtures. The accepted roster and its charges remain open.

Landed: Tier A.

<a id="m73f-measure-interrupted-and-fresh-requests-across-scheduled-recovery"></a>

#### M7.3f · Measure interrupted and fresh requests across scheduled recovery

**Archived estimate** · M7 · 0.12 h actual · agent-parallel

On 2026-12-30 at `615e68fef`, the [scheduled recovery replay](contracts/roster-measurement.md#scheduled-recovery-measurement)
checked two publications against the retained policy, releases, grant
retirement, queue and client outcomes. The interrupted publication
spanned 25,887,678 instructions through the restart result. The fresh
publication spanned 263,062 through delivery. The sample interval was
262,144 logical ticks. Retiring 24 grant bytes was separate from the
524,288-byte private reset. Three recovery cases passed, including
altered stream order, endpoints and policy bindings.

No separate prior estimate. The raw trace was unavailable. These
distances use retained observations and supply no general latency bound.

Landed: Tier A.

<a id="m73g-account-for-copy-and-lifecycle-activity-in-the-development-image"></a>

#### M7.3g · Account for copy and lifecycle activity in the development image

**Archived estimate** · M7 · 0.06 h actual · agent-parallel

On 2026-12-30 at `bfe868f24`, the [installed activity reader](contracts/roster-measurement.md#installed-development-activity)
checked the retained six-member replay. Three protected copy calls had
347 projected public effects and queue depths of zero, one and zero.
The byte counts exclude stack traffic and ordinary ring header reads. A single
retirement cleared 64 owned bytes. From publication to entry into
retirement finish took 47,620 instructions and the first acknowledgment
took another 21,870. A refreshed reply added no retirement.
Resident windows accounted for 232 payload bytes, 16 digest calls and
ten domain queries. Another 14 digest calls and nine queries occurred
outside the windows. Both installed activity cases passed. Across
the measurement changes, 54 focused host cases passed. One native
guest case was unavailable.

No separate prior estimate. The retained development workload leaves
sweep, quarantine, batch, notification and activation charges open.

Landed: Tier A.

<a id="m73h-replay-each-timed-copy-instruction-and-its-memory-effects"></a>

#### M7.3h · Replay each timed copy instruction and its memory effects

**Archived estimate** · M7 · 0.13 h actual · agent-parallel

On 2026-12-31 at `5e4882ffb`, the [independent execution comparison](contracts/roster-measurement.md#instruction-and-memory-agreement-on-timed-visits)
matched the two retained Sail workloads. The lower placement covered
105 calls, 44,839 instructions, 6,318 tagged and 4,868 scalar accesses.
The upper covered 881 calls, 780,375 instructions, 107,654 tagged and
106,720 scalar accesses. The reader reused the decoded words and matched
each access at its instruction in the existing measurement pass.

The [prefix controls](../../tools/tests/test_copy_visit_replay.py) and
both joint measurement cases passed. The first test assumed scalar
accesses outnumbered tagged accesses. Both traces showed the reverse.
The corrected checks use the observed scan and nested call populations.
Tag and cursor agreement leaves complete permissions, installed workload
and scheduling open. No separate prior estimate.

Landed: Tier A.

<a id="m73i-verify-timed-caller-execution-and-full-register-effects-across-copy-calls"></a>

#### M7.3i · Verify timed caller execution and full register effects across copy calls

**Archived estimate** · M7 · 0.14 h actual · agent-parallel

On 2026-12-31 at `cde7af5d6`, the [caller and register comparison](contracts/roster-measurement.md#register-and-caller-agreement-on-timed-visits)
matched both retained Sail workloads through the last visit clock
return. It checked each call target, return sentry and full register
and spill encodings against independently decoded execution. The
focused visit case, both joint measurement cases and six flow cases
passed.

The development reset grants are broad. The service stack grant also
covers the caller frame. Production isolation and the installed schedule
remain open. No separate prior estimate.

Landed: Tier A.

<a id="m73j-account-for-overlapping-copy-responses-and-exclusive-work"></a>

#### M7.3j · Account for overlapping copy responses and exclusive work

**Archived estimate** · M7 · 0.08 h actual · agent-parallel

On 2026-12-31 at `acf55a7e2`, the [response accounting](contracts/roster-measurement.md#response-accounting-across-overlapping-requests)
assigned each retirement through the last visit return once. The lower
placement used 44,839 service and 6,082 caller instructions over 25,460
logical ticks. The upper used 780,375 and 48,414 over 414,394 ticks,
including 334 ticks inside refused submissions. Per-response accounting
agreed for 32 matched requests. The upper workload added 256 responses
under full-queue pressure.

Both work, both slot and both joint replay cases passed along with the
text report. Overlapping delays cannot be added to compute exclusive
work. These workloads leave the installed charge bound open.
No separate prior estimate.

Landed: Tier A.

<a id="m73k-follow-timed-copy-requests-through-slot-reuse-at-both-placements"></a>

#### M7.3k · Follow timed copy requests through slot reuse at both placements

**Archived estimate** · M7 · 0.1 h actual · agent-parallel

On 2026-12-31 at `f12011b4f`, the [paired timeline](contracts/roster-measurement.md#following-timed-requests-through-slot-reuse)
matched the first 32 requests and located the additional upper workload
at request 33. Each publication led through slot reuse, notification,
charged visit and final read on the existing checked measurements.

Three timeline and two joint measurement cases passed. Changed copies
located a missing notification and a different operation and refused
mistimed submissions, inconsistent charges and failed trial limits.
The session is unobserved. M7.3b retains scheduled peer and full roster
measurements. No separate prior estimate.

Landed: Tier A.

## RTL track

<a id="r1d-i-resolve-the-dictionary-bundle-and-rom-interface"></a>

#### R1d-i · Resolve the dictionary bundle and ROM interface

**Archived estimate** · RTL · 0.1 h actual · agent-parallel

At `ee2be16b1`, the [format](../hardware/isa-profile.md#11-the-instruction-encoding) fixes little-endian layout, index-zero padding, entry traps and a permanent index-to-word mapping. The [FD-2 controls](contracts/freeze-measurement.md#fd-2-bundle-header-and-slot-widths) require room for every escape-start bit and both verbatim halves, ruling out the eight-slot 128-bit candidate. Both focused feasibility cases and all sixteen freeze-model cases passed. R1d-ii owns Sail/RTL comparison and M1.8b owns the measured geometry and ROM selection.

The original 4–8 h range assigns 1–2 h to the format interface and 3–6 h to the decoders and their vectors. The completed slice uses its share of the original per-deliverable estimate.

Landed: Tier A.

<a id="r1d-ii-a-compare-the-standalone-decoders-at-the-reference-geometry"></a>

#### R1d-ii-a · Compare the standalone decoders at the reference geometry

**Archived estimate** · RTL · 0.2 h actual · agent-parallel

The [standalone replay](../../tools/dictionary-decoder/README.md) compares a pure Sail decoder and combinational RTL against independently packed literal words. Sail 0.20.3 generated C at `e8814d9dd` and Verilator 5.054 at `a5f12fa5f` each agreed on all 589,848 vectors. The population covers all 65,536 header values at every entry position, all four allocated words at every slot, and every unallocated index across the slots. The malformed-row and changed-expected-word controls refuse. The shared vector file has SHA-256 `588cdaba8e3da25fa586d17f0b2471e8f4ecf096678455deb749272a3a791960`.

The 3–6 h parent range partitions into 1–2 h for this reference comparison and 2–4 h for geometry adaptation and replay over M1.8b's frozen ROM. Actual time sums the measured authoring and focused-check intervals from first source creation, rounded to tenths of an hour. The original estimate covered both comparisons, so this slice is excluded from calibration. R1d-ii-b owns the frozen comparison. Encode and fetch correspondence stay with their implementation owners.

Landed: Tier A.

<a id="r2a-qualify-standalone-scalar-register-result-references"></a>

#### R2a · Qualify standalone scalar register-result references

**Archived estimate** · RTL · 2 h retained estimate, actual n/a · agent-parallel

The [standalone RV64M reference](../assurance/rtl-cosimulation-harness.md#rv64m-register-result-candidates) passes 30 register assertions on pinned Verilator 5.054. Its seven independently compiled controls fail at the expected assertions. The [permutation and conditional-zero references](../assurance/rtl-cosimulation-harness.md#permutation-and-conditional-zero-register-result-candidates) agree with 1,052 Sail result writes over 263 operand pairs, covering `xperm4`, `xperm8`, `czero.eqz` and `czero.nez`. All five compiled controls fail at their expected assertions. [RV64M fixture and controls](retained-evidence/r2-rv64m-pinned-20261202/manifest.json) · [Permutation and conditional-zero fixture and controls](retained-evidence/r2-bit-results-20261130/manifest.json)

Both Verilator campaigns replayed at `9fc52e4f` with the pinned binaries. The historical Sail simulator regenerated the same ELF, commit-trace digest and vector bytes. The profile and both exercised execute files match that simulator's recorded inputs. Other model sources differ. R2 retains formal front-end qualification, instruction selection, RVFI PC and writeback checks, the live-core corpus comparison and the bounded smoke.

Calibration. The 22–32 h R2 range assigns 1–3 h to the standalone reference modules, vectors and compiled controls. The integrated harness and smoke retain 21–29 h. Complete authoring intervals are unavailable.

Landed: Tier A.

<a id="r2b-qualify-the-capability-load-observer-and-adjacent-granule-reference"></a>

#### R2b · Qualify the capability load observer and adjacent-granule reference

**Archived estimate** · RTL · 0.17 h actual · agent-parallel

On 2026-12-12 at `ae8bcc1ff`, the [first capability comparison](../assurance/rtl-cosimulation-harness.md#first-capability-comparison) used Q49g's simulator and profile. Both standing members matched their manifest entries. Both two-pair programs read the same tagged bytes, and only the restricted loads cleared their destination tags. The derived program observed the overwritten granule clear and its neighbour still tagged after the same ordinary store.

Across eight loads the synthetic frame controls distinguished all 32 changes to responses, deliveries and their probes at the affected retirement. The four focused host cases passed, including replay from [Sail traces and observer controls](retained-evidence/r2-capability-observer-20261212/manifest.json), SHA256 `733ab704252184cbc1ad1a48343b36debf4485134170ece3998030ae3fcdc385`. The 21–29 h range assigns 2–4 h to this comparison and 19–25 h to R2. Live core probes, memory timing, corpus co-simulation and bounded smoke remain open.

Landed: Tier A.

<a id="r2c-check-rvfi-dii-v2-server-framing"></a>

#### R2c · Check RVFI-DII v2 server framing

**Archived estimate** · RTL · 0.08 h actual · agent-parallel

At `2bf08e544`, the [server](../../tools/vos/rvfi.py#serve_v2) negotiates version 2, emits instruction and extension bytes, and acknowledges end of trace before invoking the injected reset. The 25 focused RVFI cases passed, covering fragmented input, tag and memory-mask layout, reset order and malformed-request refusal. R2d retains the real core callbacks, effect and timing probes, corpus comparison and BMC verdict.

The parent range assigns 1–2 h to the framing adapter and focused controls. The remaining 18–23 h covers the integrated comparison and smoke. This split was priced with the checkpoint, so there is no historical calibration pair.

Landed: Tier A.

<a id="r2e-compare-live-scalar-capability-and-integer-retirements-with-sail"></a>

#### R2e · Compare live scalar capability and integer retirements with Sail

**Archived estimate** · RTL · 0.37 h actual · agent-parallel

On 2026-12-23 at `441384686`, [live scalar execution](../hardware/core-port-contract.md#live-scalar-execution) on CVA6 `0c7b3adf` and Mocha `61821593` checked reset grants, AXI loading, actual instruction fetches, ordered stores and version-2 retirement frames. The tagged, restricted and adjacent-granule programs matched Sail under both bank service and forced forwarding. Independent SRAM and register-file observations distinguished probe faults from actual delivery faults at retirements 15 and 17. All eight controls were detected despite successful HTIF exits. The live base-integer and mul-div comparisons matched 231 and 188 records respectively.

Verilator 5.054 passed `rtl scalar-run --integer` in 3.37 s with incremental compilation. The focused width and execution controls passed. The Sail reference replay matched the retained report byte for byte.
[Live scalar retirement and independent tag observations](retained-evidence/r2-live-scalar-20261223/manifest.json), SHA256 `bb8900e1e5222ed8777ee10f18bea458f82e27d1d2733cf2e941a3996f62397b`.

Of the 18–23 h for integrated comparison and smoke, 3–5 h covers the initial live attachment and these comparisons. R2d retains 15–18 h including remaining probes, injection, corpus coverage and BMC. This split has no prior separate calibration pair. The fixture ties additional fabric authority and ordinary access high and keeps the bitmap clear. Scheduled memory, active revocation, devices, trap retirement, encoded fetch and prediction coverage remain open with R1b and R1c.

Landed: Tier A.

<a id="r2f-check-live-memory-effects-and-replacement-instruction-models"></a>

#### R2f · Check live memory effects and replacement instruction models

**Archived estimate** · RTL · 0.38 h actual · agent-parallel

On 2026-12-23 at `49c2a2b8e`, `rtl scalar-run --memory --integer --models`
matched Sail on the base integer, multiply/divide, bit manipulation and
base memory members. The [live scalar bench](../hardware/core-port-contract.md#live-scalar-execution)
checked the memory member and a derived revocation program on bank and
forwarding paths. Both paths cleared the destination tag on a revoked
interior cursor. All eight probe and delivery controls detected their
intended faults.

The [replacement checks](../assurance/rtl-cosimulation-harness.md#replacement-instruction-checks)
at `5575dbe76` ran with the same simulator and profile at the joined revision.
Verilator 5.054 passed `testrig bmc-models` and 78 live scalar runs. Both
reports bind the same 4,905 Sail writes across nine forms. At `c4bb5cf51`
the typed operand generator reproduced the retained RVFI program and all
78 scalar program digests over 545 operand pairs. The focused BMC, width
and execution controls passed.
[Scalar memory, bit manipulation and replacement instruction comparisons](retained-evidence/r2-memory-models-20261223/manifest.json), SHA256 `eea17da804d0471d88c93c82fb061477f0c1b1fde3e4fd1e6300f701f4855d6c`.

The prior R2d range of 15–18 h assigned 2–3 h to these comparisons.
The remaining 13–15 h includes formal integration, remaining effect probes,
injection and the full corpus. The bench uses fixed permissions and controlled
delays. Scheduled fabric service, traps, `cloadtags` and `cbo.zero` remain open.
Neither this split nor R1b-iv has an earlier separate calibration pair.

Landed: Tier A.

<a id="r2g-compare-the-compiled-client-and-terminal-writes-on-the-live-core"></a>

#### R2g · Compare the compiled client and terminal writes on the live core

**Archived estimate** · RTL · 0.1 h actual · agent-parallel

On 2026-12-31 at `cae13ae81`, the [compiled client](../assurance/rtl-cosimulation-harness.md#52-compiled-client-and-terminal-writes)
matched the Sail digest and all 5,045 records on the staged Verilator
core. The 2,536 steps included 326 loads. The comparison checked
14 terminal bytes and successful exit. Both changed terminal observations
were detected. All 21 focused RTL execution cases passed. The
[shared capture](#r3b-load-and-boot-the-composed-fixture-on-the-live-scalar-core)
also covers the separate boot comparison.

The previous 13–15 h allocates 0.5–1.5 h to this client and the terminal
observer. The rest of the corpus, integrated devices and bounded smoke
remain with R2d.

Landed: Tier A.

<a id="r1a-the-capability-formats-algebra-and-the-cross-check-that-decides-it"></a>

#### R1a · The capability format's algebra, and the cross-check that decides it

**Archived estimate** · RTL · 10 h actual

**Original landing tier** · unrecorded

[The authored capability package](../../rtl/vos_cheri_pkg.sv) implements the model's bounds/representation algebra and transformations, excluding architecture-removed instructions/datapaths. [The cross-check](../../tools/vos/cli/rtl.py) compares model-produced text directly with Verilator output, without a shared type adapter.

All 658,659 vectors agree, including exhaustive decode and permission-mask domains. Twelve separately compiling defects are killed. Lint, provenance, focused host/tool/type checks pass; imported-core elaboration is unchanged and not retaken. K-79 holds numeric parameter restatements and packing budgets, not the package's semantic algebra or count-word prose. Finite agreement supplies no functional-equivalence proof. Requested containment holds for `base ≤ top ≤ 2^36`; overflow can wrap below base, with `CSetBounds` clearing the tag. The representation proof must state that domain rather than claiming unconditional containment.

  * Six findings.
    * **`setCapBounds`'s containment property holds over a domain nothing states, and this is the third implementation to measure it.** Over the 22,152 vectors with `base` at or below `top` at or below 2^36 the derived region contains the requested one without exception; over the 3,296 with a requested top above it, 48 do not, the decoded top having wrapped below its own base.
    * **The same domain falsifies a sentence the model states about itself, that gap seen from the encode side.** `cap_common.sail`'s header says the effective exponent runs to `cap_max_E` = 30 "so *k* + 1 runs to 31 and the five bits are spent exactly".
    * **A vector population off entropy alone cannot tell one clause of `setCapBounds` from its absence.** Inside the exponent-increment branch the base's lost-significance flag reads bit 0 of the mantissa as it stood *before* the recompute; reading the recomputed one instead reproduced all 647,179 vectors on the first population.
    * **The provenance record owes no row for this work, on the record's own grammar.** A binding is a list of settings on [the configuration package](../../rtl/vos_c_class_config_pkg.sv) or `n/a` with a stated ground, both readings being about a structure the build does *not* contain.
    * **A hand-maintained count in that record was wrong as written.**
    * **The checker stated a width of its own, in the module whose preamble says it states none.** K-57's ceiling was `granule * 64` with a comment saying the 64 was XLEN, in a file that reads every other figure out of the artifact that owns it.

<a id="r1b-i-check-canonical-scalar-capability-decode"></a>

#### R1b-i · Check canonical scalar capability decode

**Archived estimate** · RTL · 0.3 h actual · agent-parallel

On 2026-12-22 the [staged scalar core](../hardware/scalar-width-transform-contract.md#acceptance-evidence)
at `b792c9820` passed both Verilator 5.054 elaboration arms, 115,165
`rtl scalarcheck` controls and twelve `test_rtl_width` cases.
The staging removes hybrid mode and default data authority and decodes
the implemented capability operations at the canonical opcode. The
[decoder contract](../hardware/scalar-width-transform-contract.md#canonical-capability-decode)
records the unsupported instructions and bounds cases. The evidence
at `c4ca409ea` closes F-407, F-408, F-409 and F-416. R1b's original
estimate covered the wider datapath, with no separate decoder estimate.

Landed: Tier A.

<a id="r1b-ii-elaborate-the-cache-free-scalar-port"></a>

#### R1b-ii · Elaborate the cache-free scalar port

**Archived estimate** · RTL · 0.2 h actual · agent-parallel

On 2026-12-22 the [cache-free trial](../hardware/core-port-contract.md#joined-trial-evidence)
at `2d42a923d` passed whole-core elaboration and 106 adapter checks
using the R1b-i staged units. The checked cache modules and arrays
disappeared from the trial. Default elaboration and synthesis selection
remain unchanged. The original R1b range covered several duties with
no separate estimate for the port. R1b-iii retains actual fabric traffic,
retirement, encoded fetch and the production audits.

Landed: Tier A.

<a id="r1b-iv-separate-scalar-packing-and-permutation-from-crypto-rounds"></a>

#### R1b-iv · Separate scalar packing and permutation from crypto rounds

**Archived estimate** · RTL · 0.05 h actual · agent-parallel

On 2026-12-23 at `8eda1e822`, the [staged transformations](../../tools/rtl-width-transforms.json)
enabled the retained packing, bit reversal and permutation instructions while
keeping scalar rounds disabled. The [decoder controls](../assurance/rtl-cosimulation-harness.md#replacement-instruction-checks)
in `rtl scalarcheck` rejected `clmulr`, `aes64es` and `sha256sum0` for every
value of the varied register field. The live bit-manipulation member passed
in [R2f](#r2f-check-live-memory-effects-and-replacement-instruction-models).
This closes F-471 for the staged scalar path.

Of R1b-iii's 25–50 h, 1–2 h covered this decoder and ALU change.
The remaining 24–48 h retains other decoder, trap, memory, prediction
and audit obligations. The pin and synthesis configuration are unchanged.

Landed: Tier A.

<a id="r1b-v-check-static-predictions-capability-control-and-synchronous-traps"></a>

#### R1b-v · Check static predictions, capability control and synchronous traps

**Archived estimate** · RTL · 0.45 h actual · agent-parallel

On 2026-12-27 at `880fdec96` the [staged scalar frontend](../hardware/core-port-contract.md#static-prediction)
passed 1,074,176 checks and detected a forced history entry. Verilator
5.054 matched all 46 live predictions and resolutions over 112 retirements.
At `4fedcfa1e`, [read-only PCC support](../hardware/core-port-contract.md#live-scalar-execution)
let the complete derivation and control members match 210 and 120 Sail
records respectively. At `52b112f84`, the
[synchronous trap comparison](../hardware/core-port-contract.md#synchronous-traps)
matched 396 records over 189 retirements including nine traps and returns.
The staged decoder checks included 49,152 CSR cases. These runs used
the focused Sail model from `53f2ffeb0` and canonical fetch. At `c9cd0623b`
the five execution and twelve width controls passed.

With the merged IO model and both pins at the recorded revisions,
`rtl scalar-run --prediction --capabilities --traps` reproduced these
comparisons on the inputs listed in the
[merged scalar and Sail observations](retained-evidence/r1b-joined-io-20261227/manifest.json), SHA256 `a533bb0e1f2112928b60991c5751914110ed1a79cf31a2bd7d2dceee2efdc5c0`.

Of R1b-iii's 24–48 h, 2–4 h covered the frontend scan and live redirects,
1–2 h the PCC and full control paths and 3–6 h the synchronous trap,
return and status observations. The original estimate covered all of
R1b-iii, so the split supplies no calibration pair. The remaining 18–36 h retains encoded
fetch, the netlist audit, remaining operations and CSRs, platform
grants, interrupt handling and scheduled memory. R2d still owns integrated
corpus and bounded checks.

Landed: Tier A.

<a id="r1c-i-write-the-mmio-windows-into-the-composition"></a>

#### R1c-i · Write the MMIO windows into the composition

**Archived estimate** · RTL · 9 h actual

[The composition](../../model/config/verifiedos.json) adds boot-ROM, UART and block-device placements across shipped variants; existing RoT apertures remove the assumed fourth addition. Sail names the windows, emits their attested-tree nodes and refuses invalid placement/overlap or DTB/ROM collision. K-94 holds configuration, emission and the whole-map validator rows together.

These are placements, with device behavior retained by R1c-ii. Access fall-through remains bounded by each enclosing PMA; no unfinished zero-response corpus member is claimed. Boot ROM and DTB extents are separated at composition and blob write. The later R1c-ii decision retains non-executable ROM because boot releases directly into SRAM. F-111 and F-229c retain their original absence/console limits; F-205's stale enumeration is removed.

Model build/targeted behavior, profile refusal sweep, corpus, generated DTB/schema/bundle, focused host/checker mutation and type evidence pass. Seeded placement/write refusals and a missing whole-map row decide all new refusal sites. Co-reads and unrelated source semantics remain unchanged; the emulator's printed revision is a configure-time stamp, not a current-tree reading.

  * Seventeen findings.
    * **The fourth window already existed four times over, and reading M3.1 removed the premise.** The item names a *RoT window* beside the boot ROM, the serial port and the block device, and M3.1 declared four of them, the OTP fuse bank, the entropy root, the counter file and the watchdog, in all three shipped files one milestone earlier.
    * **The plan obliges the three devices to exist and the register obliges their placement, two different authorities.** Grepping the register for `serial port`, `console`, `block device` or `blkdev` returns nothing, and each of its ten `serial` hits is a serializer, a serialization point, a serial dependence, a serial-bound challenge or a device serial number, not a port; `boot ROM` returns three, R-09-003, R-09-036 and R-16-008c's acceptance, each the RoT's on-die metal-mask ROM on the RoT's island, reached by no requester on the fabric and a different ROM from this one.
    * **Two apertures every composition declares had no devicetree node at all.** The interrupt file and the revocation sidecar were each held in IO memory by the validator and each absent from the attested tree, inside the emitter whose own comment says R-15-002b, not R-09-007, is what puts a device window there and that *each node below therefore carries its window under R-15-002b*.
    * **The model called two figures attested-devicetree constants and neither had ever been in that tree.**
    * **Nothing held two declared apertures apart, because of the shape of `check_mem_layout`.** That function reads one window at a time against the regions, so two apertures declared at one base are both inside the same IO memory region and both pass it; a composition could put the interrupt file on top of the CLINT and validate.
    * **The boot ROM had no extent and the attested tree began at the region's base.** The ROM region's comment has said since M0.8a that it holds the boot ROM and the tree written at `memory.dtb_address`, which was the region's own base, while the ROM had no base and no size anywhere in the repository.
    * **A composition-time bound and a write-time bound over one region are different facts, and only the second knows a size.** M0.8a recorded that the emulator's bound sits on the `--device-tree-blob` path while `--validate-config` exits before reaching it; met again here from the other side, the composition knows where the tree starts and never how far it runs, so the boot-ROM pairing is refused at the address in the validator and at the extent where the blob is written.
    * **Three subcommands the command table declares answerable on either lane were refused on the host.** `vos/cli/__init__.py` put `config-keys`, `validate-config` and `asm` in the model command's `host_ok` set, and `vos/cli/model.py`'s `main` loaded the build environment before it dispatched, which exits on `win32` by design.
    * **The plan's own cell for this work stated a composition four apertures out of date.** R1c's bullet said the frozen profile's composition declares `clint`, `imsic`, revocation and memory-sequencer windows and no UART at all, which M3.1 falsified by adding four RoT windows and this item by adding three more.
    * **The silence this item priced its decision against is narrower than five sites said, because of the enclosing region's PMA.** `pmaCheck` decides an access before `checked_mem_read` and `checked_mem_write` reach the RAM fall-through (sys/mem.sail), so what falls through is only what the region already permits.
    * **The boot ROM's extent is declared inside a region that refuses an instruction fetch**, the one access an SoC boot ROM exists for.
    * **An enumeration was presented as a grep result and was not that grep's result.**
    * **The repair for F-205 replaced a stale enumeration with a hand-maintained count, the defect F-205 names.**
    * **The whole-map check is a list somebody maintains, and two artifacts said it was built.** `declared_apertures` is written out one row per window, and a window the composition gains joins only when a row is written.
    * **The obligation the disjointness refusal fail-stops on is filed nowhere.** R-15-002b places every aperture inside the 36-bit space with none at a wide power-of-two offset and makes the placement a stated constraint on the attested devicetree; it does not say two apertures may not share a byte, and no other entry does.
    * **A composition comment narrated its own revision.**
    * **The evidence sweep's model revision is a stamp taken at cmake configure, not a reading of the tree it prints from.**

  * Landed: Tier B under **K-94**.

<a id="r1c-ii-a-qualify-standalone-rtl-block-image-persistence"></a>

#### R1c-ii-a · Qualify standalone RTL block-image persistence

**Archived estimate** · RTL · 1.5 h retained estimate, actual n/a · agent-parallel

The [block-image adapter](../../tools/cheri-equiv/vos_block_image.h) binds the authored RTL block wrapper to `blkdev::image`. The adapter services the wrapper's final-step request before clocking the completion and uses the same image lock, geometry and synchronous persistence as the backend owner. The RTL maintains its own protocol transitions. [Host-image contract](../hardware/platform-device-contracts.md#host-image-implementation)

At `24748c1a`, `run.py rtl block-image-check` passed on pinned Verilator 5.054. The bench checks actual write and flush synchronization before DONE, raw reopen and neighbor preservation, invalid geometry and concurrent-open refusals, misplaced and failed reads, write and reset tears, and sticky host I/O failure. An injected sync failure on reset prevents the edge. The existing direct device bench passed 259 assertions using checked-in constants. Q49c's RTL wrapper lint passed. R1c-ii-b owns the integrated UART and block backends, core and tag wiring, whole-SoC elaboration and integrated comparison. [Focused bench](../../tools/cheri-equiv/vos_block_image_test.cpp)

Calibration. The previous R1c-ii range of 6–12 h assigns 1–2 h to the standalone wrapper and persistence boundary and 5–10 h to integration. This retains the estimate for the standalone scope because the earlier wrapper authoring interval is unavailable.

Landed: Tier A.

<a id="r1c-ii-c-exercise-routed-uart-and-block-transactions-at-the-device-boundary"></a>

#### R1c-ii-c · Exercise routed UART and block transactions at the device boundary

**Archived estimate** · RTL · 0.3 h actual · agent-parallel

On 2026-12-12 at `17582bd71`, `rtl device-port-check` on pinned Verilator 5.054 exercised the [mapped device port](../hardware/platform-device-contracts.md#mapped-device-port). The bench distinguished route selection, slave strobes and effects. It checked UART backpressure and response IDs, refused unauthorized, malformed and high-address requests, and observed block writes through flush, reopen and read. Reset during the last write step preserved the expected torn bytes and the raw neighbour. The standalone device and image checks and all three focused host cases passed.

The bench supplied decoded requests and authority. R1c-ii-b retains AXI assembly, actual core permission checks, tag and revocation wiring, Sail alignment and whole-SoC acceptance. The prior 5–10 h assigns 1–2 h to the mapped device port and 4–8 h to integration.

Landed: Tier A.

<a id="r1c-ii-d-exercise-mapped-revocation-and-capability-load-filtering"></a>

#### R1c-ii-d · Exercise mapped revocation and capability load filtering

**Archived estimate** · RTL · 0.19 h actual · agent-parallel

On 2026-12-13 at `4920e08c2`, the [mapped revocation port](../hardware/platform-device-contracts.md#mapped-revocation-and-load-filter) passed `rtl device-port-check` with Verilator 5.054. The bench exercised all 64 words and 4,096 granules. Each publication distinguished the live input before the clock edge from the revoked result after it. The filter preserved payloads, used the capability base even for interior cursors and respected both interval edges. Malformed and unauthorized requests refused. Reset, stalled responses and the existing UART and block cases passed. All eight focused map and simulation binding controls passed.

The bench supplies normalized requests and memory results. R1c-ii-b and R1b retain core transport, authority, forwarding, tag wiring, integrated reset, ECC and the committed load observation. The original 4–8 h assigns 1–2 h to the mapped port and 3–6 h to SoC integration.

Landed: Tier A.

<a id="r1c-ii-e-exercise-ordered-scalar-bus-transactions-across-sram-and-mapped-devices"></a>

#### R1c-ii-e · Exercise ordered scalar bus transactions across SRAM and mapped devices

**Archived estimate** · RTL · 0.29 h actual · agent-parallel

On 2026-12-21 at `4918dfa83`, the [ordered scalar bus](../hardware/platform-device-contracts.md#ordered-scalar-bus) passed `rtl scalar-bus-check`, `rtl scalar-shim-check` and `rtl device-port-check` with Verilator 5.054. The tests exercised stored and forwarded tags across revocation, ordering, boundary and burst refusals, backpressure, DTB reads and block-image persistence through interrupted writes. The four focused device-port controls passed at `70d094cf2`.

The imported shim grants writes before the device effect. It does not expose ordinary AXI errors to the client. The bench observes response codes separately and supplies access decisions, slots and the DTB word. The prior 3–6 h assigns 1–2 h to the single-beat path and its controls. R1c-ii-b retains 2–4 h for real core and fabric attachment, including error delivery, completion, modeled sequencing, Sail alignment and integrated comparison.

Landed: Tier A.

<a id="r1c-ii-f-check-composed-io-and-the-full-device-tree-on-sail-and-rtl"></a>

#### R1c-ii-f · Check composed IO and the full device tree on Sail and RTL

**Archived estimate** · RTL · 0.37 h actual · agent-parallel

On 2026-12-27 the [Sail route and polled UART](../hardware/platform-device-contracts.md#unclaimed-io-and-the-attested-device-tree)
at `7a2ab4e41` passed strict typechecking, bundle generation and three
compiled properties for IO, ROM and queue edges. The focused register and
HoldFast interface controls passed. At `2b0a6f417`, `rtl soc-io-compare`
checked 6,584 DTB bytes and 9,800 padding bytes in 2,048 untagged words.
Sail rejected the changed blob, delivered the expected faults and emitted
the expected UART byte. Verilator 5.054 passed both phases of
`rtl soc-top-check` and each of four compiled mutants failed at the intended
missing-word or data assertion.
[Composed tree comparison](retained-evidence/r1c-io-20261227/manifest.json), SHA256 `ca609d12bf888fa469ea801521dff80b31f2469e5d61b0354a4f13c156beceb0`.

Of R1c-ii-b's 2–4 h, 0.5–1 h covered the IO routing and device tree
comparison. The split has no separate prior estimate for calibration.
The remaining 1.5–3 h retains real core and fabric authority,
sequencing, whole-system elaboration and integrated boot under F-229f.
The UART receive offers in this check come from the harness.

Landed: Tier A.

<a id="r1c-ii-g-hold-pending-scalar-writes-through-a-core-reset-after-a-stop"></a>

#### R1c-ii-g · Hold pending scalar writes through a core reset after a stop

**Archived estimate** · RTL · 0.06 h actual · agent-parallel

On 2026-12-30 at `c9902cdb0`, [the scalar top](../hardware/platform-device-contracts.md#holding-the-scalar-write-queue-after-a-stop)
kept a tagged store queued when stop coincided with a grant and for
32 further grants after withdrawal. Shared reset discarded the store.
Reads returned zero data and a clear tag. Both SoC host cases and
both simulation phases passed. All six compiled mutants failed at
their expected assertions, including removal of the immediate inhibit
and removal of the latch. The [live timeout case](#r1b-xv-check-ordinary-and-temporal-fences-through-scalar-retirement)
resumed grants and held the store through a core-only reset.

No separate prior estimate. R1c-ii-b retains watchdog delivery, other
outstanding traffic, platform sequencing and whole-system elaboration.

Landed: Tier A.

<a id="r1c-ii-h-contain-outstanding-scalar-bus-and-device-effects-after-a-stop"></a>

#### R1c-ii-h · Contain outstanding scalar bus and device effects after a stop

**Archived estimate** · RTL · 0.13 h actual · agent-parallel

On 2026-12-30 at `b056865c4`, [the scalar stop latch](../hardware/platform-device-contracts.md#containing-scalar-bus-and-device-effects)
held outstanding bus and device work through a core-only reset. The
scalar bus and AXI shim simulations and both host controls passed.
The SoC bench detected all 11 compiled mutations. The independent
time counter continued. The platform still owes system reset sequencing
and installed device authority. No separate prior estimate.

Landed: Tier A.

<a id="r1c-ii-i-deliver-the-scalar-stop-to-the-root-of-trust-watchdog"></a>

#### R1c-ii-i · Deliver the scalar stop to the root-of-trust watchdog

**Archived estimate** · RTL · 0.15 h actual · agent-parallel

On 2026-12-30 at `5a4a8a264`, [the slow-clock receiver](../hardware/platform-device-contracts.md#scalar-stop-delivery-to-the-root-of-trust)
latched a watchdog reset request on the live scalar stop. The focused
Verilator 5.054 comparison with Sail covered two nested faults, a late
store failure, a fence timeout and 64 phases each of timer replies
and scheduled revocation. The extended SoC bench detected all 15
compiled mutations. [Scalar watchdog comparison](retained-evidence/r1c-watchdog-20261230/manifest.json), SHA256 `8f236ea2537a6e433f7ab3adbf8120d51ff0e7fb721eb94237ee3650cdeec3d5`.

The bench drove root-of-trust inputs with test bounds. Installed MMIO
and authority, physical clock crossing, reset and recovery remain open.
Existing CSR latch and cache adapter warnings preclude a clean lint
claim. No separate prior estimate.

Landed: Tier A.

<a id="r1c-ii-j-check-management-access-to-the-watchdog-registers"></a>

#### R1c-ii-j · Check management access to the watchdog registers

**Archived estimate** · RTL · 0.17 h actual · agent-parallel

On 2026-12-31 at `f5fa9307c`, Verilator 5.054 checked the
[watchdog register port](../hardware/platform-device-contracts.md#watchdog-register-port)
across all 16-bit source IDs and every byte offset in the aperture. Only
the management hart with a grant could issue a command. A stalled reply
held its value while the counter advanced. The bench detected all 19
compiled changes. After a late store fault on the live core, the stop took
priority over rearming and the bite remained readable after core reset.
[Scalar stop evidence](retained-evidence/r1c-watchdog-mmio-20261231/manifest.json), SHA256 `a3f9e1632f272a5b640c928b0cd254d3c075b717edfbe3fbf7900ec1fb12ef75`.

The fixture supplied the source identity, grant, clock and entropy result.
R1c-ii-b retains the installed path and reset qualification. The staged
core still reports width and CSR latch warnings. No separate prior estimate.

Landed: Tier A.

<a id="r1b-vi-check-scheduled-store-retirement-and-live-platform-devices"></a>

#### R1b-vi · Check scheduled store retirement and live platform devices

**Archived estimate** · RTL · 0.34 h actual · agent-parallel

On 2026-12-28 at `d7cec5f28` and `6e7a7d0a2`, Verilator 5.054 and
the shared focused Sail model matched 204 revocation records at each
of 64 SRAM service phases. The bench detected early retirement. A denied
write stayed pending without mutation for 32 cycles. The
[live device comparison](../hardware/core-port-contract.md#scheduled-stores-and-platform-devices)
matched 22,907 records and 4,125 loads across the complete device tree,
UART and block transactions. Independent checks observed one transmitted
byte and four backend commits. The memory, trap and tag controls,
`rtl widthcheck`, `rtl flatcheck` and focused elaboration, width and
execution tests passed.
[Scalar execution evidence](retained-evidence/r1b-ordered-20261228/manifest.json), SHA256 `1197d343a17e3f1d497e06c3661be64f6550162cc5d76fa2f8aa39d849896e7a`.

Of R1b-iii's 18–36 h, 4–8 h covered mapped retirement and scheduled
SRAM and forwarding comparisons. Of R1c-ii-b's 1.5–3 h, 0.5–1 h
covered the live device attachment and checks. The joint run has no
separate prior estimate for calibration. R1b-iii retains 14–28 h for
encoded fetch, remaining operations, fault delivery, production grants,
timing and netlist checks. R1c-ii-b retains 1–2 h for the production
fabric, reset sequencing and installed boot. The run used canonical
fetch, an always-ready transmitter and an in-memory backend.

Landed: Tier A.

<a id="r1b-vii-deliver-precise-data-access-faults-at-scalar-retirement"></a>

#### R1b-vii · Deliver precise data access faults at scalar retirement

**Archived estimate** · RTL · 0.30 h actual · agent-parallel

On 2026-12-28 at `d650465ec`, [data access faults](../hardware/core-port-contract.md#data-access-faults)
matched Sail for five faults and returns over 221 records and 108
retirements. The denied bitmap store trapped without mutation. Verilator
5.054 passed 299 adapter checks. The live comparison covered all 64
service phases, devices, synchronous traps and tag controls. It detected
premature retirement. Eight focused execution cases passed.
[Live scalar data fault comparison](retained-evidence/r1b-faults-20261228/manifest.json), SHA256 `11b22645e68dc5bb8470ed20577a675905045b15d4fb91de9a82c02c0be7267b`.

Of R1b-iii's 14–28 h, 2–4 h covered load and unbuffered store faults.
The remaining 12–24 h retains production grants, late buffered-store
failure containment, remaining operations, interrupts and CSRs, encoded
fetch and structural and prediction audits. Late failures stop the adapter
until reset. R1c-ii-b receives no second reduction. This split has no
separate prior estimate for calibration.

Landed: Tier A.

<a id="r1b-viii-check-machine-trap-capabilities-across-authority-changes"></a>

#### R1b-viii · Check machine trap capabilities across authority changes

**Archived estimate** · RTL · 0.31 h actual · agent-parallel

On 2026-12-28 at `cac38f4c2`, [machine trap capability execution](../hardware/core-port-contract.md#machine-trap-capabilities)
matched Verilator 5.054 and focused Sail across 149 retirements and
314 records including six access faults and returns. Changing authority
on an indirect jump to the sequential address now forces a refetch.
The staged core removes debug root grants and closes F-417. Eight tag
controls and the forced prediction-history defect were detected.
Scalar checking passed 197,181 cases. The focused width and execution
modules passed 13 and 9 cases respectively.
[Scalar trap capability and authority comparison](retained-evidence/r1b-authority-20261228/manifest.json), SHA256 `865b4d26d6f6ef5486f13510148b9e629aabf6979b6acdb2e96f8479bcc50bce`.

Of R1b-iii's prior 12–24 h, 2–4 h covered trap capability access,
refetch and staged root curation. This split had no separate prior
estimate. The remaining 10–20 h includes other instructions and CSRs,
interrupts, nested traps, late store errors, production grants, encoded
fetch and the structural and prediction audits. Hosted acceptance is pending.

Landed: Tier A.

<a id="r1b-ix-stop-the-scalar-core-on-late-store-errors-and-nested-faults"></a>

#### R1b-ix · Stop the scalar core on late store errors and nested faults

**Archived estimate** · RTL · 0.18 h actual · agent-parallel

On 2026-12-29 at `087a6985d`, the [scalar fault guard](../hardware/core-port-contract.md#scalar-fail-stop)
stopped retirement on a failed reply to a retired tagged SRAM store.
The bench checked that the FIFO, data and tag stayed unchanged. Two
nested synchronous faults preserved the first saved trap state.
The stopped core suppressed visible writes through a service period
and reset released it. Thirteen width and 34 elaboration controls
passed. The combined R1b-x comparison repeated the stop controls.

Of the prior 10–20 h for R1b-iii, 2–4 h covered this work.
No separate prior estimate. Watchdog delivery, die-wide containment
and recovery stay open. Hosted acceptance is pending.

Landed: Tier A.

<a id="r1b-x-deliver-pending-timer-events-after-scalar-trap-return"></a>

#### R1b-x · Deliver pending timer events after scalar trap return

**Archived estimate** · RTL · 0.21 h actual · agent-parallel

On 2026-12-29 at `e1c901c7f`, the [boundary timer comparison](../hardware/core-port-contract.md#scalar-boundary-timer)
matched Verilator 5.054 with 313 Sail records across 147 retirements.
A pending event survived comparator reprogramming and a write to
`mip` inside each handler. Delivery followed `mret` for both settings
of `MIE` and both attempted `mie` values. The bus and shim checks
covered 32-bit halves, 64-bit accesses, denial and backpressure.
The combined run also matched 22,907 device records and all 64
revocation phases. Focused lint, 380 flat-port checks and eleven
host execution cases passed. The retained record landed at `16bce95a9`.
[Scalar fail-stop and deferred timer comparison](retained-evidence/r1b-timer-20261229/manifest.json), SHA256 `8cad3d495023d9fc3d919f9fa2ab00892799664c1eb5f2c21a84cf0cfcbf199a`.

This work accounted for a further 2–4 h of R1b-iii with no separate
prior estimate. Its remaining 6–12 h includes platform time, ordinary
interrupt arrival and latency, other instructions and CSRs, production
grants, encoded fetch and audits. Hosted acceptance is pending.

Landed: Tier A.

<a id="r1b-xi-serve-the-scalar-time-counter-on-the-ordered-bus"></a>

#### R1b-xi · Serve the scalar time counter on the ordered bus

**Archived estimate** · RTL · 0.27 h actual · agent-parallel

On 2026-12-29 at `646bce4cb`, `rtl scalar-shim-check` passed on Verilator
5.054 with CVA6 `0c7b3adf3` and Mocha `059035e27`. The
[ordered timer](../hardware/core-port-contract.md#scalar-boundary-timer)
served both halves and the full counter. The bench checked carry, stalled
responses, access denial, prior SRAM service, exact expiry and single
pulses across counter rewrites. The local clock and AXI bench leave
platform time, kernel accesses, ordinary delivery, wakeup, latency and
the other scalar joins open. The register and bench work accounts for
0.5–1 h of R1b-iii's prior 6–12 h, leaving 5.5–11 h. No separate prior
estimate.

Landed: Tier A.

<a id="r1b-xii-deliver-scalar-timer-events-during-ordinary-execution-and-wait"></a>

#### R1b-xii · Deliver scalar timer events during ordinary execution and wait

**Archived estimate** · RTL · 0.30 h actual · agent-parallel

On 2026-12-29 at `7575fdf1f`, Verilator 5.054 and Sail matched
172 [ordinary and wait records](../hardware/core-port-contract.md#timer-entry-from-ordinary-execution-and-wait)
over 81 retirements. Timer expiry stopped the next instruction before
issue. The handler resumed it exactly once. Both MIE settings passed
the four comparisons of expiry, trap and first handler retirement. The
deferred timer and nested trap controls also passed. The ordered bus
shim and all twelve replay tests passed. The memory and device run
covered all service phases before the final handler check was tightened.
[Retained wakeup report](retained-evidence/r1b-wakeup-20261229/manifest.json), SHA256 `7b6f8c3d92081a9a5d59057638cba60dfb2e8b7bbbf97f84e91397ffcab269a5`.

Of R1b-iii's 5.5–11 h, 0.7–1.4 h covered this timer delivery and wait
path. No independent estimate. Platform clocking, other wakeups and
latency across outstanding operations, service phases and installed
executive activity remain open.

Landed: Tier A.

<a id="r1b-xiii-compare-scalar-machine-csr-effects-and-trap-priority-with-sail"></a>

#### R1b-xiii · Compare scalar machine CSR effects and trap priority with Sail

**Archived estimate** · RTL · 0.20 h actual · agent-parallel

On 2026-12-29 at `4f8088c86`, Verilator and Sail matched all 1,515
[machine CSR records](../hardware/core-port-contract.md#machine-csr-retirement)
across 603 retirements and 42 traps. The programs exercised six CSR
forms, zero source and destination fields, all VS states and the five
identity registers on hart zero. Writing a read-only identity register
without system-register permission now takes the illegal-instruction
trap first. The 13 width and 13 execution cases passed.
[Live scalar machine CSR comparison](retained-evidence/r1b-csr-20261229/manifest.json), SHA256 `9eea0ef540e9e0e20cf5584733bc2ea9b7048f20655c7ef23a808fb6d8816ba9`.

Vector execution, other harts, platform state and the full integrated
comparison remain open. No separate prior estimate.

Landed: Tier A.

<a id="r1b-xiv-execute-conditional-capability-moves-and-masked-register-clears"></a>

#### R1b-xiv · Execute conditional capability moves and masked register clears

**Archived estimate** · RTL · 0.24 h actual · agent-parallel

On 2026-12-29 at `fface7136`, the
[staged pipeline](../hardware/core-port-contract.md#conditional-moves-and-masked-clear)
matched 207 selection and 837 register stress records across 520
retirements with Verilator 5.054 and Sail. The comparison exercised
immediate consumers, aliasing, suppressed writes, skipped instructions
and every single-bit mask in both halves. The decoder, register and
control checks passed 328,284 cases. The width and execution suites
passed 27 cases and the register probe passed ten.
The joined comparison at `950d2c44b` repeated both CSR and register campaigns against the
updated assembler in a single elaboration. All trap, timer, tag and
capability controls passed.
[Joined scalar and storage comparisons](retained-evidence/fh-joined-20261229/manifest.json), SHA256 `5d8870fa49b76c012f9a0b30ef6b955056a2b97419ef33d7b9ec6245d54d407c`.
[Live scalar conditional move and masked clear comparison](retained-evidence/r1b-select-20261229/manifest.json), SHA256 `40a813e7dc38467d386fd72ca26f57b2e6c1b97f4bf9f5b2c4f39ae1d5b6c3e5`.

The register operations and their live comparison account for 0.2–0.4 h
of R1b-iii’s prior 4.8–9.6 h. The machine CSR bank and fault ordering
account for another 0.2–0.4 h. The remaining 4.4–8.8 h cover other
operations, platform state, memory, prediction and the integrated
checks. No separate prior estimate.

Landed: Tier A.

<a id="r1b-xv-check-ordinary-and-temporal-fences-through-scalar-retirement"></a>

#### R1b-xv · Check ordinary and temporal fences through scalar retirement

**Archived estimate** · RTL · 0.26 h actual · agent-parallel

On 2026-12-30 at `c9902cdb0`, the [scalar fence comparison](../hardware/core-port-contract.md#scalar-fence-retirement)
matched 158 Sail records and seven drains on the full memory-model
program, plus 70 records and three drains on the tagged store program.
Both ran with immediate service and grants delayed to ages eight and
30. The temporal fence retired on cycle 32 or stopped without retirement
when service was withheld. The bench caught early retirement and a
bypassed FIFO. One Verilator elaboration also passed the device, trap,
timer, capability, mapped store and 64-phase revocation comparisons.
[Scalar fence retirement and queue containment](retained-evidence/r1b-fences-20261230/manifest.json), SHA256 `0de5eb298fdd47ef7c84cd134a350b12f1aa8e9928c62fdae8c80400720e2140`.

Scalar checks passed 361,052 cases. Flat checks passed 380 cases and
found no imported cache arrays. The 13 width cases and 16 execution
cases passed, including the retained replay at `241ca7f17`. The
offline focused Sail simulator build passed and also served the
[installed grant replay](#m71d-ii-p-observe-installed-grants-and-revocation-through-restart).
No separate prior estimate. Of R1b-iii's former 4.4–8.8 h, these
operations and their live comparison account for 0.2–0.4 h.
The remaining 4.2–8.4 h include production timing, encoded fetch,
platform operations and integrated checks. R2 retains formal refinement.

Landed: Tier A.

<a id="r1b-xvi-check-timer-delivery-across-stalled-access-faults"></a>

#### R1b-xvi · Check timer delivery across stalled access faults

**Archived estimate** · RTL · 0.24 h actual · agent-parallel

On 2026-12-31 at `4e15fff58`, the [scalar comparison](../hardware/core-port-contract.md#timer-expiry-during-a-faulting-data-access)
matched Sail across 640 UART and unmapped access faults with both
values of `mstatus.MIE` and reply delays of zero through 63 clocks.
The synchronous fault took priority. The timer interrupted on return
before the successor executed. Verilator 5.054 measured at most 65
clocks from expiry to fault entry, 173 to timer entry and 190 to the
first timer handler retirement. The monitor caught loss of the pending bit.
[Scalar fault and timer comparison](retained-evidence/r1b-timer-faults-20261231/manifest.json), SHA256 `177f5c76d1ba009e2db54f6c7b668e0ee25dbfc956bd0996655e3277b8539927`.

At `340fff3d0` all 19 [execution cases](../../tools/tests/test_rtl_execution.py#_timer_fault_replay)
passed, including replay of both trap paths. Fourteen host retention
cases passed and one guest case was skipped. The measured delays apply
to the scalar fixture. R1b-iii and R2d retain integrated execution and
production timing. No separate prior estimate.

Landed: Tier A.

<a id="r3a-rehearse-verified-image-loading-and-reset-release"></a>

#### R3a · Rehearse verified image loading and reset release

**Archived estimate** · RTL · 0.13 h actual · agent-parallel

On 2026-12-12 at `8d170b747`, the [loader rehearsal](../hardware/fpga-bring-up.md#scalar-loader-rehearsal) passed all 20 focused cases. The loader checked every physical load, permission, tag state and reset entry against the composed fixture. Substitution, truncation and interrupted transfer prevented release. The tests covered clean reload, reset between verification and release, and write lockout after release.

A synthetic retirement frame at the loaded entry, trap and exit sites reproduced the reviewed console and event digests. R3 still needs the physical testbench port, actual RTL execution and publication. M9 owns board transport. The previous 10–20 h assigns 1–3 h to the rehearsal and 9–17 h to R3.

Landed: Tier A.

<a id="r3b-load-and-boot-the-composed-fixture-on-the-live-scalar-core"></a>

#### R3b · Load and boot the composed fixture on the live scalar core

**Archived estimate** · RTL · 0.2 h actual · agent-parallel

On 2026-12-31 at `cae13ae81`, the [live scalar loader](../hardware/fpga-bring-up.md#live-scalar-loader)
verified 224 bytes and refused four changed loads or release conditions
before fetch. The fixture executed 51 steps on the staged scalar core.
Sail and Verilator 5.054 agreed on 106 records, ten events, the console
output and HTIF 0. The ECALL probe had reported the trap value in place
of the instruction. Sampling the accepted decode fixed the observation.
Retained replay detected a zero instruction at that site. All 22 focused
RTL boot cases passed.

[Live fixture and client comparison](retained-evidence/r3-scalar-loader-20261231/manifest.json), SHA256 `fead7c7939f91a6fbd9f8058daae7244ae3db4e7beffdf29fb4b5e66bdcefd20`.

The previous 9–17 h allocates 1–3 h to the loader and fixture. R3 retains
the accepted M7 image, complete platform and artifact publication.

Landed: Tier A.

<a id="r4-second-class-macro-architecture-specification"></a>

### R4 · Second-class macro architecture specification

**Archived estimate** · RTL · 1.3 h actual · agent-parallel

[The macro architecture view](../hardware/second-class-macro-architecture.md) states second-class organization, interfaces, maintenance, measurands, refusals and sourced device readings. It supplies shape only: density, latency, retention, geometry and other values remain pending. The bank-within-deck choice is declared with grounds and forfeited cross-deck amortization, not made normative by this derived view.

At `28e1897`, document references, type checks and focused tool evidence pass. K-24's derived-view counts remain outstanding for integrator repair; the baseline selftest refuses and supplies no accepted mutation figure. K-14/K-48 hold bearing citations, not architectural meaning. No WSL/device measurement is supplied; R5 retains physical qualification and inaccessible-source rereads. Recorded 0.6 h summed agent-session actual has an unrecorded earlier start.

  * Six findings.
    * **No register entry states what a macro architecture specification must contain, so the document is written against a measurement obligation and one sentence of the specification.**
    * **Five of the ten pages the alternatives entry cites did not serve an unauthenticated read, and the entry's own readings carry no date at the sentence.**
    * **The one shape decision the properties leave open has no owner in the register.**
    * **The eighth view moves a count two documents state, and the drift is left for the one `--fix`.**
    * **The first draft carried four claims its sources do not establish.**
    * **Two sequencing sites still place this item after the co-simulation gate.**

  * Landed: Tier A. The artifact carries claims the register does not own, an architecture's shape, and no rule holds a macro architecture's facts, none being derivable, so Tier B's fourth condition cannot be met; K-14 and K-48 hold the view's citations and not its content.

## Post-M10 hardening

<a id="post-m10-publish-opening-hardening-obligations"></a>

### Post-M10 · Publish opening hardening obligations

**Archived estimate** · M8–M10 · 0.4 h actual · agent-parallel

[The opening plan](../assurance/hardening-opening-obligations.md) instantiates all five fallback positions per core/block, distinguishing scalar adaptation, imported cores, authored devices and unqualified blocks. It states proof/reduction interfaces and premises, and separates FPGA rehearsal from first-silicon fault/leakage characterization. No finite differential or capability-format check is promoted to functional equivalence, physical bound or hardening theorem.

F-385, F-386, F-387 and F-388 retain instrumentation, countermeasure, equivalence and laboratory commissioning acts and costs. Lean supplies a conditional arithmetic input, not a probability/composition foundation. Independent review accepts the four outputs and per-block fallback coverage at authored `381c44e2b4fd4c05e54092f9bc6b5e4759ca83d7`; implementation prerequisites stay open.

Accounting: 0.4 h agent-parallel actual includes recovered authoring and bounded recovery/review; compatibility work receives no duplicate actual, shared landing notes are charged at Q12 and unattended gate waiting is excluded.

Landed: Tier A. The read accepts an opening plan with explicit implementation and commissioning prerequisites.

## Build-loop instruments

### Initial check/emit/FAST tooling

**Archived estimate** · Instrument · 0.9 h actual

**Original landing tier** · unrecorded

  * The initial tools provided checking, emission and the FAST build loop. The original landing recorded no validation evidence.

<a id="i0-standardize-the-tools-on-one-language"></a>

### I0 · Standardize the tools on one language

**Archived estimate** · Instrument · 6 h actual

**Original landing tier** · unrecorded

  * Consolidated tools in Python on one interpreter, with shared parses in one package.

<a id="i1-move-sources-to-wsl-ext4-and-uncap-local-parallelism"></a>

### I1 · Move sources to WSL ext4 and uncap local parallelism

**Archived disposition** · struck

**Original landing tier** · unrecorded

  * Struck the WSL ext4 migration. Measurements favored the current layout, and two machine-setting clauses were outside repository control. S9 provisions the existing layout. A dedicated host can apply its own settings per run. [Filesystem measurements](../../tools/README.md#where-a-file-lives-and-which-lane-touches-it)

<a id="i2-use-one-shared-content-keyed-smt-memo-cache"></a>

### I2 · Use one shared content-keyed SMT memo cache

**Archived estimate** · Instrument · 0.9 h actual

**Original landing tier** · unrecorded

  * Declined a shared SMT memo file because Sail rewrites it without locking or atomic publication. Corruption was reproduced deterministically. I7 supplies copy-on-create seeding and private lane caches; no cache crosses a solver or distribution boundary.

  * Finding, closed by I7 rather than by this item: the shared cache I2 proposed already existed for the typecheck loop, `/root/build/verifiedos-typecheck-smt-cache` being one file every checkout wrote, live across four concurrent lanes. It is per lane now.

<a id="i3-benchmark-a-current-z3-binary-on-a-cold-emission"></a>

### I3 · Benchmark a current z3 binary on a cold emission

**Archived estimate** · Instrument · 0.8 h actual

**Original landing tier** · unrecorded

  * Retained pinned z3 5.1.0: cold emission averaged about 214.6 s against distribution z3 4.13.3's 280.5 s, with byte-identical generated output. All four cold runs and three warm anchors succeeded, without crossing solver cache boundaries.

<a id="i4-add-shared-ccache-then-emit-only-when-generated-output-changes"></a>

### I4 · Add shared ccache, then emit only when generated output changes

**Archived estimate** · Instrument · 1.1 h actual

**Original landing tier** · unrecorded

  * Enabled ccache when available, without sloppiness. Declined the additional emit-only-on-change alteration: byte-identical regeneration already reduced follow-on compilation/linking to 4.5 s. Cache sharing across build trees did not produce hits because their command paths differ.

  * **Finding: the shared `CCACHE_DIR` does not reach across build trees, and the claim that it did was wrong.** ccache hashes the command line along with the source, so the fast tree, differing by `-g`, and a second worktree, differing by every `-I`, share no entry with it: a lane's first 367-unit build against a cache holding 939 entries took 367 misses and no hits. [tools/vos/env.py](../../tools/vos/env.py) now records what the cache does and does not reach.

<a id="i5-benchmark-generated-tu-flags-clang-versus-gcc-and-mold"></a>

### I5 · Benchmark generated-TU flags, clang versus gcc, and mold

**Archived estimate** · Instrument · 0.9 h actual

**Original landing tier** · unrecorded

  * At the same canonical flags, clang compiled the generated unit in 38.7 s against gcc's 81.8 s; I10 owns adoption. Kept canonical debug flags and declined mold's roughly half-second saving. All eighteen compiles and nine links succeeded.

<a id="i6-benchmark-the-same-sail-0202-binary-built-with-flambda"></a>

### I6 · Benchmark the same Sail 0.20.2 binary built with flambda

**Archived estimate** · Instrument · 0.7 h actual

**Original landing tier** · unrecorded

  * Declined a second flambda Sail switch: median emission improved from 34.4 s to 33.8 s, with byte-identical output, insufficient to justify maintaining another switch. The trial switch was retired.

<a id="i7-run-canonical-builds-in-the-background-and-standardize-worktree-lanes"></a>

### I7 · Run canonical builds in the background and standardize worktree lanes

**Archived estimate** · Instrument · 1.4 h actual

**Original landing tier** · unrecorded

  * Added background canonical builds, checkout-derived private lanes and build leases. A new lane built successfully; a competing build refused the live lease, and `wait` returned the completed build's verdict.

  * Finding, reported rather than closed: the sibling lanes had already worked the collision around by hand with a second build tree named for one worktree. That workaround is per-agent and undeclared, and reaches neither the log nor the typecheck cache, which every lane still shared as one file; the derivation reaches all three.

  * **Finding, closed here: two ways of standing a lane up reached no seeder, and the second was made by the fix above.** `emit` configures a tree that does not exist yet, and it is the loop the memo cache is worth most to, being the emission [I3](#build-loop-instruments) prices cold at ~3.6 min against ~36 s warm; a lane opened with `emit` rather than `build` paid that. Both seed through one `_seed_cache_file` now, which keeps a target that already exists and copies nothing when the donor is the target, so the primary worktree is not a special case for any caller.

<a id="i8-optionally-move-quick-checks-to-push-ci-and-canonical-tests-to-nightly-ci"></a>

### I8 · Optionally move quick checks to push CI and canonical tests to nightly CI

**Archived estimate** · Instrument · 1 h actual

**Original landing tier** · unrecorded

  * Declined moving the then-local edit checks to push/nightly CI on the recorded cost comparison. This historical decision describes those landing inputs; current hosted validation follows the repository's current rules.

  * **Finding: this tree carried CI workflow files, their being inert was what kept them green, and S3 has since answered it by deleting them.** Two of `ci.yml`'s own lines showed why that was load-bearing: its ninja line named `generated_smt_rv32d`, a target that does not exist since the prover-backend loop reduced to the RV64 arm, and its cmake line passed `-DFIRST_PARTY_TESTS`, an option no `CMakeLists.txt` declares since M0.18.

<a id="i9-hold-the-co-stated-facts-and-derive-the-reading-view"></a>

### I9 · Hold the co-stated facts and derive the reading view

**Archived estimate** · Instrument · 4.1 h actual

**Original landing tier** · unrecorded

  * Added owner-derived counts and checks for co-stated facts, and generated the register reading view. Checker mutations, repairs, co-reads and tool tests passed.

<a id="i10-flip-the-model-builds-compiler-to-clang"></a>

### I10 · Flip the model build's compiler to clang

**Archived estimate** · Instrument · 0.5 h actual

**Original landing tier** · unrecorded

  * Adopted clang for model builds when available, with the default compiler as fallback. The new build and all twenty-four differential members passed with unchanged trace digests.

<a id="i11-hold-the-upstream-pins-against-the-gitlinks-that-own-them"></a>

### I11 · Hold the upstream pins against the gitlinks that own them

**Archived estimate** · Instrument · 2.4 h actual

**Original landing tier** · unrecorded

  * Added **K-81** to bind licence-record pins and restated sites to the Git index in both directions, including unpopulated gitlinks. Parser tests and checker mutations passed.

  * **Finding, fixed here: the mutation sandbox's index carried no gitlink at all.** That cost nothing while no rule read one; a rule that does would have reported every pin as owned by nothing and failed the baseline, which reports as a red tree rather than as a bad mutant.

<a id="i12-give-the-tools-one-entry-point-and-the-lane-to-the-tool"></a>

### I12 · Give the tools one entry point, and the lane to the tool

**Archived estimate** · Instrument · 4 h actual

  * Consolidated command entry points under [tools/run.py](../../tools/run.py), preserving per-command help and host/guest dispatch. Host validation and representative guest commands passed.

  * Landed: Tier A. No rule holds the one-entry-point fact, so the mechanical conditions Tier B is admitted on are not met, and saying so is cheaper than inventing a rule to hold a directory listing.

  * Four findings.
    * **`rtl.main` parsed `sys.argv` instead of accepting argv, so dispatcher calls failed despite typechecking under a cast.** It now accepts argv like other commands. Its dispatch marker remains local to the command rather than moving into the shared helper.
    * **K-83's path mutant became unseeded when its target `sys.path` preamble was deleted in the move to a package module.** It now targets the surviving entry-point preamble. A looser match could have mutated another construct and reported an irrelevant kill.
    * **The documents cite tool paths 180 times and only one of those paths is cited normatively**, the measurement that decided the `check.py` exception above.
    * **The tool surface is obligation rather than fat.** What makes the directory large is the number of cross-artifact facts somebody decided to hold, so the lever that shrinks it is S15's, generating what is transcribed, not a search for unused code.

<a id="i13-close-the-three-tool-defects-the-plan-reported-and-did-not-close"></a>

### I13 · Close the three tool defects the plan reported and did not close

**Archived estimate** · Instrument · 2 h actual

  * Repaired model revision stamps, checkout discovery and command-lane dispatch. Each repair passed a regression that failed with the original defect restored; host and guest behavior were checked.

  * Landed: Tier A. Nothing in [the rule registry](../../tools/check-rules.md) holds a fact this landing created: the tools' own suite holds them, which is not a rule this plan's Tier B admits, and turning a behavioural test into one would cost three edits and a mutant.

  * Seven findings.
    * **The missing work tree causes the always-on marker; distinguishing it from a configure-time snapshot requires varying the environment.**
    * **A finding restating a closed one stays open for as long as nobody re-measures it.** F-204 was raised from prose against a defect already closed, and its own neighbour in the register said so; the entry cost a reader the belief that three declared subcommands do not answer. A restatement is worth a measurement before it is worth an act.
    * **`--help` cannot test lane availability.** argparse exits before environment loading, so even a subcommand that would refuse the lane prints usage and exits 0. The case instead uses an argument table that reaches every handler.
    * **A case that sets a process-global override sets it for every module the runner is running in the pool beside it.** Pointing the corpus parse at a throwaway checkout through the environment failed twenty-five cases across six other modules, each reading the real tree through a variable this case had set.
    * **The set of subcommands that answer on either lane is prose in three places and a table in one, and two of the three had drifted.** Every subcommand the table declares is held against the README page now and the entry point's list stops enumerating; the other direction, a page naming what the table does not declare, is held by nothing and keeps the entry open.
    * **A host-lane reading that skips the toolchain preparations skipped them only on the lane that cannot take them.**
    * **An owner-level case cannot test a defect in its caller.**

<a id="i14-make-a-seeded-run-survive-its-own-lane-and-absorb-the-loop-that-kept-its-own-accounting"></a>

### I14 · Make a seeded run survive its own lane, and absorb the loop that kept its own accounting

**Archived estimate** · Instrument · 3.5 h actual

  * Added keepalive leases and per-verdict journals, compiled affected proof dependency closures and unified verdict accounting. Tool regressions and checker mutations passed; the journal retains decided verdicts after an interrupted run.

  * Landed: Tier A. No rule holds a verdict vocabulary, a lease or a journal, so Tier B's fourth condition has nothing to name.

  * Four findings.
    * **A disposition read open over an act the tree already carried.**
    * **A run's stated scope counted what it picked, not what it decided.** For two of the three oracles those are the same number; the one that writes into the checkout, the `$[test]` loop, stops when it cannot verify its own restore, so the closing line, which a completion note copies, would have stated a run larger than the verdicts printed under it.
    * **Eight relative links inside the tools' own docstrings resolve to nothing, seven of them naming an executable the one-entry-point move retired**, and no rule reads a link written in Python prose. Repaired under `tools/`; the same retired name stands in three shipped proof headers and is left, reported and not closed, a comment edit there costing a guest run of the proof gate this item does not take.
    * **A baseline that would not stand up discarded the prover's account of why it would not.**

<a id="i15-hold-the-facts-the-plan-reports-as-held-by-nothing"></a>

### I15 · Hold the facts the plan reports as held by nothing

**Archived estimate** · Instrument · 4.5 h actual · agent-parallel

  * Added **K-97**, **K-99** and **K-100** for previously unheld facts, with **K-88** retaining generated-artifact validation. Checker mutations and tool tests passed; the IDL profile correction required Tier A review.

Calibration: no original estimate was recorded; excluded from the fit.

  * Landed: Tier A, and the condition that decides it is the second, not the fourth. **K-97**, **K-99** and **K-100** hold the three facts this landing created, each at the sites it created them over, and **K-88** holds the artifact the declined rule would have read, so the fourth condition is met in whole. What is not met is *no Tier-A edit*: the binding K-99 supplies falsifies a section of [the typed IDL profile](../languages/idl-profile.md) (fourth finding), and a profile is read at full attention whether the edit is normative or a repair to a claim about the tools.

  * Seven findings.
    * **The lane's fact table named its second owner by a bare file name**, `quickchick.py` where the index carries `tools/vos/cli/quickchick.py`, so the row pointed at nothing a reader or a tool could open. K-100 made the finding on the run that landed it, evidence that the rule bites.
    * **IDL-023 states its ladder twice and the second statement is the one the emitter implements.**
    * **The encoder-table gap is closed by generation, not by a rule, and the gap fell from 593 to 14, a factor of 42.** Recorded as the ground of the decline, not as a defect: a rule over the residue would hold one run's output against the same run's accounting of itself, the accounting and the artifact being one act.
    * **This landing falsified a section written to say what nothing holds.** The profile's own holders section reported the binding from §4.2 to the emitter as owed and not written, which K-99 makes false; the repair narrows the claim to the rows reached, because *no rule holds §4.2* is a wider claim than any rule replaces it with.
    * **The elaborator's other version is restated twice and owned by nothing.** K-97 does not reach it and would be inventing an owner if it did.
    * **A rule declared fail-closed at each reading was fail-closed at one of three.** F-218d.
    * **A declared residue gave a ground that did not describe the tree.**

<a id="i16-put-an-authored-source-in-the-imported-build-and-partition-the-elaboration-diff"></a>

### I16 · Put an authored source in the imported build, and partition the elaboration diff

**Archived estimate** · Instrument · 3.2 h actual

  * Added authored RTL source substitutions and attribution of elaboration differences, without copying sources into upstream repositories. Real-manifest composition and behavioral tests passed; no replacement row or curated-core elaboration was accepted by this item.

  * Landed: Tier A. No rule holds either mechanism, and not because one would be hard to write: what they create is a declaration whose member set is empty today, so a rule over it would report `ok` about nothing until R1b declares a row. The tools' own tests are the gate a behavioral claim answers to here.

  * Six findings.
    * **The two authored-source declarations are not one list, and merging them would break a green loop.**
    * **A declaration that reaches no line and a file list one source short are indistinguishable in the result and opposite in meaning.** The composed list carries no trace of which happened, and the arm elaborates either way, so the declaration has to be fail-closed, not best-effort. Closed here, per substitution and per imported source.
    * **The record's *Elaborated result* column changes what it means at the first substitution that displaces a module kind, and the record is not this lane's to edit.**
    * **The attribution is by direct declaration and is therefore incomplete by construction.**
    * **A row whose two sides are both packages is visible to no member of the partition, and the row R1b's re-pointing would declare is one.**
    * **The end-to-end elaboration evidence is owed and cannot be taken in any checkout of this repository today.** The elaboration puts the primitive packages of the gitlink `opentitan` at the head of the imported core's file list and refuses by name on it; S3 left it uninitialized because nothing open reached it, and reaching it is a clone this item does not take, not a command.

<a id="i17-name-the-host-gate-member-that-went-red-without-a-login"></a>

### I17 · Name the host gate member that went red, without a login

**Archived estimate** · Instrument · 0.9 h actual · agent-parallel

  * Repaired the Windows bootstrap fixture's unresolved temporary path and added per-member host-gate JSON, annotations and job summaries. Focused gate/entrypoint tests and render fixtures passed at `0e134d9`. No hosted run was evidence for this original landing, and the scratch expression check was not a workflow-linter verdict.

Calibration: no original estimate was recorded; excluded from the fit.

Landed: Tier A. No checker rule was added and none holds what this item created: the workflow's expression contexts are decided by GitHub at validation time and by no gate here. The fourth Tier-B condition is therefore unmet and a green wave is not a reading of the workflow.

  * Two findings.
    * **The workflow's expression contexts are held by GitHub at validation and by no gate here.** A violation is invisible to `run.py --check --tests` and surfaces as a run that does not exist. Standing: the residue is carried, not closed, for the reason the fourth bullet above gives.
    * **Two statements of the workflow's command line outside the tools lane went stale with this landing.** No rule holds the pair; K-68's co-stated table does not carry it.


<a id="q28b-i-derive-conditioned-extractor-families-and-prove-adaptive-multi-block-seed-accumulation"></a>

### Q28b-i · Derive conditioned extractor families and prove adaptive multi-block seed accumulation

**Archived estimate** · Q · 18 h retained estimate, actual n/a · agent-parallel

  * Extended `proofs/TwoSourceExtractor.v` (2,767 lines; 309/309 symbols closed) with `derived_conditioned_family_valid`, `derived_joint_observer_distance_bound`, `adaptive_multiblock_accumulation_bound`, and `SeedChain256`. Verified at merge `dc36f040` (from lane commit `347718b6`) under strict Rocq 9.3.0 compilation across all 19 `.v` files and `rocqchk` (`Axioms: <none>`). Physical S5 source parameters, TM-8 concrete conditioner map, and finite boot/source fit remain open under `Q28b-ii`.

Calibration: retained estimate 18 h (range 10–26 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Focused Rocq compilation and `rocqchk` passed locally in WSL; full proof/guest CI awaits user-managed hosted validation.

<a id="q33-i-specify-and-verify-reset-table-schema-validator-off-image-loader-fill-and-suffix-rider-proofs"></a>

### Q33-i · Specify and verify reset-table schema, validator, OFF-image loader-fill and suffix rider proofs

**Archived estimate** · Q · 13 h retained estimate, actual n/a · agent-parallel

  * Extended `proofs/DischargeSequence.v` (354/354 closed) with R-15-190b OFF-image loader-fill sequencing and `proofs/ResetTable.v` (234/234 closed) with R-15-247d suffix rider preservation and R-09-006b symbolic chain-latency summation; authored `docs/hardware/reset-power-sequence-table.md` (Crown-Jewel Rows 12 and 26), `interfaces/reset-table.schema.json`, `tools/vos/reset_table.py`, and `tools/tests/test_reset_table.py`. Verified at merge `dc36f040` (from lane commit `7d4d3fe7`) with strict Rocq 9.3.0, `rocqchk` (`Axioms: <none>`), and `test_reset_table` (11/11 cases passing in WSL). Hardware silicon/fuse timing calibration remains open under `Q33-ii`.

Calibration: retained estimate 13 h (range 8–18 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local schema validator suite and Rocq/checker proofs passed; hosted guest/proof CI and physical timing sign-off remain deferred.

<a id="q34c-ii-a-author-gc-free-c17-pool-service-heap-library-and-m44-holder-barrier"></a>

### Q34c-ii-a · Author GC-free C17 pool service, heap library and M4.4 holder barrier

**Archived estimate** · Q · 0.1 h actual · agent-parallel

  * Authored original Apache-2.0 GC-free C17 `pool/` service and library (`vos_elastic_pool.h`, `elastic_pool.c`, `test_elastic_pool.c`, `README.md`) and `tools/tests/test_elastic_pool_c.py`. Verified at merge `dc36f040` (from lane commit `94a1e2b2`) against `elastic_pool.py` (54/54 differential traces passing), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (8/8 compiled mutants killed), and `test_elastic_pool_c` (3/3 passing in WSL). Target hardware/runtime execution on bare-metal CHERI remains open under `Q34c-ii-b`.

Calibration: recorded 0.1 h actual (`agent-parallel`; ~7.0 min measured worker duration) against original allocation 10 h (class I); carried in the agent-parallel series.

Landed: Tier A. Local C17 compilation, ASan/UBSan test run, differential trace checks, and mutant kills passed; on-target hardware qualification remains under `Q34c-ii-b`.

<a id="q34c-ii-c-bind-reader-receipts-to-the-native-pool-barrier"></a>

### Q34c-ii-c · Bind reader receipts to the native pool barrier

**Archived estimate** · Q · 0.12 h actual · agent-parallel

On 2026-12-29 at `9bbabd743`, the [reader client](../../components/pool/native-readers.md)
passed all ten generated histories from the bounded pool reference on
WSL under C17 with ASan and UBSan. Separate saved holders kept the
barrier closed after register clearing. The client refused a mismatched,
repeated or stale close without consuming a fresh loan. The retained
copy, peak and final charges and backing byte matched through a second
drain. The comparison passed again on the merged allocator at
`af7d14d3b`. All five compiled controls were detected, including the omitted
write that reported success.

The fixture occupied 8,888 bytes, including 8,504 for the pool, 48
for two reader entries and their table header, and 32 for backing.
The measured layout excludes the stack. The host supplies identity
and serializes calls. No target authority or proof replay is claimed.
Of Q34c-ii-b's original 4–8 h, 0.3–0.7 h covered the native reader
history join. No independent estimate.

Landed: Tier A.

<a id="q34c-ii-d-lower-the-pool-service-and-replay-a-purecap-grant-history"></a>

### Q34c-ii-d · Lower the pool service and replay a purecap grant history

**Archived estimate** · Q · 0.14 h actual · agent-parallel

On 2026-12-29 at `06ef250e9`, Q39 lowered all 22 public functions.
The [target probe](../../components/pool/README.md#purecap-pool-acceptance)
executed 17 entries on Sail. The 54 observations matched the native
sanitizer run over the same history. The target retired 40,204
instructions through HTIF exit zero. Each delayed holder independently
blocked reuse. Both allocations cleared the full slot. Releasing a grant
with any one of its seven fields changed failed. The original grant
could neither read, write nor release the fresh allocation. The 26
focused tests passed, including detection of all eight compiled native
mutants. At `af7d14d3b` the new reader header entered the source
inventory. The refreshed probe reproduced the image, calls, observations
and trace digest. [Retained pool report](retained-evidence/q34c-pool-target-20261229/manifest.json),
SHA256 `ea5332bb190cb9c0d1932465c12ad07b86888e65133db869554dd87ed4fa01ea`.

The caller supplied the class plan. The target omitted the unused
aggregate table and used four refusing kernel imports. Of Q34c-ii-b's
original 4–8 h, 1 h covered this lowering and grant history. No independent
estimate. Live M4.4 and R2 revocation, installed authority and sizing,
the reader join, correspondence and cold hosted acceptance remain open.

Landed: Tier A.

<a id="q44-i-qualify-c-to-gallina-resident-read-correspondence-across-both-root-kinds"></a>

### Q44-i · Qualify C-to-Gallina resident-read correspondence across both root kinds

**Archived estimate** · Q · 8 h retained estimate, actual n/a · agent-parallel

  * Authored `storage/host/resident_reads_correspondence.c`, `tools/tests/test_resident_correspondence.py`, `ResidentReadsCorrespondence.v`, and negative tampered control `ResidentReadsTampered.v`, updating `storage/resident-reads.md`. Verified at merge `dc36f040` (from lane commit `b138fe76`) with `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (8/8 compiled mutants killed), strict Rocq 9.3.0 + `rocqchk`, tampered-control rejection, and `test_resident_correspondence` (3/3 passing in WSL). Remaining storage integration closes under `Q44-ii`.

Calibration: retained estimate 8 h (range 5–11 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local correspondence proofs, tampered-model rejection, ASan/UBSan execution, and mutant checks passed; hosted proof CI remains user-managed.

<a id="q44-x-read-both-durable-volumes-and-open-their-protected-roots-on-purecap"></a>

### Q44-x · Read both durable volumes and open their protected roots on purecap

**Archived estimate** · Q · 0.43 h actual · agent-parallel

On 2026-12-29 at `6a69460e0`, the [paired device trial](../../components/storage/resident-reads.md#protected-reads-from-both-modeled-volumes)
ran with Q39 `qual-v2-1` on focused Sail. The independent replay matched
fourteen ordered block reads, their fences and the disjoint snapshots.
Each client refused one-bit changes to the 320-byte leaf and 39-byte
extent, accepted clean retries and returned 79 bytes in six reads.
Each made 42 private stores and no common stores. The pinned user
predecessor supplied its 38-byte suffix. The system predecessor refused
the changed generation. HTIF reported success at 110,428,094 retirements.
The resident join, typed device and signed storage controls passed.
[Paired target evidence](retained-evidence/q44-resident-device-20261229/manifest.json), SHA256 `bf5943a8ac4682c015159a10278429487809df8679ebb97bcd45cd00836e0613`.

The bootstrap issues serial device reads. The trial uses a native
publisher, a single leaf per volume and public fixture keys. It ends
at quarantine. Installed I/O, publication, holders and sweep retain
the Q44-ii and M5.3d estimates. No separate calibration estimate.

Landed: Tier A.

<a id="q44-xi-recover-mirrored-checkpoints-on-both-purecap-resident-volumes"></a>

### Q44-xi · Recover mirrored checkpoints on both purecap resident volumes

**Archived estimate** · Q · 0.35 h actual · agent-parallel

On 2026-12-29 at `67e252b7a`, both Q39 `qual-v2-1` clients completed
the [checkpoint trial](../../components/storage/resident-reads.md#selection-between-durable-checkpoint-copies)
on focused Sail. Seven cases each matched 24 fenced block reads. Both
clients used the mirror after primary damage. A failed pair left its
peer usable. Nonzero padding invalidated the affected copy and a missing
generation refused both. The separate paired trace counted 111,597,865
retirements through HTIF 0. Each client returned 79 bytes across six reads
with 42 private stores and no common stores.
[Checkpoint selection and paired reads](retained-evidence/q44-checkpoints-20261229/manifest.json), SHA256 `4a55ea1d0f58a783e50044d21ca9a87faff8ec06c9286c2cdc2cfa291fd3a751`.

The checkpoint-only fixture corrections at `d2a6f909b` reproduced all
seven images, trace digests, choices and counts. Nine host observer cases
passed. The longer paired path did not use the changed fixture logic.
The bootstrap reads a native publication with a single leaf per volume
and fixture keys. Installed I/O, target publication, lifetime and complete
reclamation remain with Q44-ii and M5.3d-ii. No separate prior estimate.

Landed: Tier A.

<a id="q44-xii-compare-authenticated-resident-reads-through-physical-reuse"></a>

### Q44-xii · Compare authenticated resident reads through physical reuse

**Archived estimate** · Q · 0.19 h actual · agent-parallel

On 2026-12-29, the [physical reuse trial](contracts/resident-object-reads.md#authenticated-reads-through-physical-reuse)
ran at `568606bae` with the qualified Q39 compiler and focused Sail.
Both images consumed the same native publication and matched all 24
ordered block reads and both resident windows. The complete pass scanned
1,664,064 bytes including both snapshots, cleared 14 tags, zeroed 16,384
bytes and reused both allocations. HTIF reported success after 111,710,235
retirements. Omitting the 524,288-byte user store left two references live
and stopped both releases at HTIF 92 after 111,669,205 retirements.
The 11 Linux observer and producer cases passed. With CheriAsm `81102de`,
all seven checkpoint cases reproduced the earlier image and trace digests.
[Joined scalar and storage comparisons](retained-evidence/fh-joined-20261229/manifest.json), SHA256 `5d8870fa49b76c012f9a0b30ef6b955056a2b97419ef33d7b9ec6245d54d407c`.

The privileged switcher serializes retirement. Installed kernel, context
and device holders, target publication, scheduled sweep and service
reactivation remain with Q44-ii and M5.3d-ii. No separate prior estimate.

Landed: Tier A.

<a id="q44-xiii-separate-overlapping-resident-reads-across-replacement"></a>

### Q44-xiii · Separate overlapping resident reads across replacement

**Archived estimate** · Q · 0.34 h actual · agent-parallel

On 2026-12-30 at `00ce4079d`, both [resident clients](../../components/storage/resident-reads.md#overlapping-reads-across-replacement)
computed the successor digest and root from opened bytes. The two
holders used the same sequence and interval across replacement. Both new
reads returned 38 bytes. Only the old user read returned its original
38 bytes. Neither instance wrote shared owner state in the read windows.
All 12 focused WSL cases and seven checkpoint controls passed.

On focused Sail the complete scan cleared 14 tags and zeroed 16,384
bytes before reuse. HTIF reported success after 114,664,094 retirements.
The delayed-holder control cleared 12 tags, zeroed neither buffer and
reported HTIF 92 after 114,623,064 retirements.
[Two-volume replacement and recovery](retained-evidence/q44-replacement-20261230/manifest.json), SHA256 `48ee59a511ad28bc0a7858bb5a58220b12a7981f811b4eb414a03594e8f3f4f4`.

No separate prior estimate. Q44-ii and M5.3d retain installed authority,
target publication, general trees, complete holder coverage, scheduling
and refinement.

Landed: Tier A.

<a id="q44-xiv-replay-publication-and-recover-checkpoints-on-both-volumes"></a>

### Q44-xiv · Replay publication and recover checkpoints on both volumes

**Archived estimate** · Q · 0.31 h actual · agent-parallel

On 2026-12-31 at `540495d22`, all 88 input hashes matched the retained
[publication replay](../../components/storage/resident-reads.md#publication-and-recovery-on-the-modeled-device).
Sail completed 70 writes and 16 flushes from the native publisher.
Fresh native processes reopened all 45 device readbacks and recovered
the original version each time. Between primary updates the system and
user volumes recovered generations 3 and 2 during replacement, then 4
and 3 during deletion.

The protected clients passed all 12 checkpoint cases on Sail. Only the
system client accepted generation 3 when its primary completed first.
Both refused it after deletion. All 14 resident cases and the typed
device campaign passed in WSL. The host retention check passed 14 cases
and skipped one guest-only symlink control.
[Two-volume publication replay and protected checkpoint selection on Sail](retained-evidence/q44-publication-20261231/manifest.json), SHA256 `77018d7148f3ce685eb82c3706cea9934d5551e6b28234819c8cc38c64bfc787`.

At `81aab97ef` the [kernel interface](../../kernel/include/vos_elastic_exec.h)
was the only changed input. All 88 input identities matched the new
report. The publication results and all 12 checkpoint cases reproduced.
[Two-volume checkpoint replay after integration](retained-evidence/q44-publication-joined-20261231/manifest.json), SHA256 `2ba73a972fd86f2bb5548a2d3d30412122d07a43711f6e16042b82dce45d646d`.

No separate prior estimate. The measured time covers both storage
sessions. Q44-ii and M5.3d retain the installed writer, target redo
recovery, Fresh seals and full target reopen.

Landed: Tier A.

<a id="q44-xv-refuse-a-superseded-checkpoint-during-two-volume-deletion"></a>

### Q44-xv · Refuse a superseded checkpoint during two-volume deletion

**Archived estimate** · Q · 0.19 h actual · agent-parallel

On 2026-12-31 at `6e53d90ae`, the [protected readers](../../components/storage/resident-reads.md#publication-and-recovery-on-the-modeled-device)
passed all 16 checkpoint cases on Sail. While deletion was incomplete
both volumes recovered generation 3 from their mirrors. Once generation 4
authenticated on one volume, only that volume refused generation 3.
After both deletions, both readers refused the old version even with all
four copies authenticated and the copy order reversed. Native recovery
passed all 45 readbacks and the reversed-copy control. All 88 recorded
inputs matched the integrated checkout.
[Two-volume deletion replay](retained-evidence/q44-deletion-20261231/manifest.json), SHA256 `67f32ea70286fdeb15324c38aca408d6b1906e093cf59b724c05aa3d22ae3e23`.

The fixture covers three record lengths in the single-leaf layout.
Q44-ii and M5.3d retain general trees, the installed writer, target redo
and service reactivation. The time covers both storage sessions. No
separate prior estimate.

Landed: Tier A.

<a id="q44-xvi-read-committed-redo-before-home-installation-on-both-sail-volumes"></a>

### Q44-xvi · Read committed redo before home installation on both Sail volumes

**Archived estimate** · Q · 0.38 h actual · agent-parallel

On 2026-12-31 at `bacae510a`, the [protected reader](../../components/storage/resident-reads.md#publication-and-recovery-on-the-modeled-device)
authenticated the committed replacement with a generation-three primary,
a stale generation-two mirror and no grant to the home leaf. Each volume
delivered 39 bytes. Changing ciphertext, the frame authenticator or the
independently authenticated manifest released zero caller bytes on both
volumes. The intact run retired 77,238,352 instructions. The four redo
runs read 28 blocks each. The focused campaign also passed 45 native
prefixes and 16 protected checkpoint cases. All 16 host observer
cases passed.

[Protected two-volume redo replay](retained-evidence/q44-redo-20261231/manifest.json), SHA256 `bc21acf87871ca0ff6df809c6ba989f1405d307b0bb9bf03553f7ba24077c72e`.

The prior 1.1–1.9 h assigns 0.1 h to the one-frame readback. Q44-ii
and M5.3d retain durable repair, general trees, installed publication,
freshness and lifetime evidence.

Landed: Tier A.

<a id="q44-xvii-isolate-a-failed-redo-read-on-either-sail-volume"></a>

### Q44-xvii · Isolate a failed redo read on either Sail volume

**Archived estimate** · Q · 0.13 h actual · agent-parallel

On 2026-12-31 at `a141c90f4`, the [protected read replay](../../components/storage/resident-reads.md#isolating-a-failed-redo-read)
changed one volume per run. A changed system frame MAC withheld the
system reply and allowed 39 user bytes in 39,502,546 retirements. A
changed user extent withheld the user reply, cleared 39 private bytes
and allowed 39 system bytes in 73,130,784 retirements. Both readbacks
completed 28 blocks. The focused Sail run passed all 16 checkpoint and
six redo cases with the source-matched simulator built from the original
model at `b843b8c61`.

[Isolated protected reads and replay of cold repair on both volumes](retained-evidence/q44-isolation-20261231/manifest.json), SHA256 `69546d07f0bd2d6d11f4de24d2780288b49204a53a750c7c9458fd9511ce2472`.

This checks serial protected calls with public test keys. The
[authentication assumptions](../assurance/aes-gcm-premise-dossier.md#selected-construction-and-claim),
production keys and service reactivation remain separate. Q44-xviii
shares the build and evidence. No separate prior estimate.

Landed: Tier A.

<a id="q44-xviii-replay-cold-repair-on-both-volumes-at-every-repair-cut"></a>

### Q44-xviii · Replay cold repair on both volumes at every repair cut

**Archived estimate** · Q · 0.13 h actual · agent-parallel

On 2026-12-31 the [repair replay](../../components/storage/resident-reads.md#repairing-a-committed-replacement)
at `a141c90f4` reused the [two-volume campaign](#q44-xvii-isolate-a-failed-redo-read-on-either-sail-volume).
It checked 45 original publication prefixes, 14 repair writes and both
flushes. Independent native processes reopened all 16 Sail readbacks and
retried the remaining repair. Both home leaves reopened with redo and
mirrors removed. A fresh deletion reproduced the generation-four medium.

After the native refusal controls at `487b22541`, all 18 resident and one
typed-device case passed. The native writer supplies commands to the
modeled controller. Protected installed repair, host-image reboot,
general trees and freshness remain with Q44-ii and M5.3d. The shared
campaign time is divided between the two items. No separate prior estimate.

Landed: Tier A.

<a id="q44-xix-repair-authenticated-replacements-on-both-modeled-volumes"></a>

### Q44-xix · Repair authenticated replacements on both modeled volumes

**Archived estimate** · Q · 0.28 h actual · agent-parallel

On 2026-12-31 at `df1d8bf5e`, the [purecap writer](../../components/storage/resident-reads.md#target-repair-after-protected-reads)
derived the repair from protected reads on the modeled device. The
focused Sail build at `bbe0483c7` and Q39 `qual-v2-1` passed 16
selection and six redo cases. Every readback after the 14 writes and
two flushes matched native repair. Cold reopen recovered both versions.
A refusal preserved the affected volume while its peer completed repair.
Paired refusals issued no writes.
[Purecap replacement repair and refusal on the modeled block device](retained-evidence/q44-target-repair-20261231/manifest.json), SHA256 `904d50f03f206766522a93a59c9cc0d9287637996691a0bf27faae3c703c4fec`.

At `d3a3d71ef` all 19 guest resident cases passed. Of 32 changed copies,
16 recovered and 16 refused as expected on either side of journal
release. The single-leaf volumes use public test keys and a supplied
generation. Installed recovery, Fresh seals and service reactivation
remain with Q44-ii and M5.3d. No separate prior estimate.

Landed: Tier A.

<a id="q44-ix-open-authenticated-successor-extents-through-protected-calls-on-purecap"></a>

### Q44-ix · Open authenticated successor extents through protected calls on purecap

**Archived estimate** · Q · 0.26 h actual · agent-parallel

On 2026-12-28 at `1f774f0a6`, [protected extent opening](../../components/storage/resident-reads.md#protected-extent-opening-before-resident-admission)
ran on Q39 `qual-v2-1` and the shared focused Sail build from `e9be80dba`.
The authenticated paired run retired 43,880,825 instructions with HTIF 0.
Each volume refused a one-bit ciphertext change, cleared 39 scratch bytes
and preserved caller output and length. Retry published the exact 39-byte
successor without granting the expected plaintext. Each volume delivered
79 bytes in six reads with 42 private stores and no common stores. The
pinned user read preserved its 38-byte suffix. The system read refused
the changed generation. Seven focused storage cases passed.
[Target evidence](retained-evidence/q44-resident-open-20261228/manifest.json), SHA256 `3b08dbfe331c639a7995f0b2e27e6d6af93feb4347998390dac9ceb9a2c7e396`.

This standalone test stops at quarantine. It uses a native publisher and
opened tree block, one leaf, public fixture keys and adapted imports.
The prior sweep used a different input layout. The installed join, actual
device, general trees, holder coverage and sweep retain the estimates at
Q44-ii and M5.3d. No separate calibration estimate.

Landed: Tier A.

<a id="q44-viii-authenticate-resident-successor-lookups-and-pinned-reads-on-purecap-sail"></a>

### Q44-viii · Authenticate resident successor lookups and pinned reads on purecap Sail

**Archived estimate** · Q · 0.30 h actual · agent-parallel

On 2026-12-28 at `9afd4ee8f` and `fc16329f8`, the
[one-leaf target lookup](../../components/storage/resident-reads.md#authenticated-successor-lookup-on-purecap)
used Q39 `qual-v2-1` and the shared focused Sail build from `4c5ef5f6b`.
Each volume delivered 79 bytes in six reads with no common stores.
Changed checkpoint and neighbor inputs withheld the reply until retry.
The pinned user read returned its original 38-byte suffix after replacement.
The system read refused the changed generation. Reclamation swept
1,659,456 bytes, cleared 14 tags and zeroed 16,384 bytes before reuse.
The delayed holder stopped both releases at HTIF 92. The five focused
host cases and the native publication and changed-input checks passed.
[Target observations](retained-evidence/q44-resident-tree-20261228/manifest.json), SHA256 `8bddad2a3f77579ca61f0b601dbc973bc7111f48769f9f2865113d97edc4e6a6`.

Native publication, ciphertext opening and admission records, public
test keys and adapted imports limit this standalone campaign.
Of Q44-ii's 1.5–2.5 h, 0.4–0.6 h covered the target lookup and pinned
reads. There was no separate prior estimate for calibration. The remaining
1.1–1.9 h retains the installed storage join, writer and holder coverage,
correspondence, barrier and service reactivation.

Landed: Tier A.

<a id="q44-vii-check-paired-protected-reads-and-physical-reuse-on-purecap"></a>

### Q44-vii · Check paired protected reads and physical reuse on purecap

**Archived estimate** · Q · 0.35 h actual · agent-parallel

On 2026-12-27 at `199e5d8aa`, `boot probe-resident` checked
[two holders per domain](../../components/storage/resident-reads.md#paired-reads-of-one-version-on-purecap)
on Q39 `qual-v2-1` and the focused Sail simulator from `53f2ffeb0`.
Six reads per domain produced 79 bytes and no common writes. All three
compiled changes preserved the returned bytes but produced six, six and
twelve common writes per domain. At `900876576`, `--reclaim` checked
[physical reuse](../../components/storage/resident-reads.md#physical-sweep-of-both-resident-service-allocations)
over 7,423,539 retirements. The sweep cleared ten stale tags and zeroed
and reused 16,384 bytes. Skipping the user store left aliases tagged
and stopped both releases at HTIF 92. Five focused host cases passed.

The merged inputs at `c01d0707c` used the new IO model. All six case
records including the complete trace digests matched the earlier captures.
[Merged Sail paired reader and sweep observations](retained-evidence/q44-joined-io-20261227/manifest.json), SHA256 `0883c90834f467f9368309c24f909cf2e120d254e854126313de3cfebd451950`.

Of Q44-ii's 2.5–3.5 h, 1 h covered this paired reader, writer and reuse
campaign. The earlier estimate covered the full target join, so this split
has no calibration pair. The remaining 1.5–2.5 h retains authenticated successor lookup,
correspondence, complete installed holder and writer coverage, the kernel
barrier and service reactivation. The experiment used public test keys,
adapted imports and a privileged single-hart switcher.

Landed: Tier A.

<a id="q44-vi-observe-the-resident-owner-on-standalone-purecap-sail"></a>

### Q44-vi · Observe the resident owner on standalone purecap Sail

**Archived estimate** · Q · 0.32 h actual · agent-parallel

On 2026-12-23 at `14e7932c4`, the owner used fixed verifier calls and
bounded payload snapshots. The [standalone purecap fixture](../../components/storage/resident-reads.md#standalone-purecap-resident-reads)
at `0de7390ce` checked 1,024 payload bytes per root kind and observed zero
common stores. Three compiled defects preserved all returned bytes but
caused eight, four and four common stores in each window.
[Resident owner target observations](retained-evidence/q44-resident-owner-20261223/manifest.json), SHA256 `9fd1dcd89f66d18794dc77e67cc08141dd2b8ee45f0cd8a528801e4a31e10830`.

The focused WSL resident C, correspondence and typed device checks passed.
The native authenticated path detected five compiled verifier defects.
The target used finite checks at the verifier entries and a simulator
identified by digest. This standalone run had no separate prior estimate.
Q44-ii and M5.3d retain installed protected calls, holder and writer
coverage, physical sweep and refinement.

Landed: Tier A.

<a id="q44-v-sweep-and-reuse-native-resident-buffers-across-paired-recovery"></a>

### Q44-v · Sweep and reuse native resident buffers across paired recovery

**Archived estimate** · Q · 0.31 h actual · agent-parallel

On 2026-12-23 at `7a2c48532`, the [two-pass native sweep](../../components/storage/resident-reads.md#native-sweep-and-reuse-of-private-resident-buffers) returned the two occupied owner buffers to use for newer authenticated versions. Sixteen damage cases ran before and between the passes. At `e98c7fd59`, [paired recovery](../../components/storage/resident-reads.md#paired-recovery-after-native-reuse) exercised all 64 lost read acknowledgements per dispatch mode on the shared serialized PIO device. The peer retained pending transfers, then delivered without further device commands or durable changes. Crossed ciphertext and stale receipts were refused. The focused WSL `test_storage_typed_device` campaign passed. Seven compiled sweep defects and three compiled recovery defects were detected.

These native joins had no separate prior estimate. The fixture retains revocation bits and assigns fresh kernel roots. Q44-ii and M5.3d retain physical sweep, complete target holder and writer observations, installed purecap execution and refinement.

Landed: Tier A.

<a id="q44-iv-keep-authenticated-resident-reads-across-one-native-update"></a>

### Q44-iv · Keep authenticated resident reads across one native update

**Archived estimate** · Q · 0.2 h actual · agent-parallel

On 2026-12-22 at `5aa9bf31d`, the [typed PIO campaign](../../components/storage/resident-reads.md#typed-pio-admission-and-completion)
passed `test --only storage_typed_device` in WSL with fixed and callback
dispatch. A pinned user-data reservation can finish across one rollbackable
update when both authenticated checkpoints retain it. A system generation
change refuses the old version. Both volumes exercised guarded reads, exact
writer accounting, predecessor closure and scalar retirement. All eight
new compiled controls were detected. Both slots stay quarantined.
The bitmap and register effects are modeled. Q44-ii retains protected
target execution, lifetime correspondence, complete writer evidence and
sweep before reuse. The native extension had no separate estimate.

Landed: Tier A.

<a id="q44-iii-authenticate-typed-resident-reads-across-both-native-pio-volumes"></a>

### Q44-iii · Authenticate typed resident reads across both native PIO volumes

**Archived estimate** · Q · 0.3 h actual · agent-parallel

On 2026-12-13 at `5dd1c94a2`, the [typed resident adapter](../../components/storage/resident-reads.md#typed-pio-admission-and-completion) passed `test --only storage_typed_device` in WSL with callback and fixed PIO dispatch. Both volumes served two holders without device operations or shared writes during completion. Read-only mappings caught same-value stores. Controls rejected changed key attributes, damage outside a requested window, stale key or Fresh state and expired open identities. Publishing a snapshot with the same generation, root and current key invalidated a pending completion without releasing output.

The [existing numeric correspondence harness](../../tools/tests/test_resident_correspondence.py) shares the write guard. All three focused cases passed, including the compiled mutation controls and Gallina kernel recheck. The native typed verifier checks the current authenticated extent. Q44-ii retains installed writer and holder coverage, predecessor lifetime, target correspondence, barriers and sweep before reuse on both instances. The prior 3–5 h assigns 0.5–1.5 h to the native join and 2.5–3.5 h to the target work.

Landed: Tier A.

<a id="m44b-ii-a-author-gc-free-c17-groupelastic-executive-and-general-csr-restoration"></a>

### M4.4b-ii-a · Author GC-free C17 group/elastic executive and general CSR restoration

**Archived estimate** · M4 · 0.1 h actual · agent-parallel

  * Authored additive GC-free C17 executive files (`kernel/include/vos_elastic_exec.h`, `kernel/src/elastic_exec.c`, `kernel/test/test_elastic_exec.c`) and `tools/tests/test_kernel_elastic_c.py`. Verified at merge `dc36f040` (from lane commit `94a1e2b2`) against 6/6 EEVDF oracle steps, `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (7/7 compiled mutants killed), and `test_kernel_elastic_c` (3/3 passing in WSL). Bare-metal target exception/CSR bring-up remains open under `M4.4b-ii-b`.

Calibration: recorded 0.1 h actual (`agent-parallel`; ~4.5 min measured worker duration) against original allocation 1.1 h (class X-authored); carried in the agent-parallel series.

Landed: Tier A. Local host compilation, ASan/UBSan EEVDF oracle checks, and mutant testing passed; on-target hardware scheduling and trap integration remain under `M4.4b-ii-b`.

<a id="m44b-ii-c-qualify-elastic-schedule-table-operations-on-purecap"></a>

### M4.4b-ii-c · Qualify elastic schedule-table operations on purecap

**Archived estimate** · M4 · 0.2 h actual · agent-parallel

The [table implementation](../../kernel/src/elastic_table.c) is independently compilable from the context restore code. At `be59cb12`, the sealed Q39 compiler lowered the [three-slot driver](../../kernel/test/elastic_table_target.c), and Sail returned HTIF 0 after 39,370 commit records. The complete retained M8a simulator receipt matches the 769 model input hashes and simulator bytes. The driver preserves the reserved tenant and slot geometry, refuses changed geometry, reserved occupancy, tenant multiplicity and table order, and preserves the staged selection through refusals. It holds the active table through the frame, installs the staged table and rung together on wrap, exercises a distinct pre-admitted rung, and preserves both selections on clock exhaustion. The three compiled mutants fail at the geometry, early install and clock-exhaustion checks. All three focused host cases passed, including native sanitizer and mutation controls. [Purecap schedule-table replay](retained-evidence/m44b-elastic-table-20261204/manifest.json), SHA256 `83b6dfcf0594c2196635922fb7da62d67b07a294eb4fa92f42c56d80847ce20e`.

The accepted boundary is the standalone table state transition. M4.4b-ii-b retains installed dispatch, group rotation, hardware restore and `vmclear` execution, and the Q34 desktop joins. The original table allocation was 0.3 h, range 0.2–0.4, within M4.4b-ii-b's former 0.6–1.2 h range.

Landed: Tier A. Reviewed the original control scope, exact input bindings, target checks and their refusal results.

<a id="m53d-i-realize-authenticated-typed-storage-publication-and-two-instance-separation-in-c"></a>

### M5.3d-i · Realize authenticated typed storage publication and two-instance separation in C

**Archived estimate** · M5 · 8 h retained estimate, actual n/a · agent-parallel

  * Authored authenticated typed `VOSTYP01` tree publication, reopen, crash-cut, compaction, and two-instance isolation across `storage/include/vos_storage_publish.h`, `storage/src/storage_publish.c`, `storage/host/storage_publish.c`, and updated `storage/README.md` and `storage/typed-entry.md`. Verified at merge `dc36f040` (from lane commit `b138fe76`) with `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (22/22 compiled mutants killed), and `test_storage_publish` (3/3 passing in WSL). Hardware flash/wear target integration remains open under `M5.3d-ii`.

Calibration: retained estimate 8 h (range 5–11 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

The completion evidence records no complete execution intervals.

Landed: Tier A. Local C17 build, ASan/UBSan host tests, and mutant testing passed; hosted suites and target storage-media integration remain pending.

<a id="m53d-ii-a-qualify-ordered-storage-pio-and-durable-reopen-on-sail"></a>

### M5.3d-ii-a · Qualify ordered storage PIO and durable reopen on Sail

**Archived estimate** · M5 · 1 h retained estimate, actual n/a · agent-parallel

The Q39 compiler at `916797e3` lowered the typed C controller and the bounded assembly accesses linked it to the modeled device. At `1c0709ac`, the standalone write-and-flush and fresh-process readback both returned HTIF 0. Both probes refused wrong geometry and an out-of-range request before valid reads. The driver checked all 51 and 34 MMIO events respectively, including register address, width, value, tag, command order and surrounding fences. The complete persisted medium reproduced SHA-256 `89e0c9ec6c7fc0e2bc6f926e3339ac34fb9b95b8c623f387ed38cafc998d3d79`. [Modeled PIO client](../../components/storage/README.md#modeled-device-pio-client)

The replay used the exact retained compiler, simulator and model build receipt. It matched the report and both device receipts after normalizing checkout and output paths. Both `test_storage_pio` cases passed in WSL for the native transport transcripts and direct register path. M5.3d-ii-b retains authenticated crash and corruption recovery across the installed two-instance composition, protected crypto, authority and refinement. [Retained ordered PIO campaign](retained-evidence/m53d-ordered-target-pio-20261204/manifest.json), SHA-256 `2567581d13e402813ae3c9823b805f961c2b00dfb580b8e2a5c4d555eea10820`.

Calibration. The prior 3–5 h range assigns 0.5–1.5 h to the qualified standalone controller and reopen campaign and 2.5–3.5 h to installed storage acceptance. The earlier authoring and campaign intervals are unavailable.

Landed: Tier A.

<a id="m53d-ii-b-i-bind-typed-pio-durability-to-a-fixed-source-dispatch"></a>

### M5.3d-ii-b-i · Bind typed PIO durability to a fixed source dispatch

**Archived estimate** · M5 · 0.1 h actual · agent-parallel

On 2026-12-06 at `1169c0986f486edc861445b3769071fcad35939e`, [fixed typed PIO dispatch](../../components/storage/README.md#fixed-typed-publication-dispatch) selected the direct ordered persistence adapter for target-style typed storage. Reciprocal store/adapter identity is required before durability operations, and the native typed and numeric callback seams remain available. The focused WSL `run.py test --only storage_typed_device` and `run.py test --only storage_publish` passed four cases, including both dispatch variants, two-volume crash-prefix recovery, unattached refusal in both directions, and exact initialization and publication-byte equality. Selected Python preparation and whitespace checks passed. The initial host invocation skipped the guest case and supplies no verdict.

This accepts the fixed source dispatch and native behavioral comparison, not compiled target closure, protected crypto, installed authority, target execution or updater refinement. M5.3d-ii-b-ii retains those duties and the complete two-instance qualification. The original 2.5–3.5 h range partitions into 0.4–0.6 h for this dispatch and 2.1–2.9 h for the installed join. Actual agent time is rounded to a tenth of an hour.

Landed: Tier A.

<a id="m53d-ii-b-ii-c-bound-the-qualified-pio-caller-and-its-target-stages"></a>

### M5.3d-ii-b-ii-c · Bound the qualified PIO caller and its target stages

**Archived estimate** · M5 · 0.10 h actual · agent-parallel

On 2026-12-23 at `729e3b995`, the [target preflight](../../components/storage/README.md#fixed-typed-publication-dispatch) used the receipt-validated Q39 compiler and repository assembler for the PIO caller and 13 C functions. The 4,480 text bytes include the caller whose 272-byte frame raises the static displacement bounds to 400 bytes for MMIO bind and 368 bytes for read, write and flush. The current C assembly and caller agree with the ordered Sail replay despite a publication header change.

The audit accepted the ordinary and restored-tail call fixture and rejected all 20 named controls. Nine adapter defects assembled before rejection. Unresolved stage and signed branch controls exercised the reader directly. Both signed branch successors are followed without changing the assembled bytes.
[Qualified target PIO stack bounds](retained-evidence/m53d-qualified-pio-stack-20261223/manifest.json), SHA256 `52d81217855bb4ef181273363a8172bb8e5d9142fdb919a4f0fe3377ad9bd857`.

The preflight has no separate prior estimate or fresh Sail run. M5.3d-ii-b-ii-b retains installed sizing for the publisher, protected crypto, interrupts and switcher, capability placement, both target instances and refinement.

Landed: Tier A.

<a id="m53d-ii-b-ii-a-qualify-the-current-typed-index-assembly-and-static-stack-bounds"></a>

### M5.3d-ii-b-ii-a · Qualify the current typed index assembly and static stack bounds

**Archived estimate** · M5 · 0.05 h actual · agent-parallel

On 2026-12-06 at `d3b41ecf16b5b4c1c7570dca522f2c19029fa7b7`, the [qualified current typed-index preflight](../../components/storage/README.md#target-lowering-preflight) used the receipt-validated Q39 compiler to assemble all 13 implemented public entries. The independent stack reader matched the exact audited assembly, 50 functions and 93 direct-call edges, with a maximum static displacement of 53,536 bytes from the batch insertion entry. One positive and nine refusal controls passed. Focused WSL `run.py test --only storage_typed_tree` (six cases) and `run.py test --only storage_typed_entry` (one case) passed; the host retained-evidence check passed 11 cases with one guest-only case skipped. [Retained assembly, report and replay](retained-evidence/m53d-qualified-typed-index-20261206/manifest.json), SHA256 `1b7cde8185569da9d5ff21e9f669278359a9fecad7bf7879842a173a70502891`.

The different-source/tool comparison with the earlier development stack report does not establish a same-input optimization result. Installed callers, protected crypto and persistence, switcher and interrupt paths, exactly representable stack placement, full target execution and updater refinement remain in M5.3d-ii-b-ii-b. The original 2.1–2.9 h range divides into 0.3–0.5 h for this preflight and 1.8–2.4 h for the installed join. The agent-parallel authoring and check interval was measured to the nearest hundredth of an hour.

Landed: Tier A.

<a id="m53d-ii-b-ii-d-check-independent-base-reads-from-reopened-typed-volumes"></a>

### M5.3d-ii-b-ii-d · Check independent base reads from reopened typed volumes

**Archived estimate** · M5 · 0.23 h actual · agent-parallel

On 2026-12-29 at `4ecfc3ffa`, the [native reader](../../components/storage/README.md#independent-base-image-reads)
and contained extent adapter passed the focused WSL storage integrity
case on each volume. The path oracle checked 272 depth and fanout pairs
and refused 2,448 single-record changes. All eight reader mutants compiled
and were detected at their expected diagnostics. Clang used strict C17.
GCC used ASan and UBSan with inlining disabled only for the existing
publisher because of its frame-loop warning.

The integrated [volume fixture](../../components/storage/host/storage_integrity.c)
at `fff537d3c` consumed a reopened host snapshot, committed the signed
successor, read a descendant through its base and returned to the prior
root after failed health. Both volumes refused a changed root payload.
Installed authority, protected crypto, production roots and refinement
remain open. No separate prior estimate.

Landed: Tier A.

<a id="m53d-ii-b-ii-e-authenticate-reopened-base-paths-with-a-purecap-reader-and-isolated-sha-256"></a>

### M5.3d-ii-b-ii-e · Authenticate reopened base paths with a purecap reader and isolated SHA-256

**Archived estimate** · M5 · 0.33 h actual · agent-parallel

On 2026-12-29 at `0f2b0d6d8`, the [isolated reader](../../components/storage/README.md#purecap-reader-acceptance)
and separate hash service passed the Q39 and Sail probe for both volumes.
The 24 cases covered 42 protected calls over 2,828,900 retirements.
The six accepted reads returned the selected bytes. All 18 refusals left
the length and payload untouched. Seven separate controls trapped at
the expected instruction and cleared private state. The five host observer
cases passed. The WSL native exercise passed strict Clang and sanitized
GCC checks and detected all eight compiled reader mutants. At `af7d14d3b`
all 139 bound input digests matched the retained run.
[Retained target report](retained-evidence/m53d-integrity-reader-20261229/manifest.json), SHA256 `38f7493ca95bf57779c5cac92b56d8a1c98bac8ae744df605457e552d3cccca2`.

Of M5.3d-ii-b-ii-b's 1.8–2.4 h, 0.2 h covered the protected read and
hash path. No independent estimate. Root selection, publication and
reopen still use the host. Installed authority, target publication, key
installation, recovery and refinement remain open.

Landed: Tier A.

<a id="m54-i-prove-binary-id-replay-and-path-local-reader-and-author-bounded-transactor-c"></a>

### M5.4-i · Prove binary-ID replay and path-local reader and author bounded transactor C

**Archived estimate** · M5 · 12 h retained estimate, actual n/a · agent-parallel

  * Extended `proofs/ObjectTransactor.v` (382/382 symbols closed) with radix-2 `TxIndex` replay equality (`tx_index_lookup_eq_commits`, `tx_index_apply_all_eq`) and `path_read` Merkle chain proofs and refusal witnesses; authored bounded GC-free C17 `transactor/` (`vos_transactor.h`, `transactor.c`, `test_transactor.c`, `README.md`) and `tools/tests/test_transactor.py`. Verified at merge `dc36f040` (from lane commit `9a60ddac`) under strict Rocq 9.3.0 + `rocqchk` (`Axioms: <none>`), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (6/6 compiled mutants killed), and `test_transactor` (4/4 passing in WSL). Target flash persistence closes under `M5.4-ii`.

Calibration: retained estimate 12 h (range 8–16 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

The completion evidence records no complete execution intervals.

Landed: Tier A. Local Rocq proofs, `rocqchk`, ASan/UBSan C checks, and mutant suite passed; hosted proof/host CI remains user-managed.

<a id="m63b-i-realize-namespace-live-query-and-credential-handle-router-in-c"></a>

### M6.3b-i · Realize namespace, live-query and credential-handle router in C

**Archived estimate** · M6 · 6 h retained estimate, actual n/a · agent-parallel

  * Authored GC-free C17 `router/` (`vos_router.h`, `router.c`, `test_router.c`, `README.md`) and `tools/tests/test_router_c.py`. Verified at merge `dc36f040` (from lane commit `120cc72e`) with `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (15/15 compiled mutants killed), and `test_router_c` (3/3 passing in WSL). Target IPC/capability runtime wiring remains open under `M6.3b-ii`.

Calibration: retained estimate 6 h (range 4–8 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local host compilation, ASan/UBSan test cases, and mutant testing passed; hosted validation remains user-managed.

<a id="m65b-i-realize-dma-ring-validation-cancellation-and-quiescence-service-in-c"></a>

### M6.5b-i · Realize DMA ring validation, cancellation and quiescence service in C

**Archived estimate** · M6 · 9 h retained estimate, actual n/a · agent-parallel

  * Authored GC-free C17 `dma-service/` (`vos_dma_service.h`, `dma_service.c`, `test_dma_service.c`, `README.md`) and `tools/tests/test_dma_service.py` dynamically consuming `ring_dma` from `interfaces/ring-reference.json`. Verified at merge `dc36f040` (from lane commit `120cc72e`) with `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (10/10 compiled mutants killed), Rocq `RingDma` check, and `test_dma_service` (3/3 passing in WSL). Hardware IOMMU/board quiescence binding remains open under `M6.5b-ii`.

Calibration: retained estimate 9 h (range 6–12 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local host C17/ASan/UBSan tests, mutant kills, and `RingDma` alignment passed; hosted CI and board validation remain pending.

### M6.5b-iii · Pilot typed DMA replies and reaction replay

**Archived estimate** · M6 · 3 h retained estimate, actual n/a · agent-parallel

The [DMA adapter](../../components/dma-service/src/dma_reaction.c) uses a generated `stream_to_device` request and reply binding with the existing preallocated slots. It checks each ticket's session generation, request ID, slot and submission identity before applying an event. Cancellation reads the slot's own progress.

At `37a93f2f`, the focused WSL DMA campaign passed under strict C17 with ASan/UBSan. The [synthetic replay](../../components/dma-service/test/replay_dma_reactions.c) exercised full-queue refusal, cancellation before and at commit, single replies, session restart and slot reuse. The same script against a compiled build with the submission-identity check removed first diverged at the late completion after same-generation slot reuse. M6.5b-ii retains target device and quiescence qualification.

Calibration: original estimate 3 h, range 2–4 h. Worker and integration intervals were not retained for the agent-parallel fit.

Landed: Tier A. The accepted scope is the host adapter with explicit device events and the native regression campaign. Hosted validation is pending.

<a id="m66-i-realize-canonical-shape-codec-and-seven-term-session-open-ceiling-in-c"></a>

### M6.6-i · Realize canonical shape codec and seven-term session-open ceiling in C

**Archived estimate** · M6 · 9 h retained estimate, actual n/a · agent-parallel

  * Authored GC-free C17 canonical tensor/shape codec and seven-term session-open admission ceiling in `inference-admission/` (`vos_inference_admission.h`, `inference_admission.c`, `test_inference_admission.c`, `README.md`) and `tools/tests/test_inference_admission_c.py`. Verified at merge `dc36f040` (from lane commit `4b86605d`) with `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (6/6 compiled mutants killed across the module suite), and `test_inference_admission_c` (4/4 passing in WSL). Full NPU/target transport integration closes under `M6.6-ii`.

Calibration: retained estimate 9 h (range 6–12 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local host build, ASan/UBSan suite, and mutant testing passed; target integration and hosted CI remain pending.

<a id="m67-i-realize-expert-residency-and-fixed-work-admission-arithmetic-in-c"></a>

### M6.7-i · Realize expert-residency and fixed-work admission arithmetic in C

**Archived estimate** · M6 · 4.5 h retained estimate, actual n/a · agent-parallel

  * Authored GC-free C17 expert-residency and fixed-work admission arithmetic in `inference-admission/` (`vos_inference_admission.h`, `inference_admission.c`, `test_inference_admission.c`, `README.md`) and `tools/tests/test_inference_admission_c.py`. Verified at merge `dc36f040` (from lane commit `4b86605d`) under `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (6/6 compiled mutants killed across the module suite), and `test_inference_admission_c` (4/4 passing in WSL). On-target SRAM/memory-pool binding remains open under `M6.7-ii`.

Calibration: retained estimate 4.5 h (range 2.5–6.5 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local host C17/ASan/UBSan checks and mutants passed; hosted CI and target binding remain pending.

<a id="m68-i-realize-bank-grant-token-rate-derivation-in-c"></a>

### M6.8-i · Realize bank-grant token-rate derivation in C

**Archived estimate** · M6 · 4 h retained estimate, actual n/a · agent-parallel

  * Authored GC-free C17 bank-grant token-rate derivation in `inference-admission/` (`vos_inference_admission.h`, `inference_admission.c`, `test_inference_admission.c`, `README.md`) and `tools/tests/test_inference_admission_c.py`. Verified at merge `dc36f040` (from lane commit `4b86605d`) under `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (6/6 compiled mutants killed across the module suite), and `test_inference_admission_c` (4/4 passing in WSL). Hardware token-credit pacing integration remains open under `M6.8-ii`.

Calibration: retained estimate 4 h (range 2.5–5.5 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local host C17/ASan/UBSan checks and mutants passed; hosted CI and hardware integration remain pending.

<a id="m69c-i-prove-multi-session-attested-tls-agreement-and-relay-versus-substitution-matrix"></a>

### M6.9c-i · Prove multi-session attested TLS agreement and relay-versus-substitution matrix

**Archived estimate** · M6 · 18 h retained estimate, actual n/a · agent-parallel

  * Extended `proofs/AttestedSession.v` (175/175 symbols closed) with multi-session strand/trace agreement, `ByteForwardingRelay` versus substitution separation, and the 5-cell compromise matrix. Verified at merge `dc36f040` (from lane commit `4b86605d`) under strict Rocq 9.3.0 compilation across all 19 `.v` files and `rocqchk` (`Axioms: <none>`). Wire-level implementation and runtime integration remain open under `M6.9c-ii`.

Calibration: retained estimate 18 h (range 12–24 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local strict Rocq compilation and `rocqchk` passed; hosted proof CI and wire-runtime integration remain pending.

<a id="post-m10a-i-prove-pinisni-composition-adaptive-equivalence-and-transition-separation-in-coq"></a>

### Post-M10a-i · Prove PINI/SNI composition, adaptive equivalence and transition separation in Coq

**Archived estimate** · M8–M10 · 16 h retained estimate, actual n/a · agent-parallel

  * Extended `proofs/ProbingModel.v` (4,915 lines; 381 symbols, 369/369 `Closed under the global context`, 8/8 record witnesses) with glitch-robust PINI/SNI composition (`linear_gadget_is_pini`, `pini_seq_compose`, `pini_par_compose`, `sni_ni_compose`, `ni_sni_compose`, `StrongPINI`), `fixed_implies_adaptive_probing_secure`, `adaptive_d_share_hides_secret`, and `diff_only_misses_register_reuse_that_pair_catches`. Verified at merge `dc36f040` (from lane commit `09b9f7a9`) under strict Rocq 9.3.0 and `rocqchk` (`Axioms: <none>`). RTL-level leakage/silicon validation remains open under `Post-M10a-ii`.

Calibration: retained estimate 16 h (range 8–24 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local strict Rocq proofs and `rocqchk` passed; hosted cold proof CI and hardware leakage sign-off remain pending.

<a id="post-m10b-i-prove-arbitrary-order-arithmetic-pipeline-security-and-conditional-probability-link"></a>

### Post-M10b-i · Prove arbitrary-order arithmetic pipeline security and conditional probability link

**Archived estimate** · M8–M10 · 20 h retained estimate, actual n/a · agent-parallel

  * Extended `proofs/ArithmeticComposition.v` (2,284 lines; 205/205 closed) with arbitrary-order prime-field operations and pipeline hiding, `preimage_cardinality_implies_conditional_probability_equality`, and reused-mask and omitted-barrier refutations. Verified at merge `dc36f040` (from lane commit `347718b6`) under strict Rocq 9.3.0 compilation and `rocqchk` (`Axioms: <none>`). RTL netlist correspondence and silicon TVLA remain open under `Post-M10b-ii`.

Calibration: retained estimate 20 h (range 8–32 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local strict Rocq compilation and `rocqchk` passed; hosted cold proof CI and netlist/hardware checks remain pending.

<a id="post-m10c-i-prove-arbitrary-order-domhpc-boolean-masking-for-aes-s-box-and-keccak-chi"></a>

### Post-M10c-i · Prove arbitrary-order DOM/HPC Boolean masking for AES S-box and Keccak chi

**Archived estimate** · M8–M10 · 24 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/BooleanComposition.v` (8,148 lines; 329 symbols, 326/326 closed, 2/2 record witnesses) defining `gf2_sharing`, arbitrary-order glitch-robust DOM/HPC AND and linear gadgets, DAG composition (`BoolCircuit`), exhaustive 256-byte FIPS 197 AES S-box and Keccak chi equivalence with arbitrary-order `t`-PINI security, and barrierless/reused-randomness refutations. Verified at merge `dc36f040` (from lane commit `09b9f7a9`) under strict Rocq 9.3.0 compilation and `rocqchk` (`Axioms: <none>`). Netlist extraction and hardware validation remain open under `Post-M10c-ii`.

Calibration: retained estimate 24 h (range 12–36 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local strict Rocq compilation and `rocqchk` passed; hosted cold proof CI and RTL/silicon verification remain pending.

<a id="post-m10d-i-prove-r-17-058d-single-fault-effective-versus-share-confined-reduction-in-coq"></a>

### Post-M10d-i · Prove R-17-058d single-fault effective-versus-share-confined reduction in Coq

**Archived estimate** · M8–M10 · 20 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/CombinedReduction.v` (1,525 lines; 93 declarations, 4/4 closed record witnesses) and `tools/tests/test_combined_reduction.py` (5/5 oracle and structural cases passing on Windows and WSL), proving the R-17-058d single-fault effective-versus-share-confined reduction (`combined_single_fault_reduction`, `combined_reduction_preserves_unreduced_order`) at unreduced probing order `d` over `ProbingModel.v` with parametric positive witnesses and cross-share, unwithheld-token, and weakened-order refutations. Verified at merge `03a1439c` (from lane commit `70b8d4ce`) under strict Rocq 9.3.0 compilation and `rocqchk -silent -o` (`Axioms: <none>`). U-19 binary detection and masked netlist countermeasure joins remain open under `Post-M10d-ii`.

Calibration: retained estimate 20 h (range 10–30 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, and host/WSL oracle checks passed; hosted proof CI remains user-managed.

<a id="m62c-i-realize-bounded-gc-free-c17-witness-evidence-parser-quorum-and-transition-validator"></a>

### M6.2c-i · Realize bounded GC-free C17 witness-evidence parser, quorum and transition validator

**Archived estimate** · M6 · 14 h retained estimate, actual n/a · agent-parallel

  * Authored GC-free C17 `witness-validator/` (`vos_witness_validator.h`, `witness_validator.c`, `test_witness_validator.c`, `README.md`) and `tools/tests/test_witness_validator_c.py` implementing canonical `VOSWTP01`/`VOSWTC01`/`VOSWIT01`/`VOSWTT01`/`VOSWTR01` wire parsing, `2 * K > N + f` quorum intersection, continuous terminal epoch transitions, authenticated rebootstraps, and byte-identical pin immutability on refusal. Verified at merge `877c65de` (from lane commit `5eb0a50c`) with `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (15/15 compiled behavioral mutants killed, 0 stillborn), and `test_witness_validator_c` (3/3 passing in WSL). CompCert-C/VST refinement and purecap target integration remain open under `M6.2c-ii`.

Calibration: retained estimate 14 h (range 10–18 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local C17 compilation, ASan/UBSan test execution, and compiled mutant testing passed; hosted Host/Guest CI remains pending.

<a id="m69a-i-realize-bounded-gc-free-c17-attested-tls-wire-codec-broker-seam-and-appraiser"></a>

### M6.9a-i · Realize bounded GC-free C17 attested TLS wire codec, broker seam and appraiser

**Archived estimate** · M6 · 12 h retained estimate, actual n/a · agent-parallel

  * Authored GC-free C17 `attested-tls/` (`vos_attested_tls.h`, `attested_tls.c`, `test_attested_tls.c`, `README.md`) and `tools/tests/test_attested_tls_c.py` implementing canonical `VOSATLC1`/`VOSATLE1`/`VOSATLR1`/`VOSATLP1` codecs, protected local quote issuance without caller-supplied exporters, single-attempt `FRESH -> WAITING -> OPEN -> CLOSED` appraisal, spent context/nonce history, and software vs. origin-scoped unit policies. Verified at merge `db4e7655` (from lane commit `90c50b02`) with `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, `gcc -fsanitize=address,undefined` (14/14 compiled behavioral mutants killed, 0 stillborn), and `test_attested_tls_c` (4/4 passing in WSL). Admitted TLS 1.3 stack integration and protected traffic-key custody remain open under `M6.9a-ii`.

Calibration: retained estimate 12 h (range 8–16 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local C17 compilation, ASan/UBSan test execution, and compiled mutant testing passed; hosted Host/Guest CI remains pending.

<a id="q47-i-prove-callback-safety-and-holder-retirement-predicates-and-build-source-boundary-audit"></a>

### Q47-i · Prove callback-safety and holder-retirement predicates and build source boundary audit

**Archived estimate** · Q · 10 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/RuntimeBoundary.v` (79 declarations, 7/7 closed record witnesses, 7 concrete refutations), `tools/vos/runtime_boundary.py`, and `tools/tests/test_runtime_boundary.py` proving callback-safety and multi-class holder retirement predicates and extracting a source-derived boundary inventory across active target C components with zero forbidden unwind/runtime symbol findings. Verified at merge `9bf32009` (from lane commit `77c04bc5`) under strict Rocq 9.3.0 and `rocqchk -silent -o` (`Axioms: <none>`), 12/12 adversarial controls, 23/23 seeded defects killed, and `test_runtime_boundary` (6/6 passing on Windows and WSL). Linked native purecap closures, TAL/certifying-Rust joins, and target execution remain open under `Q47-ii`.

Calibration: retained estimate 10 h (range 6–14 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, source boundary scan, and host/WSL checks passed; hosted Host/Guest CI remains pending.

<a id="q42a-i-prove-backupobject-v1-canonicity-and-realize-bounded-gc-free-c17-backup-service"></a>

### Q42a-i · Prove BackupObject-v1 canonicity and realize bounded GC-free C17 backup service

**Archived estimate** · Q · 26 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/BackupObject.v` (2,196 lines; 11/11 closed record witnesses, whole-language round-trip and canonicity proofs for `RecoverySecret-v1` and `BackupObject-v1`, `ExportView` exclusion, zero-write pre-staging restore invariants, and §5 Fresh denial) and GC-free C17 `backup/` (`vos_backup.h`, `backup.c`, `test_backup.c`, `README.md`) plus `tools/tests/test_backup_service.py`. Verified at merge `c7febc25` (from lane commit `403bfd87`) under strict Rocq 9.3.0 and `rocqchk -silent -o` (`Axioms: <none>`), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes`, `gcc -fsanitize=address,undefined` (12/12 compiled behavioral mutants killed including `backup-export-reads-fresh`, 0 stillborn), and `test_backup_service` (5/5 passing in WSL). Narcissus U-14 lowering and M5.3d-ii purecap crash-cut target integration remain open under `Q42a-ii`.

Calibration: retained estimate 26 h (range 18–34 h); actual execution time recorded as `n/a · agent-parallel` in the agent-parallel series; excluded from the human fit.

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, C17 ASan/UBSan execution, and compiled mutant checks passed; hosted Host/Guest CI remains pending.

<a id="q42c-i-mechanize-migrationsession-mutual-attestation-root-confirmation-and-relay-matrix-in-coq"></a>

### Q42c-i · Mechanize MigrationSession mutual attestation, root confirmation and relay matrix in Coq

**Archived estimate** · Q · 27 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/MigrationSession.v` (3,469 lines; 5 inductives, 15 records with 15/15 closed `witness_<R>` terms, 130 definitions/fixpoints, 26 theorems, 21 lemmas, and 12 examples) and `tools/tests/test_migration_session.py` (`INDEPENDENT_CASES = True`, 13/13 passing on Windows and WSL), proving `migration_transfer_agreement`, `migration_publish_agreement`, `enrollment_key_wrap_agreement`, `enrollment_role_cannot_authorize_transfer`, `transfer_uses_volatile_buffer_only_and_zero_storage`, `close_clears_volatile_buffers_and_revokes_authority`, `failed_prepare_or_publish_preserves_current_profile`, `any_step_preserves_zero_retained_migration_objects`, `root_confirmation_requires_mutual_appraisal`, `post_restart_context_or_nonce_reuse_is_refused`, `transparent_relay_preserves_agreement_without_key_authority`, `parallel_session_substitution_is_refused`, inhabited positive migration/enrollment trace soundness, and explicit compromise/refusal witnesses across all §6 cases and six explicit premises. Verified at merge `0f6089cf` (from lane commit `29b57cd1`) under strict Rocq 9.3.0 compilation (1.91 s, empty stderr), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context`), `proofs headers --file proofs/MigrationSession.v`, and `test_migration_session`. Canonical migration descriptor lowering, cryptographic reduction over the M6.9/U-20 foundation, and target protocol/enrollment/custody integration remain open under `Q42c-ii`.

Calibration: `Q42c` (72 h, range 48–96 h, Class X) split into `Q42c-i` (retained estimate 27 h, range 18–36 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q42c-ii` (45 h, range 30–60 h, Class X).

Landed: Tier A. Local strict Rocq compilation, `rocqchk`, assumption closure, proof header check, and host/WSL `test_migration_session` passed; hosted cold proof CI and target/foundation integration remain pending.

<a id="q42b-i-prove-trusted-screen-witness-scoping-and-realize-c17-backupmigration-screen-module"></a>

### Q42b-i · Prove trusted-screen witness scoping and realize C17 backup/migration screen module

**Archived estimate** · Q · 12 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/BackupTrustedScreen.v` (915 lines; 57 declarations: 3 inductives, 5 records with 5/5 closed `witness_<R>` terms, 2 fixpoints, 26 definitions, 4 lemmas, 13 theorems, 4 examples), bounded GC-free C17 `trusted-screen/` (`vos_trusted_screen.h`, `trusted_screen.c`, `test_trusted_screen.c`, `README.md` linking `backup/src/backup.c` and `storage/src/crypto_core.c`), and `tools/tests/test_backup_trusted_screen.py` (`INDEPENDENT_CASES = True`, 3/3 host and 4/4 WSL cases passing). Proves live primary-credential and trusted-path gating, one-time `RecoverySecret-v1` display with mandatory buffer zeroization on every exit (`Complete`/`Cancel`/`Lock`/`Fault`), explicit `R-17-054a` and restore discard/freshness caveats, non-truncated migration root confirmation, and HMAC-authenticated one-use consent witnesses expiring on lock/restart/profile/plan changes. Verified at merge `5e9144fc` (from lane commit `9b43fb49`) under strict Rocq 9.3.0 compilation (zero stderr), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` on all 21 statements), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes`, and `gcc -fsanitize=address,undefined` (12/12 compiled behavioral mutants killed, 0 stillborn). Live trusted-consent UI integration, credential/unlock service wiring, and purecap target execution remain open under `Q42b-ii`.

Calibration: `Q42b` (20 h, range 14–26 h, Class I) split into `Q42b-i` (retained estimate 12 h, range 8–16 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q42b-ii` (8 h, range 6–10 h, Class I).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_backup_trusted_screen` passed; hosted Host/Guest CI and live trusted-path wiring remain pending.

<a id="m69b-i-prove-attested-custody-bridge-and-realize-bounded-c17-session-custody-vault"></a>

### M6.9b-i · Prove attested custody bridge and realize bounded C17 session-custody vault

**Archived estimate** · M6 · 12 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/AttestedCustodyBridge.v` (1,597 lines; 105 declarations: 11 records with 11/11 closed `witness_<R>` terms, 2 inductives, 67 definitions/fixpoints, 25 theorems/lemmas/examples), bounded GC-free C17 `session-custody/` (`vos_session_custody.h`, `session_custody.c`, `test_session_custody.c`, `README.md` linking `attested-tls/src/attested_tls.c` and `storage/src/crypto_core.c`), and `tools/tests/test_attested_custody_bridge.py` (`INDEPENDENT_CASES = True`, 2/2 host and 3/3 WSL cases passing). Formalizes protected crypto-core TLS context lookup into `CredentialHandles.authorize_and_charge`, concrete-to-`AttestedSession` forward simulation, A-to-B-to-A spent-context refusal, and monotonic teardown invalidation. The bounded C vault exercises protected lookup with a 32-byte HMAC channel-binding fixture. The live TLS stack must supply the RFC 9266 exporter. Verified at merge `8e32daf9` (from lane commit `c5caa052`) under strict Rocq 9.3.0 compilation (zero stderr), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` on all 25 statements), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, and `gcc -fsanitize=address,undefined` (13/13 compiled behavioral mutants killed, 0 stillborn). Live admitted TLS 1.3 stack handshake/exporter wiring and purecap target execution remain open under `M6.9b-ii`.

Calibration: `M6.9b` (24 h, range 16–32 h, Class X) split into `M6.9b-i` (retained estimate 12 h, range 8–16 h; `actual n/a · agent-parallel`, excluded from the human fit) and `M6.9b-ii` (12 h, range 8–16 h, Class X).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_attested_custody_bridge` passed; hosted Host/Guest CI and live TLS 1.3 integration remain pending.

<a id="m610-i-prove-trusted-path-generation-mint-and-offline-inclusion-and-build-c17-coordinator"></a>

### M6.10-i · Prove trusted-path generation mint and offline inclusion and build C17 coordinator

**Archived estimate** · M6 · 16 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/DeviceGeneration.v` (1,157 lines; 123 declarations: 21 records/inductives with 16/16 closed `witness_<R>` terms, 81 definitions/fixpoints, 15 theorems, 3 lemmas, 3 examples), bounded GC-free C17 `device-generation/` (`vos_device_gen.h`, `device_gen.c`, `test_device_gen.c`, `README.md` linking `storage/src/crypto_core.c`), and `tools/tests/test_device_generation.py` (`INDEPENDENT_CASES = True`, 2/2 host and 3/3 WSL cases passing). Formalizes `R-13-027b` trusted-path mint ordering and all three adverse mint refusals, `R-11-018` composition-mode entry/exit, `R-13-023b` offline closure provenance (refusing unlogged fetched objects), `R-13-028` fixed-package reuse with fresh concrete TAL/global checks within `R-06-015a` budgets, and A/B transactor rollback. Verified at merge `64a1f176` (from lane commit `0954312e`) under strict Rocq 9.3.0 compilation (zero stderr), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` on all 21 statements), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, and `gcc -fsanitize=address,undefined` (13/13 compiled behavioral mutants killed, 0 stillborn). Live M1.10/M6.2a/M6.3a/M5.4 target integration and occupancy measurement remain open under `M6.10-ii`.

Calibration: `M6.10` (30 h, range 18–42 h, Class I) split into `M6.10-i` (retained estimate 16 h, range 10–22 h; `actual n/a · agent-parallel`, excluded from the human fit) and `M6.10-ii` (14 h, range 8–20 h, Class I).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_device_generation` passed; hosted Host/Guest CI and live target integration remain pending.

<a id="s6-i-prove-deterministic-replay-record-invariants-and-realize-bounded-c17-recorderverifier"></a>

### S6-i · Prove deterministic-replay record invariants and realize bounded C17 recorder/verifier

**Archived estimate** · S · 16 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/ReplayRecord.v` (1,418 lines; 124 declarations: 11 records with 11/11 closed `witness_<R>` terms, 56 proof statements—19 theorems, 21 lemmas, 16 examples—and 7 `discharges` annotations), bounded GC-free C17 `replay/` (`vos_replay_record.h`, `replay_record.c`, `test_replay_record.c`, `README.md` linking `storage/src/crypto_core.c`), and `tools/tests/test_replay_record_c.py` (`INDEPENDENT_CASES = True`, 2/2 host and 3/3 WSL cases passing). Proves closed four-source classification, monotonic `(slot, core, retire, ordinal)` coordinates, pre-invocation worst-case capacity reservation, sticky failure latching, independent binding/count validation, and strict demand-cursor replay semantics. Verified at merge `aa86da25` (from lane commit `a96048d4`) under strict Rocq 9.3.0 compilation (zero stderr), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` on all 56 statements), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, and `gcc -fsanitize=address,undefined` (12/12 compiled behavioral mutants killed, 0 stillborn). Public-source adapters, RoT sealing/writer integration, and complete-machine replay remain open under `S6-ii`.

Calibration: `S6` (30 h, range 18–42 h, Class I) split into `S6-i` (retained estimate 16 h, range 10–22 h; `actual n/a · agent-parallel`, excluded from the human fit) and `S6-ii` (14 h, range 8–20 h, Class I).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_replay_record_c` passed; hosted Host/Guest CI and operational adapters remain pending.

<a id="q34d-i-prove-compositional-yield-bound-lowering-and-build-cfg-reaction-cost-verifier"></a>

### Q34d-i · Prove compositional yield-bound lowering and build CFG reaction-cost verifier

**Archived estimate** · Q · 18 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/YieldBound.v` (1,885 lines; 127 top-level declarations, 169 compiled symbols, 6 records with 6/6 closed `witness_<R>` terms, 66 theorems/lemmas), `tools/vos/yield_bound.py` (881 lines), and `tools/tests/test_yield_bound.py` (`INDEPENDENT_CASES = True`, 7/7 passing on Windows and WSL). Formalizes CFG poll-site placement on back-edges and recursive entries, strip-mining, sink-before-yield lowering on `switch-requested`, compositional `FnCostTriple` `(entry_to_first_poll, poll_to_poll, last_poll_to_exit)` call-inlining soundness, invocation-gap bounds bridging `ElasticDomain.invocation_gaps_bounded`, and `TAL-014` expressiveness separation. Verified at merge `305abeff` (from lane commit `efd0a878`) under strict Rocq 9.3.0 compilation (zero stderr), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` across all 169 symbols), `typecheck`, and `test_yield_bound`. Certifying-toolchain pass integration and measured demonstration overhead remain open under `Q34d-ii`.

Calibration: `Q34d` (32 h, range 20–44 h, Class I) split into `Q34d-i` (retained estimate 18 h, range 12–24 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q34d-ii` (14 h, range 8–20 h, Class I).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, `typecheck`, and host/WSL `test_yield_bound` passed; hosted Host/Guest CI and native toolchain integration remain pending.

<a id="q32b-i-prove-semantic-checkpoint-and-lockunlock-recovery-and-build-c17-slate-pilot"></a>

### Q32b-i · Prove semantic checkpoint and lock/unlock recovery and build C17 slate pilot

**Archived estimate** · Q · 22 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/SemanticCheckpoint.v` (1,288 lines; 99 declarations: 6 records with 6/6 closed `witness_<R>` terms, 5 inductives, 58 definitions, 15 theorems, 15 examples), bounded GC-free C17 `checkpoint/` (`vos_checkpoint.h`, `checkpoint.c`, `test_checkpoint.c`, `README.md` linking `storage/src/crypto_core.c`), and `tools/tests/test_semantic_checkpoint.py` (`INDEPENDENT_CASES = True`, 1/1 host and 2/2 WSL cases passing). Proves semantic-only checkpoint exclusions, A/B transactional crash-cut preservation across every swap phase, lock/unlock current-grant recovery without tagged or session authority resurrection, and full `Roots` reuse-barrier enforcement across editor and image-workspace slate exchanges. Verified at merge `dd6758c1` (from lane commit `379cc389`) under strict Rocq 9.3.0 compilation (zero stderr), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` on all 30 statements), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, and `gcc -fsanitize=address,undefined` (14/14 compiled behavioral mutants killed, 0 stillborn). Live M4.4/R2 target barrier joins and executable target traces remain open under `Q32b-ii`.

Calibration: `Q32b` (48 h, range 24–72 h, Class X) split into `Q32b-i` (retained estimate 22 h, range 12–32 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q32b-ii` (26 h, range 12–40 h, Class X).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_semantic_checkpoint` passed; hosted Host/Guest CI and live target barrier joins remain pending.

<a id="q34f-i-prove-wasm-application-host-lifecycle-and-build-c17-engine"></a>

### Q34f-i · Prove Wasm application host lifecycle and build C17 engine

**Archived estimate** · Q · 42 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/WasmAppHost.v` (74 top-level declarations: 11 records with 11/11 closed `witness_<R>` terms, 13 theorems, 2 helper lemmas, 3 examples, 16 `discharges` claims), bounded GC-free C17 `wasm-host/` (`vos_wasm_host.h`, `wasm_host.c`, `test_wasm_host.c`, `README.md` linking `storage/src/crypto_core.c`), and `tools/tests/test_wasm_host.py` (`INDEPENDENT_CASES = True`, 2/2 host and 3/3 WSL cases passing). Formalizes canonical bundle/closure validation (`Prepare` executing no start function or grants), clear-group `Launch` without path-as-authority, binding-scoped `InvokeImport` without fixed-tier capability export, pre/post-commit transactional `Replace`, sweep-before-reuse `Cancel`/`Close`, HMAC-authenticated `Restore` without resurrected grants or session keys, and epoch non-wrap. Verified at merge `4640ec72` (from lane commit `00d2f089`) under strict Rocq 9.3.0 compilation (zero warnings/errors), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` on all 18 statements), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, and `gcc -fsanitize=address,undefined` (14/14 compiled behavioral mutants killed, 0 stillborn). Integration with Q34g's Core 3.0 interpreter, Q34h's resident producer, Q34d's native yields, and composed target measurements remain open under `Q34f-ii`.

Calibration: `Q34f` (132 h, range 84–180 h, Class I) split into `Q34f-i` (retained estimate 42 h, range 28–56 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q34f-ii` (90 h, range 56–124 h, Class I).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_wasm_host` passed; hosted Host/Guest CI and Core 3.0 engine integration remain pending.

<a id="q41a-i-prove-environmental-sensor-topology-and-build-c17-fail-stop-controller"></a>

### Q41a-i · Prove environmental sensor topology and build C17 fail-stop controller

**Archived estimate** · Q · 24 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/EnvironmentalSensors.v` (120 declarations: 3 inductives, 15 records with 15/15 closed `witness_<R>` terms, 73 definitions, 6 fixpoints, 11 theorems, 10 lemmas, 2 examples), bounded GC-free C17 `env-sensors/` (`vos_env_sensors.h`, `env_sensors.c`, `test_env_sensors.c`, `README.md`), and `tools/tests/test_env_sensors.py` (`INDEPENDENT_CASES = True`, 2/2 host and 3/3 WSL cases passing). Formalizes the four sensor families, total `rails(P)`/`clocks(P)`/datapath/logic-tier topology coverage across `RoT`, both S-class lockstep instances, and all islands, acyclic non-self-justifying monitor dependency graphs, immutable field inequalities, software-unmaskable RoT latches, immediate direct RoT watchdog bites, table-authorized gate intervals, power-loss reset holds, and closed attested event records. Verified at merge `01bf7bd5` (from lane commits `ca188ef0`/`1dc5a5c5`) under strict Rocq 9.3.0 compilation (zero stderr), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context`), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, and `gcc -fsanitize=address,undefined` (15/15 compiled behavioral mutants killed, 0 stillborn). Process-specific analog cell integration, elaborated RTL/cell boundary wiring, M3 firmware wiring, and Q6a supply gating remain open under `Q41a-ii`.

Calibration: `Q41a` (70 h, range 40–100 h, Class X) split into `Q41a-i` (retained estimate 24 h, range 16–32 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q41a-ii` (46 h, range 24–68 h, Class X).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_env_sensors` passed; hosted Host/Guest CI and analog/RTL cell integration remain pending.

<a id="q34e-i-prove-desktop-focus-dispatch-bound-exhaustion-ladder-and-slot-geometry"></a>

### Q34e-i · Prove desktop focus dispatch bound, exhaustion ladder and slot geometry

**Archived estimate** · Q · 12 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/DesktopAdmission.v` (1,488 lines; 144 declarations: 8 records with 8/8 closed `witness_<R>` terms, 44 theorems/lemmas, 9 `discharges` claims), `tools/vos/desktop_admission.py` (894 lines), and `tools/tests/test_desktop_admission.py` (`INDEPENDENT_CASES = True`, 8/8 passing on Windows and WSL). Formalizes `R-08-047d` pool exhaustion-ladder invariants (floor reservation, focused/protected flags, LRU eligible background hibernation, reuse barrier, clean ceiling refusal), `R-07-037g` minimum-share admission and `R-11-006c` focus dispatch bounds over an eight-member desktop roster with a build member, and `R-11-022a` offline slot-geometry comparison refuting shorter-visit-period candidates whose added switch/tail overhead worsens service. Verified at merge `e7ec9c61` (from lane commit `95974c63`) under strict Rocq 9.3.0 compilation (zero diagnostics), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` across all 144 symbols), `typecheck`, and `test_desktop_admission`. Live composed-image target measurements and exhaustion campaigns remain open under `Q34e-ii`.

Calibration: `Q34e` (36 h, range 18–54 h, Class X) split into `Q34e-i` (retained estimate 12 h, range 6–18 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q34e-ii` (24 h, range 12–36 h, Class X).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, `typecheck`, and host/WSL `test_desktop_admission` passed; hosted Host/Guest CI and live target measurements remain pending.

<a id="q32c-i-prove-workflow-preset-catalog-mode-graph-and-reclamation-economics"></a>

### Q32c-i · Prove workflow preset catalog, mode graph and reclamation economics

**Archived estimate** · Q · 9 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/WorkflowPresets.v` (131 declarations, 282 native inventory symbols: 10 records with 10/10 closed `witness_<R>` terms, 16 theorems, 17 lemmas, 3 examples), `tools/vos/workflow_presets.py`, and `tools/tests/test_workflow_presets.py` (`INDEPENDENT_CASES = True`, 9/9 passing on Windows and WSL). Formalizes all six workflow preset recipes, explicit reachable `PowerMode`/`PresetRecipe`/`FocusRung` transition graphs (refusing Cartesian assumptions), standing-service preservation, exact steady/transition peak byte ledgers with `Reusable`-gated overlap credits, `FrozenResident`/`SemanticHibernation`/`FixedPoolReuse` comparisons, and repeated-toggling dwell/quarantine/endurance bounds. Verified at merge `ddf601e3` (from lane commit `ae247335`) under strict Rocq 9.3.0 compilation (zero warnings/errors), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context` across all 282 symbols), `typecheck`, and `test_workflow_presets`. Live composed-roster preset instantiation and target hibernation measurements remain open under `Q32c-ii`.

Calibration: `Q32c` (24 h, range 12–36 h, Class X) split into `Q32c-i` (retained estimate 9 h, range 5–13 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q32c-ii` (15 h, range 7–23 h, Class X).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, `typecheck`, and host/WSL `test_workflow_presets` passed; hosted Host/Guest CI and live composed preset measurements remain pending.

<a id="q9-i-prove-compatibility-successor-generation-workflow-and-build-c17-job-service"></a>

### Q9-i · Prove compatibility successor-generation workflow and build C17 job service

**Archived estimate** · Q · 5 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/CompatibilityWorkflow.v` (99 declarations: 17 records with 17/17 closed `witness_<R>` terms, 20 theorems/lemmas/examples), bounded GC-free C17 `compat-workflow/` (`vos_compat_workflow.h`, `compat_workflow.c`, `test_compat_workflow.c`, `README.md` linking `storage/src/crypto_core.c`), and `tools/tests/test_compat_workflow.py` (`INDEPENDENT_CASES = True`, 2/2 host and 3/3 WSL cases passing). Formalizes all nine explicit-authority operations, `R-02-008` same-generation native execution refusal, all eight `R-08-046` bounded pools and the six-state member lifecycle, complete `ProofCache` identity keying, epoch non-wrap, diagnostic truncation markers, `(candidate_root, test_id, boot_epoch)` result binding, and `R-12-020` external-authenticator decline. Verified at merge `16bbb387` (from lane commits `563bee8f`/`75d2b7cc`) under strict Rocq 9.3.0 compilation, `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context`), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, and `gcc -fsanitize=address,undefined` (16/16 compiled behavioral mutants killed, 0 stillborn). Live two-generation prototype execution and turnaround measurements remain open under `Q9-ii`.

Calibration: `Q9` (14 h, range 8–20 h, Class X) split into `Q9-i` (retained estimate 5 h, range 3–7 h; `actual n/a · agent-parallel`, excluded from the human fit) and `Q9-ii` (9 h, range 5–13 h, Class X).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_compat_workflow` passed; hosted Host/Guest CI and live two-generation measurements remain pending.

<a id="m110-i-prove-resident-toolchain-bounded-pools-and-build-c17-coordinator"></a>

### M1.10-i · Prove resident toolchain bounded pools and build C17 coordinator

**Archived estimate** · M1 · 14 h retained estimate, actual n/a · agent-parallel

  * Authored `proofs/ResidentToolchain.v` (15 inductives, 10 records with 10/10 closed `witness_<R>` terms, 72 definitions/fixpoints, 27 theorems/lemmas, 5 examples; 313 module-local symbols), bounded GC-free C17 `resident-toolchain/` (`vos_resident_tc.h`, `resident_tc.c`, `test_resident_tc.c`, `README.md` linking `storage/src/crypto_core.c`), and `tools/tests/test_resident_toolchain.py` (`INDEPENDENT_CASES = True`, 2/2 host and 3/3 WSL cases passing). Formalizes distribution-route license screening, closure audits requiring named sub-ports over `unsafe` exceptions, bounded resumable `R-08-046` pass activations with non-execute outputs, `ReadingA`/`ReadingB` and `R-08-014`/`R-08-018a` pool-sharing checks, and host-vs-device bootstrap reproduction receipts preserving `R-06-014` De Bruijn root relocation. Verified at merge `07e23907` (from lane commit `2b474277`) under strict Rocq 9.3.0 compilation (zero diagnostics), `rocqchk -silent -o` (`Axioms: <none>`), `Print Assumptions` (`Closed under the global context`), `clang -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -pedantic`, and `gcc -fsanitize=address,undefined` (14/14 compiled behavioral mutants killed, 0 stillborn). Native purecap compiler/prover porting and live M6.10 self-build admission remain open under `M1.10-ii`.

Calibration: `M1.10` (40 h, range 24–56 h, Class X) split into `M1.10-i` (retained estimate 14 h, range 8–20 h; `actual n/a · agent-parallel`, excluded from the human fit) and `M1.10-ii` (26 h, range 16–36 h, Class X).

Landed: Tier A. Local strict Rocq proofs, `rocqchk`, assumption closure, C17 ASan/UBSan execution, compiled mutant checks, and host/WSL `test_resident_toolchain` passed; hosted Host/Guest CI and native resident porting remain pending.

## Static-memory research

These unpriced research records close bounded local deliverables. The open
implementation, proof and product comparisons remain in the
[research backlog](../../PLAN.md#static-memory-research).

### Define the mathematical and operational baseline

**Archived completion**
**Original landing tier** · unrecorded

The review proved or refuted each disputed implication about payload liveness,
retained authority, legal placement, safe reuse and physical charge. R-08-011
through R-08-014 record the reconciled premises, charged-load bound, laminar
scope and interference predicate. The mode comparison distinguishes per-mode
optima from a common layout and refuses to bind a live destination even with
a dead source. Admitted-program intervals and the qualified reuse gate remain
open. [Baseline disposition](static-memory/baseline.md#baseline-research-disposition) · [Operational interface](static-memory/baseline.md#the-operational-interface-a-producer-must-satisfy) · [Mode-family witnesses](static-memory/modes.md#the-declared-witnesses)

### Build and replay the synthetic capacity corpus and Q5 bridge

**Archived completion**
**Original landing tier** · unrecorded

The replay covers every named synthetic service family with source and manifest
identities, bounded demand and explicit cost assumptions. The bridge identifies
the missing operational inputs for Q5's actual-roster contracts. [Synthetic corpus disposition](static-memory/corpus.md#synthetic-corpus-disposition)

### Validate the finite-trace byte ledger and request diagnostics

**Archived completion**
**Original landing tier** · unrecorded

Independent fixture-tick checks verified disjoint charges and distinguished free
geometry from idle declared slots. Fits and typed refusals retain source
identity, telemetry, cost, reuse and service-contract labels. Target telemetry
and compiled-service cost extraction remain open. [Ledger disposition](static-memory/corpus.md#finite-trace-ledger-disposition)

### Establish exact small-instance oracles

**Archived completion**
**Original landing tier** · unrecorded

Exact enumeration and independent lower-bound and certificate checks establish
optimality within the finite model. The mutation sweep refused placement and
reuse-barrier defects. The optimality checker rejects consistent but suboptimal
certificates. Incomplete searches and stillborn mutants supply no passing
verdict. Capability-format and authority-completion obligations remain at their
implementation boundaries. [Exact replay](static-memory/experiments.md#inputs-and-replay) · [Representability oracle](static-memory/representability.md) · [Span lower bounds](static-memory/scaling.md) · [Mutation sweep](static-memory/mutants.md)

### Establish reproducible synthetic heuristic benchmarks

**Archived completion**
**Original landing tier** · unrecorded

Replay compares heuristics with the exact oracle and Q5 witness, binding checked
spans, lower bounds, gaps and host timings. Exhausted work budgets preserve the
standing plan. Coupled search and actual-roster measurements remain open.
[Benchmark replay and receipt](static-memory/scaling.md#replay-and-receipt)

### Complete the finite frame-service transformation prototype

**Archived completion**
**Original landing tier** · unrecorded

The common service fixture compares retention, phases, early release and bounded
chunks by independent output, erasure, bounds, placement and disjoint-byte
checks. Emitted-program refinement and target alias, capability narrowing,
vectorization and DMA remain separate obligations. [Prototype disposition](static-memory/transformations.md#finite-prototype-disposition)

### Compare intermediate storage at equal arithmetic

**Archived completion**

The [frame interpreter](static-memory/transformations.md#intermediate-storage-comparison)
at `16be8edea` compares full staging, a bounded tile and fusion under the
contract at `30f9740f5`. The [focused tests](../../tools/tests/test_static_memory_transform.py)
passed on Windows. They checked the emitted chunk order, reference results,
erasure and disjoint traffic, including a misclassification that preserved
the total. Tiling can reduce the reservation while retaining both transfers
per pass. Fusion eliminates those transfers in this model. Target register
allocation, bank service, timing and energy remain open.

  * Landed: Tier A.

### Validate the finite reclamation calendar and adversarial envelope

**Archived completion**
**Original landing tier** · unrecorded

Declared retirement budgets and fixed-schedule comparisons gave conditional
reuse bounds, supported by independent byte/tick checks and Q22a refusal
witnesses. Actual holder coverage, admitted workloads, target service rates and
all-executions proofs remain open. [Reclamation disposition](static-memory/reclamation.md#finite-reclamation-research-disposition) · [Envelope replay](static-memory/envelope.md#replay-and-artifact-identity)

### Prove the sharp triangle-free gap threshold

**Archived completion**
**Original landing tier** · unrecorded

The structural argument excludes a packing gap below deletion number three in
triangle-free crossing graphs. The five-cycle witness attains the threshold.
[Threshold proof](static-memory/structure.md#a-sharp-gap-threshold-for-triangle-free-crossing-graphs)

### Replay the explicit gap witness with independent feasibility and optimality checks

**Archived completion**
**Original landing tier** · unrecorded

Two exact solvers and an independent optimality checker replayed the witness.
Cell-wise checked placements show that every proper subfamily attains its own
load, establishing inclusion-minimality for these objects. Minimum object count
over other families remains open. [Witness replay](static-memory/structure.md#a-sharp-gap-threshold-for-triangle-free-crossing-graphs)

### Prove the extent-gcd lattice lemma

**Archived completion**
**Original landing tier** · unrecorded

The lattice argument justifies exact search on extent-gcd coordinates. Focused
checks cover common scaling, capacities between lattice points and incomplete
searches. [Lattice lemma and exact search](static-memory/structure.md#an-exact-search-without-address-enumeration)

### Validate the local research inventory and registered-action replay

**Archived completion**
**Original landing tier** · unrecorded

The inventory and replay check indexed membership, completeness, classification
and document reachability. Focused controls refuse malformed receipts after
successful action exits and retain intentional refusals and incomplete searches
as diagnostics. Publication, independent review, implementation refinements and
measured product comparison remain open. [Local artifact disposition](static-memory/artifact.md#local-artifact-disposition)

## Tooling maintenance

**Change-aware CI selection.** Hosted checks and local fan-out use one classifier for prose, executable Markdown, model, RTL, proof and mixed changes. Focused selection, override and resumption controls and static analysis passed. Full-source Host CI passed at `6ddfd5dc8ab739f6271912f90d32fd7a40862c9d`, and every Guest lane was dispatched for that revision. `ci-scope-20261101-final` recorded the prose-only hosted control. [Host CI](https://github.com/symbiogenesis/FreeHold/actions/runs/41316405666) · [Guest dispatch](https://github.com/symbiogenesis/FreeHold/actions/runs/41317609248) · [Selection contract](../../tools/ci/README.md#change-selection) · [Local handoff contract](../../tools/fanout.md)

### Install dependencies by consumer

**Archived completion**

The [launcher](../../tools/vos/toolenv.py#bootstrap) at `9ab91a0f5` kept Ruff,
ty and Hypothesis in a separate development environment on Windows and
Linux ARM64. The model hooks use their own
locked group. The guest recipe checks at `fbf0c1b6b` reproduced the recipe
with assembler imports disabled. The Ubuntu bootstrap fixtures at
`918bb0982` checked the shared prerequisites and refusal of ambiguous
package status. The [focused simulator](contained-compiler-port-decisions.md#focused-simulator-dependency-for-compiler-replay)
fixtures at `adc92c0b7` accepted offline preparation without the test
archive and required it for the full build.

The [Wasmtime controls](../../tools/wasm-oracle/README.md#wasmtime-trial)
at `784ccdab0` passed on Linux ARM64 against pinned Node with only Wasmtime
installed in the Python environment. The qualification fixture at
`b1ad2de0e` joined synthetic receipts using isolated standard-library Python.
At `ea78ac824` the generated composition reproduced with only binding
digests changed. These checks cover local selection and fixtures. Hosted
qualification and native build results remain open.

  * Landed: Tier A.

### Development dependencies and independent checks

**Archived completion**

The 2026-12-27 integration uses the [reviewed inputs](../../THIRD-PARTY.md)
under the scope fixed at `83a4d2929`. The
[Hypothesis tests](../../tools/README.md#generated-host-tests) at `cbd5a6c37`
passed on Windows ARM64. They check ordered schema diagnostics and proof
reuse after package or policy changes, failed commits and stale restoration.
Wheel resolution covered the supported Windows and Linux architectures.

The [release and advisory checks](../../tools/README.md#release-assembly-and-dependency-advisories)
at `dc1e35346` and `775e65c82` accepted a valid stage and rejected a malformed
SBOM even with an agreeing producer and manifest. Offline reference and
missing or changed schema controls passed. The
[sampling controller](../../tools/ci/census_benchmark.py#profile_candidate)
at `f1e1231fa` passed the small transport and mocked process tests and
the workflow passed actionlint. The absent control emission prevents native
profiling. This result supplies no timing or hosted verdict.

The [RV64 controls](../assurance/encoding-validation.md#standard-rv64-controls)
at `d51c0d03b` detected valid encodings of unintended instructions and
matched the selected UnifiedDB wheel. The [Yosys fixture](../assurance/rtl-cosimulation-harness.md#formal-front-end-candidate)
at `20f96993b` reached the cover and detected a flipped arithmetic result
and an omitted assumption on Linux ARM64. Full-core elaboration remains open.

The [isolated Rocq trials](../assurance/proof-reuse/rocq-trials.md)
recorded at `781f96de1` include focused recursive kernel checks and OCaml
examples at the unsigned addition boundary and on matching and mismatched
branch types. Rocq Bottom required direct compilation. The rocq-partial
example loaded functional extensionality in the wider context. The
[checker comparisons](../assurance/proof-reuse/languages.md#checker-and-conversion-candidates)
establish no replacement or change to the locked proof environment.

  * Landed: Tier A.

### Dependency API maintenance

**Archived completion**

The 2026-12-14 maintenance uses the existing dependency pins. Python lazy
imports, immutable mappings and streamed execution replace import tables,
mutable backing copies and test-specific paths at `d84dd3e57` and `7ff934906`.
Git reads use checked NUL-framed batches, Windows path checks share the
standard device-name rules and interrupted workflow recovery searches a
bounded run history at `a65c00477`. The YAML composer, descriptor locks,
checker argument files and structured diagnostics at `07c18c642` retain
source marks, contention refusal, indexed targets and ordered findings.

Focused controls exercised first use, malformed and binary blobs, path
refusals, lock contention, YAML directives and checker failures. Workflow
recovery used simulated responses. The opam switch environment and CMake
extraction controls at `3cac5d122` exercised real switch overlays and refused
partial archives. Native fixtures at that revision and `0b697923c` checked
ELF entry, segment bytes, zero fill, symbols, invalid images and exact GMP
conversion at zero, the high bit and the unsigned 64-bit limit. Negative and
overflowing configuration integers now fail. Both fixtures passed address
and undefined-behavior sanitizers. Full host and guest acceptance remains
with hosted CI.

  * Landed: Tier A.

### Python validation consistency

**Archived completion**

The 13 December 2026 batch `py-review-9a2b` shares the register's source
locations across co-read and the woven view. At `31a49022b` all live pairs
matched the existing ledger. Focused Windows tests covered adjacent entries,
code examples, damaged ledgers and atomic publication. The reference and
provenance controls at `c2f79e643` and `a04cadb3f` cover conditional Python
declarations, mixed licence pointers, complete target names and binding cells.
The synthesis reader checks the curated literal forms.

The CI and schema fixtures at `209707295` cover unavailable comparisons and
conjunctive declarations. Source manifest controls at `61f9a1a8e` cover order,
short reads and late failures. Optimized Python probes at `25c11b324` retained
their refusal checks.

The [native IR reader](../../tools/vos/holdfast_native_ir.py#verify_active)
at `aa1b50324` binds the historical producers across the excluded profile
rename and the RVY comparison update in `7d7f1ea53` and `361771847`. The
[Q35 reader](../../tools/vos/holdfast_q35.py#verify_reader_sources) at
`f6d074476` checks the complete source maps before and after isolating the
unchanged requirement grammar. Offline controls refused substituted profile
editions, partial manifests and changed grammar bytes. The retained records
are unchanged. Native replay and hosted verdicts remain separate.

Landed: Tier A.

### Repeated validation work

**Archived completion**

On 4 December 2026 the local batch `pure-wins-20261204` preserves the existing
checks while removing repeated work:

- `2829573b` shares unchanged C translation units and mutation execution in
  five native suites. The source inventory gives 139 redundant compilations
  removed per combined run, with all 57 mutants compiled and detected in the
  focused WSL runs (20 cases). The Windows harness passed six cases.
- `4ea3c117` selects the original RVFI carry samples without constructing
  discarded complete traces or continuation changes. All 31 RTL trace cases
  passed, and 224 sampled mutation inputs and verdicts matched the predecessor
  over four site budgets. `a1bc7936` shares Verilator build and run mechanics.
  Seven fixture comparisons matched commands, logs, output and exit status.
  The pinned native Verilator was unavailable for the width check.
- `65e05f88` batches the HoldFast Git object maps in all three replay scopes.
  Both 38-entry sides of the retained Q35 comparison match the local Git
  database with one inventory invocation per side. Seventeen HoldFast cases
  passed, including missing and unusual paths, object types and batching.
  `6fb3636a` binds the archived kernel-clock driver to its producing report;
  its two focused cases passed.
- `0183eb74` moves the existing uniform-domain proof into ProbingModel and
  derives the weaker theorem. Both affected modules and their local
  dependencies compiled at the base and candidate on locked Rocq 9.3.0.
  The 824 existing elaborated declarations agree. The comparison names only
  the added `ProbingModel.share_domain_separated_is_strong_pini`.
  The new theorem and its ordinary PINI corollary are closed under the global
  context. Focused reading SHA-256 values are
  `a4a1124e4883e311ddd79bfb90461e9bf9bf6b26a9dfed9c60580db83083a368`
  (base) and `fdfb381e7296b1d71cb1b18049b456669d128322a2a6fb26ad4aacd97d057172`
  (candidate).
- `ce6373b1` shares measurement input reads and passes the fingerprinted
  declaration snapshot to ring analysis. Sixteen allocation and sixteen ring
  measurement cases passed, including changed declaration and read failure
  controls. The shared capture contract calls for one installed workload run
  when both observation windows coincide, with independent report identities
  and verdicts. The real M7.1 roster and its captures remain due.

Hosted Host CI, cold Guest CI, full elaborated reading comparison and paired
hosted performance evidence remain pending. No elapsed-time saving or revised
estimate is inferred from the source counts.
[Proof structure contract](contracts/proof-structure.md#share-domain-proof-reuse)
· [Roster measurement contract](contracts/roster-measurement.md#shared-capture-boundary)
· [Tool performance contract](../../tools/performance.md)

Landed: Tier A.

### Validation work and memory reduction

**Archived completion**

On 6 December 2026, the local batch `pure-wins-20261206` removes duplicate
validation work without changing the checked populations:

- `af4efc61` applies the existing archive worker budget to both scan routes,
  preventing nested pools in explicitly single-worker selftest processes.
  `3a55524c` shares the immutable matcher plan instead of projecting a second
  configuration and preparing it again per small archive. Five fixture worker
  requests needed no further matcher preparation. `32f5d9d4` stops speculative
  parallel submission when complete sequential replay is required: the
  early-hit fixtures submit four of the former 55 chunks, while an absence
  still submits all 55. Pending tasks drain before shared-memory release; the
  same complete replay decides the late-corruption fixture. All 14 focused
  archive-prescan cases pass, including actual Windows spawn and shared memory.
- `d094e596` keeps identities for ordinary retained files and keeps raw bytes
  only for manifests or possible gzip members. At base `84f036d6` the indexed
  evidence population (excluding its guide) comprised 2,696 files with
  176,542,153 payload bytes; 80,785,775 bytes across 2,268 files no longer need
  to remain resident after hashing. These are source inventory counts, not a
  peak-memory measurement. `8023a79b` resolves each shared bundle root once
  per invocation while still resolving every member. The base's 151 manifests
  with 2,281 member entries need 2,432 rather than 6,843 manifest-join
  resolutions; the four-member fixture confirms seven rather than 14 total
  resolves including citation scanning, with six identity comparisons.
  All 12 host sandbox fixtures pass, including malformed and empty payloads,
  encoding-independent names and containment controls.
- `287a7a92` hashes model dependency members during the initial forward
  gzip traversal rather than rewinding for a second traversal, retaining
  authenticated snapshot bytes, limits, refusal precedence and the independent
  extracted-population checks. The fixture binds member hashes at their
  forward data offsets; 38 small differential fixtures match the predecessor's
  decisions and diagnostics. All nine focused model dependency cases pass.

Selected-file preparation passes in all three lanes. The local handoff records
the settled checks. Full Host CI, Guest model, RTL and proof gates, equivalent
hosted timing and memory comparisons, and authenticated native model dependency
preparation remain user-managed and pending. No elapsed-time speedup, whole-gate
memory saving or native census verdict is inferred.
[Performance contract](../../tools/performance.md)

Landed: Tier A.

### Validation input reuse

**Archived completion**

The 13 December 2026 local batch `validation-reuse-1213` removes repeated work
against base `d5d22d78f`. Selected Python preparation passed in each lane.

- `026586f73` normalizes the golden trace once during
  [version-2 carry](../assurance/rtl-cosimulation-harness.md#411-version-2-wire-format).
  The encoder looks ahead one retirement. Each sampled mutation replaces
  one wire row, passes the whole frame through the decoder and restores the
  row even on a protocol refusal. Across 56 fixture runs at four site budgets,
  all 544 frame and verdict pairs matched the base, including 504 detected
  mutations. The trace, capability observer and RTL boot suites passed 32,
  four and 20 cases respectively.
- `e87e81277` reuses the [proof header](../../tools/vos/proofheaders.py)
  citation set for the same source text. A current header with a warm cache
  needs no fresh citation scan, down from two. Changed output still receives
  an independent scan. All 13 focused cases passed.
- `6d11a2587` shares immutable tuples in the
  [placement encoding](static-memory/certificates.md#encoding-and-the-two-necessary-directions)
  identity and renders DIMACS once per certification. All ten focused
  cases passed, including exact staged bytes, digests and detection of a
  simulated checker changing its input.
- `558d609cf` uses the [model corpus](../../tools/vos/model_corpus.py)
  walker's directory and file classifications directly. This removes a
  directory-list search per entry before the bytewise path sort. All nine
  dependency cases and 42 model host cases passed. Eleven guest cases were
  skipped on Windows.

Full hosted validation, native corpus preparation, version-2 corpus carry,
native LRAT and paired hosted timing and memory comparisons remain pending
under the [performance contract](../../tools/performance.md).

Landed: Tier A.

### Native test fixtures, workflow presets and replay requirements

**Archived completion**

The local batch `trim-0101-f07816b` compared the following changes with
`f07816b4c` under the acceptance criteria recorded at `92773b4bb`.

- `f61789e90` and `ab65fd891` share [C17 test preparation](../../tools/tests/host_c.py).
  All 105 generated copies across seven suites matched the previous generator
  in source bytes, order, labels and expected diagnostics. Missing and repeated
  anchors still fail. The backup, trusted screen and transactor suites keep their
  compiler preferences and link-only probes. The harness and ten component
  suites passed 32 Windows cases and 42 WSL cases. In WSL all 135 changed
  copies compiled and the component tests detected every regression.
- At `783380e9a` all six [workflow presets](../../tools/vos/workflow_presets.py#default_preset_catalog)
  match the original fields and order, including the deferred browser.
  All nine catalog and policy cases passed.
- `d6c43d21d` preserves the [first missing replay requirement](../../tools/vos/holdfast_readiness.py#_require_q25ba_coverage)
  across 2,401 ordered revision pairs, including all 29 refusal messages.
  The [Q35 check](../../tools/vos/holdfast_q35.py#_caller) rejected an edit
  to the recorded replay driver. Its bytes and retained evidence remain
  unchanged. All 66 readiness and pin cases passed.

Hosted validation remains pending.

Landed: Tier A.

### Placement export coverage

**Archived completion**

`c747f0f0` exports `interior_empty_region_plan` with its two literal arguments
and resolves `witness_Plan` to the standing plan's arguments. `placement check`
matched the generated bytes and `test --only test_memplan` passed 14 cases,
including the live geometry, alias equality, malformed terms and the existing
admission decisions. This closes F-515. Q5b still requires the actual roster
comparison. [Export contract](placement-search.md#1-the-export)

Landed: Tier A.

### Gallina oracle diagnostics and walk completeness

**Archived completion**

`12d9a292` reports timed-out and signalled prover invocations as named failures
in the QuickChick and kernel vector commands. `f35a6b3a` uses the declared
population in [Walks.v](../../tools/quickchick/Walks.v) to refuse missing,
unknown, duplicate or short walk results before accepting a pristine run.
Seeded mutations retain their existing result classification. Focused Windows
and WSL Gallina and seed controls and static analysis passed. The native
QuickChick recipe remains pending. This closes the reader and command defects
F-626 and F-630.

Landed: Tier A.

### Image placement replay

**Archived completion**

Retain separate placement paths. The roster fixture reproduced its recorded image digest. Its firmware's fixed-package reservation would run from its `0x80000000` entry through the initializer at `0x80008000`, overlapping the existing kernel and service entries. The fixed-package binder refused those reserved spans at `8bad874f`, deciding the comparison at the first replacement gate. Both translated fixed-package layouts still validate against the same stored package identities and reproduce their image bytes without reassembling. The roster composition and focused `test_boot_fixed_fixture` controls passed at `09609bd4`. The result covers fixture placement. Production admission and roster integration retain their own acceptance predicates. [Roster fixture](../../tools/boot/fixture-recipe.json) · [Fixed-package placement contract](contracts/fixed-packages.md#composition-without-rewriting)

**Original landing tier** · unrecorded

### Checked source references

**Archived completion**

**Original landing tier** · unrecorded

The rollout at `6c8f4ffc` records K-12 coverage of source-comment links, repaired references and the local handoff `checked-refs-20261103-final`. The host corpus check and eight focused source-reference cases passed at `09609bd4`. Prose-only CI retains the corpus check. Hosted verdicts remain user-managed. [Source reference rules](../../tools/README.md#checked-references-in-source-comments)

### Producer dependency identities

**Archived completion**

**Original landing tier** · unrecorded

The shared static reader derives local Python dependencies from declared entry points. Composition binds its parser inputs, and model receipts preserve build revision provenance while allowing reuse across unrelated commits. At `09609bd4`, three host dependency-reader controls and six model dependency controls passed. The guest reader case was skipped on Windows. `dependency-identities-20261103` records the original local handoff. Fresh model and proof acceptance remain user-managed, and Q31 owns native package reuse. [Dependency reader](../../tools/vos/python_dependencies.py)

### Capability-vector generation

**Archived completion**

Typed probes use the shared oracle emitter, with domain sweeps still authored in Sail. The retained hosted comparison at `fdbfc5bc` reproduced the complete ordered vector stream and rejected corrupted, truncated, reordered and whitespace-altered output. The independent RTL crosscheck remains in Guest CI. [Migration evidence](../../tools/cheri-equiv/README.md#migration-evidence)

**Original landing tier** · unrecorded

### Concurrent link-validator installation

**Archived completion**

FileLock serializes cache validation and installation under a stable native lock identity. Focused Windows controls covered one cold install, failure and crash recovery, bounded refusal and corrupt cache handling at `3f231255`. The Ubuntu two-way FileLock/flock contention check remains part of Host CI. [Installer contract](../../tools/README.md#checking-the-tools-themselves)

**Original landing tier** · unrecorded

### Rust-native Markdown table validation

**Archived completion**

The migration at `c0a1adf0` replaced pymarkdownlnt with pinned rumdl. The adapter validates the indexed Markdown population, neutralizes inline suppressions and preserves K-39’s separatorless-table check. Focused Windows controls, Markdown validation, corpus checking and type analysis passed. `rumdl-20261107-final` names the local handoff. [Markdown tooling](../../tools/README.md#checking-the-tools-themselves)

**Original landing tier** · unrecorded

### Rust-native model hook runner

**Archived completion**

The migration at `fc5c44b7` installed pinned prek with in-process repository hooks and a locked Python hook environment. Focused Windows controls and guest all-files hook validation passed. `prek-20261109-final` names the local handoff. [Model hook dependencies](../../tools/README.md#model-hook-dependencies)

**Original landing tier** · unrecorded

### Schema engine selection

**Archived completion**

The differential comparison landed at `3ca03244` and was refreshed for the pinned wheel at `59345073`. Owned schema snapshots use compiled positive checks where decisions agree. The Python reader supplies caller-supplied schemas, strict decoded integer typing and complete diagnostics. The compatibility table records numeric, regex, container and reference differences. Rust-only qualification and full native census replay remain open. [Schema comparison](../../tools/jsonschema-rs.md#differences-that-still-matter)

**Original landing tier** · unrecorded

### Standard-tool guardrail replacements

**Archived completion**

The replacements bind indexed targets to locked type tools, lock resolution to uv, interpreter selection to the project manifest, and generated policy views to their reviewed owners. Maintained Markdown parsing, lint and link tools carry syntax and reference checks. The original semantic checks and permanent retired IDs are recorded in the generated rule reference. `d3e9a37e` names the original handoff `guardrails-20261030-repair`. [Rule reference](../../tools/check-rules.md)

**Original landing tier** · unrecorded

#### Declarative guardrail follow-through

**Archived completion**

Shared schemas carry type-tool and maintenance data settings for runtime and editor validation. Controls reproduced generated bytes and exercised duplicate keys, strict integer lengths and offline reference refusal. The K-118 review identity replaced K-97 at `a7f252a1`. `guardrails-declarative-20261030-final` names the original handoff. [Rule reference](../../tools/check-rules.md)

**Original landing tier** · unrecorded

### Parser and declaration guardrail consolidation

**Archived completion**

The joined delivery at `5dcfe2f5` shares a non-constructing YAML reader for workflow and hook pins. Structured action identities generate pinned license links and K-118 carries the retired K-115 checks. Device-register and wire-format schemas preserve their separate semantic joins and reproduced the generated Gallina, RTL and inventory bytes. `simplify-guardrails-20261030-final` names the original handoff. [YAML reader](../../tools/vos/yamlutil.py) · [Rule reference](../../tools/check-rules.md)

**Original landing tier** · unrecorded

### Markdown validator installation

**Archived completion**

Lychee and rumdl use one verified, lock-serialized installer at `938fae15`. Reviewed asset and invocation policy stay with each adapter. Windows controls passed for contention, corrupt artifacts and failed installation recovery. Linux permissions and native lock checks remain in hosted validation. [Tool guide](../../tools/README.md#checking-the-tools-themselves)

**Original landing tier** · unrecorded

### Composer projections in K-88

**Archived completion**

One successful emitter run supplies all projections. Each file keeps its own ordered comparison and repair. Focused controls at `b5aeabac` covered missing results, generator failure, mixed drift and edits between invocations. [Rule reference](../../tools/check-rules.md)

**Original landing tier** · unrecorded

### Host evaluation of Sail guard arithmetic

**Archived completion**

The host reader evaluates the selected operation and shares numeric conversion with the encoder generator. Focused controls covered zero operands, zero-divisor refusal, exponent limits and unknown state at `94f61a93`. The encoder table reproduced byte for byte. `simplify-20261121` names the local handoff.

**Original landing tier** · unrecorded

### Ring library extraction

**Archived completion**

Ring declarations, parsing and emission moved to a direct library import at `aeae5b30`. The CLI owns dispatch and publication. Ring and consumer controls preserve generated output and refusals, and source bindings include the library. [Ring library](../../tools/vos/ring.py)

**Original landing tier** · unrecorded

### Strict-integer JSON Schema validation

**Archived completion**

Composition and ring share a lazy Draft 2020-12 validator. Generated scalar controls cover nested integers, booleans and both whole-valued and fractional floats. Callers preserve their diagnostic and schema policies. [Shared validator](../../tools/vos/schema.py)

**Original landing tier** · unrecorded

### Static-memory inventory decoupling

**Archived completion**

The static-memory command injects registration, digest and replay dependencies into the inventory library at `2d0e094d`. Focused controls preserve action coverage, receipt hashes, malformed-input refusal and replay budgets. [Artifact replay](static-memory/artifact.md#replaying-the-artifact-end-to-end)

**Original landing tier** · unrecorded

### Shared proof-source lexing exploration

**Archived completion**

The shared traversal at `d61bc3c2` covers nested comments and doubled quotes. Each caller retains its own malformed-input and comment-string rules. Frozen lexical comparisons, differential fixtures and live-source readings reproduced both callers’ outputs. [Proof-source lexer](../../tools/vos/prooflex.py)

**Original landing tier** · unrecorded

### Host C test setup

**Archived completion**

The test suites share compiler probing and compile/link mechanics at `ad9bd5d8`. Focused Windows and WSL checks and a compiler-invocation differential replay reproduced selected cases and refusals. Each suite retains its compiler, inputs, flags and assertions. `7f15ca15` records the result.

**Original landing tier** · unrecorded

### Model test-corpus library boundary

**Archived completion**

The split at `1cffcebc` placed release pins, manifest checks and verified copying in the corpus library. The model CLI owns donor selection and orchestration. Focused Windows integrity and fresh-import controls, Sail-assistance drift refusal and integrated type analysis passed. [Corpus library](../../tools/vos/model_corpus.py)

**Original landing tier** · unrecorded

### Shared JSON duplicate-key rejection

**Archived completion**

The shared hook rejects the first duplicate at any depth while callers retain encoding, numeric and error policies. Focused controls at `fa23a32b` covered nested and escaped duplicates and caller-specific errors. Finite rational-identity replay passed and refused both corruptions. [JSON reader](../../tools/vos/jsonutil.py)

**Original landing tier** · unrecorded

### Shared tool publication and source identities

**Archived completion**

The batch at `b4f6b66b` consolidated atomic replacement, source-set declarations, whole-file digests and the memory-planner JSON policy. Focused controls covered preservation and cleanup on write failures, unreadable digests, source-identity propagation and refusal of escaping or aliased inventory destinations before publication. `tools-maintenance-20261029` names the original handoff. [Publication helper](../../tools/vos/atomic.py) · [Source bindings](../../tools/vos/source_bindings.py)

**Original landing tier** · unrecorded

### Python modernization

**Archived completion**

The batch at `a43865ec` modernized authored Python and made bootstrap and guest version checks read the project manifest. Focused bootstrap, parser, emitter, supervisor and provisioning controls preserved emitted bytes. The source-bound views and finite rank-48 receipt were regenerated. `python-modern-20261031` names the original handoff. [Current interpreter owner](../../tools/pyproject.toml)

**Original landing tier** · unrecorded

### Tooling review reliability fixes

**Archived completion**

`47e9e848` records the completed co-read review and focused Windows and Linux process-tree, runner and Guest reporting controls. The checks covered detached Linux helpers and the session-only ownership refusal. Native slow controls retain their hosted execution contract. `tooling-detached-20261109` names the final local handoff. [CI failure prevention](../../tools/ci/failure-prevention.md)

**Original landing tier** · unrecorded

### Lint policy and coverage

**Archived completion**

The handoff at `0283e55d` records deferred Python imports, same-line string concatenation checks, advisory Sail spelling, pinned workflow analysis and curated RTL width policy. Both RTL elaboration arms retain their diagnostics. Focused host preparation and width controls passed in the archival check. The seven diagnostics in the imported-core campaign remain with R1b. [Workflow analysis](../../tools/README.md#workflow-analysis) · [RTL findings including F-415](../assurance/findings-register.md#rtl-track)

**Original landing tier** · unrecorded

### Compiler differential library boundary

**Archived completion**

The split at `652f8ef8` placed the shared target comparison engine in a direct library import while the CLI owns dispatch and reports. Focused host controls passed for command help, source bindings and importing the library without loading a CLI module. Toolchain-dependent cases remain in hosted validation. [Compiler differential library](../../tools/vos/compiler_diff.py)

**Original landing tier** · unrecorded

### Full-model target receipt binding

**Archived completion**

The host refactor at `92167323` shares full-model receipt validation and
revalidation across the boot, kernel, lifecycle and copy harnesses. The three
copy harnesses share typed compilation. Focused controls preserve the compiler
arguments and refuse changed input paths and failed compilation. The
`simplify-wins-7dc7e7c` handoff retains target campaign execution.
[Model build receipt library](../../tools/vos/model_build_receipt.py) · [Copy harness controls](../../tools/tests/test_copy_service.py)

**Original landing tier** · unrecorded

### Guardrail performance optimization

**Archived completion**

The paired hosted comparison at `40c015a3` found identical ordered checker output, faster complete checker samples and lower peak worker memory for the selected scan. Proof-header repair improved repeatedly. Slower scans were refused and proof-context timing remained inconclusive. The native census performance and replay predicates remain in Q35q’s follow-up. [Retained paired comparisons](../performance/tool-benchmarks-2026-10-30/README.md)

**Original landing tier** · unrecorded

### Guardrail performance follow-through

**Archived completion**

The hosted comparison at `41d5b4fd` accepted the ASCII-specialized matcher and bounded Markdown workers on complete command time with identical ordered reports. The Markdown workers used more sampled process-tree memory and slightly more CPU within the measured worker cap. The comparison binds its own inputs and source revision. [Retained follow-through comparison](../performance/tool-benchmarks-2026-10-30/README.md)

**Original landing tier** · unrecorded

## Bounded delivery results

### M0.8c scratchpad implementation

**Archived completion**

The model at `343b689d` implements a fixed-range, capability-governed,
noncoherent and nonexecutable scratchpad outside both main-memory latency
classes. Configuration validation enforces its placement. The devicetree
binds the core class to the range, and the partition switch clears that exact
range and its tags. The build passed, including 65 model properties with
three new scratchpad cases, eight seeded configuration refusals and the
unchanged 21-member differential corpus. M0.8c retains the measured matrix
instruction decision and the DSE-backed range and size. [Scratchpad model](../../model/model/sys/pma.sail) · [Configuration validation](../../model/model/postlude/validate_config.sail) · [Matrix measurement contract](contracts/matrix-margin.md)

**Original landing tier** · unrecorded

### Architectural block device reopen

**Archived completion**

The source-bound campaign at `c52a7895` closes F-461 at the modeled device
boundary. Separate C-durable and P-flush writer and reader processes matched
the complete reopened medium and image identities. The wrong-byte and
fixture-reload controls returned their expected HTIF refusals, and the
C-durable writer reached the cut before status or acknowledgment. M5.3d-ii
retains the authenticated two-instance recovery campaign.
[Device reopen receipt](retained-evidence/root/build/lane-storage-20260927/persistence-20260927-final/results.json.archive.gz) · [Block-device acceptance cases](../../interfaces/block-device-contract.md#decisive-acceptance-cases)

**Original landing tier** · unrecorded

### Standalone storage crypto erasure

**Archived completion**

The core-bound adapter at `b3070c08` requires authority for the complete crypto-core object. At `9fc52e4f` its retained replay used the same Q39 compiler, source-matched Sail executable and model-build receipt. One-slot lock cleared exactly 384 bytes, all-slot erase cleared 1,536, and a representable containing capability cleared exactly the selected 384 bytes. All seven refusals left the core bytes and tags untouched, including a capability covering the slot array without its metadata. All ten cases reproduced the ELF identities and checked ordered byte stores, marker tags, guard bytes and HTIF verdicts. Raw trace hashes differed in the fresh output directory.

The [core-bound replay](retained-evidence/m53d-crypto-core-authority-20261204/manifest.json) covers the intra-compartment fixture. The [typed crypto replay](../../components/storage/README.md#storage-executable-boundary) checks the compiled C core's slot-clearing path. M5.3d-ii-b retains the installed caller and slot authority, protected entry, register and spill erasure, and authenticated two-instance recovery. The installed-work estimate already followed this standalone evidence.

Landed: Tier A.

## Proof and specification proposals

<a id="u-13--qualify-narcissus-at-the-locked-prover"></a>

### U-13 · Qualify Narcissus at the locked prover

**Archived completion**

The trial at `8dbd547a` refused Fiat `b7757d28` for U-14. Two scratch builds of
the ARP decoder on locked Rocq 9.3.0 failed in `Bedrock/Word.v` because
`mult_comm` was unavailable. The assumption query refused the absent compiled
decoder, leaving its assumption set unmeasured. The MIT-licensed Fiat gitlink
is retained for reference. U-14 needs a compatible source and checked closure.
The trial's prospective 10 h range of 6–14 h was outside the priced total.
[Commands, identities and verdicts](../assurance/proof-reuse/parsers.md#narcissus-locked-prover-trial)
· [License record](../../THIRD-PARTY.md#pinned-as-submodules)

Landed: Tier A. The local corpus checker passed at the worker revision. The review matched the source and helper licenses, the locked tool versions, the reproducible refusal and its effect on U-14.

### U-17 · Read the radio lineages' terms and select the variants

**Archived completion**

The 30 November 2026 review matched five radio lineages to exact commits or archive digests and read the selected files and their applicable notices at `bad4baee`. U-18 can transcribe the pinned OSU Bluetooth pairing subset under its MIT terms. The two 5G lineages and both Wi-Fi sources are reference only under the recorded dispositions. U-18 owns source tracking at authoring and the formal correspondence. Rows 19–21 still need admissible transcription sources. The prospective 10 h range of 6–14 h was outside the priced implementation total. [Selected radio inputs](../assurance/proof-reuse/protocols.md#radio-source-selection) · [Terms and use](../../THIRD-PARTY.md#radio-symbolic-models)

Landed: Tier A. The integrator read R-12-043e and its specification together and checked each selected variant, source identity and disposition against the intake record.
