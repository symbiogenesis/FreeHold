# Findings Register

*An index of what the build has found, and not a second copy of it. The completion notes in [the completion log](../implementation/completion-log.md) and the cells of [the implementation checklist](../../PLAN.md) own every finding's content; this register owns its id, its type, the item that raised it, and its disposition, and owns nothing else.*

## How to read this

A finding is something the build learned that the plan would otherwise learn again. The plan records 1010 of them across 163 items and nothing read them, which costs three ways: the same fact found twice at two items, an owed act with nowhere to live until somebody assembles S1's rows out of prose by hand, and a methodological finding that never becomes a rule. This register is what reads them.

```
**F-nnn** <type>: what was found, named so that a reader recognizes it without the plan open
· Raised: the checklist item whose note records it
· Disposition: open, closed, or standing, and what makes it so
· Restates: (where the plan records one fact twice) the entry this one is the second sighting of
```

**One fact, one owner.** The item's note is the finding and this register is the index over it, so an entry names what was found as far as a reader needs to recognize it and then stops: a figure it quotes is there to name the finding and belongs to the note, and it never argues the note's case a second time. Where the two disagree the note wins, being the record of the act where this is a pointer at it.

**Ids are permanent and order is the plan's.** A retired finding keeps its number and is struck, never reused, because a number is what a later item cites when it meets the same fact. Entries sit in the order the plan records them, so a finding added to a note that already has others takes a letter suffix and sits where the note puts it, not where its number would.

**Four types, and each names what a reader does with the finding rather than who is to blame.**

- `owed-act`: something is still owed, and the entry names it. A register or profile act, a decision, a rule, a repair, or an enumeration nothing carries. These are the entries S1 reads.
- `upstream-defect`: a defect, a dead branch, a stale transcription, or an unstated assumption in an artifact this repository imported rather than authored: a pinned upstream, a vendored tree, a standard, a tool, or the environment it builds in. These are the entries a re-pin and a start-from read.
- `method`: a rule about how work here is done or checked, holding of the next item as well as of this one. These are the candidate checker rules and the conventions.
- `measurement`: a figure, an outcome, or a determinate result the item produced, recorded so that a later reader takes it rather than deriving it again.

A defect this repository's own work introduced and the same item closed is a `measurement` of that work rather than an `upstream-defect`: the type says where a reader goes next and not whose fault the finding was. A finding answering to two types is typed by what a reader does with it, and that choice is a person's, so this register decides a type and never a truth.

**Three dispositions, and every entry carries exactly one.**

- `open`: an act is owed and the entry names it. Every open `owed-act` is a row S1 does not have to assemble by hand.
- `closed`: the act is done and the entry names what did it.
- `standing`: nothing was owed and nothing is. The finding is a fact recorded so that it is not derived again.

**Two shapes are indexed, and only the first is held by rule.** A completion note states most findings under a count, `Six findings.` with six bullets beneath it, or as a bullet opening `Finding`. That is the plan's own declaration, and rule K-82 holds this register total over it in both directions: a counted finding with no entry, and an entry naming a finding its item's note no longer records, are each a finding of that rule. The rest the plan states in prose, and an entry indexing one carries `in prose` on its `· Raised:` line and is held only at its item existing. Which prose sentence is a finding is a reading, and a reading is the thing that rule cannot make.

**Rediscovery is shown rather than hidden.** Where the plan records one fact at two items, the second entry states it as a pointer and carries `· Restates:`, so the pair reads as one fact met twice instead of as two independent statements that may drift apart. Restating without that line is what the discipline forbids.

**Derived facts are computed, not copied.** The two figures the paragraph above states are recomputed from the entries by `tools/check.py` and rewritten under `--fix`, so neither is maintained here by care.

**What is outside this register.** A note's own reasoning is not a finding: an exit-evidence figure, a net-change line, or the ground for a disposition the item took. A fact of finding character that a note neither counts nor calls a finding is outside it too, by the same rule that makes the counted half checkable, and the repair for one worth indexing is to state it in the note's own declared shape.

---

## S · Serial-path decisions and program instruments

**F-000k** owed-act: the gate demanding a measured emulator throughput states no threshold to measure against, and no artifact in the repository states one for its *sufficient through M6* to mean
· Raised: S4
· Disposition: closed at the gate, the item stating the criterion it rules against and saying that it authored it; the register half is F-000l

**F-000l** owed-act: no register entry owns a throughput floor or a boot-time ceiling for the development vehicle, every throughput obligation there being on shipped hardware and R-18-004c putting the emulator outside timed obligations outright
· Raised: S4
· Disposition: open, reported and not closed, a register act rerunning the review gate

**F-000m** method: no workload this repository holds can carry a throughput figure, and none can before the composed image exists, so an item wanting one authors its own program outside the differential corpus
· Raised: S4
· Disposition: standing, the two programs authored here left untracked because a benchmark decides nothing about the model's answers and a corpus member no check reads is worse than none

**F-000n** measurement: the commit trace costs about a fifth of the rate and 57.6 to 67.0 bytes a retired instruction, so what bounds a traced run is storage rather than speed
· Raised: S4
· Disposition: standing, which puts the constraint on the arm that traces and on neither the daily driver nor the emulator

**F-000o** owed-act: a lane's configure child is given the administrative directory and no work tree, so the emulator it builds is stamped dirty whatever the lane's state is, the child's own directory being read as the tree and every tracked file as deleted
· Raised: S4
· Disposition: closed by I13, which hands the child the work tree beside the directory from one owner, so the marker reads the lane it was configured in

**F-000p** owed-act: three commands the entry point's table declares host-capable cannot run on the host, the command's own dispatch preparing the guest environment before it reads which subcommand was asked for
· Raised: S4
· Disposition: closed at M1.4-prime, which needed a fourth such command and so paid for the reconciliation: the environment reader takes a host-lane arm and the dispatch asks the entry point's own table which subcommands it applies to, rather than restating them

**F-000q** method: the merged register file makes an ABI integer name an authority destroyer, and the failure surfaces at the exit store millions of instructions after the write that caused it
· Raised: S4
· Disposition: standing, the dialect's own consequence rather than a defect; what is owed is that a program here name its authority holders before it names its scratch registers

**F-197** measurement: the pinned solver's acquisition route was stated in no artifact, and it is an architecture-portable wheel rather than a source build or a published image, one install of that distribution reproducing the unpacked binary byte for byte on one digest
· Raised: S9
· Disposition: closed, the provisioner becoming the route's owner and composing the distribution's version from the one the environment module fixes

**F-197a** owed-act: no register entry owns the development lane's toolchain at all, every reproducibility obligation there being over the shipped placement map and the certifying toolchain rather than over the environment the golden model is built in
· Raised: S9
· Disposition: open, reported and not closed, a register act rerunning the review gate; the provisioner discharges no requirement and creates none, which is what keeps it a build-loop instrument

**F-197b** owed-act: the simulator's version pin is restated in a document twice and in code once and no rule holds the three together, the commit-pin rule reading object ids alone and the checker-pin rule reading the two checkers alone
· Raised: S9
· Disposition: closed at I15, the constant read as the owner and each of the three sites held against it, reported and never repaired because each states the version beside what was done at it

**F-197c** owed-act: no artifact declared the distribution-package set the model build needs, so the provisioner becomes its owner and no rule holds the list
· Raised: S9
· Disposition: open, and narrowed rather than closed: I15 made the discipline a gate, so every row now names an artifact this tree carries and a symbol it still spells, which is what the rule can decide; whether the set is complete is a question no artifact here answers and stays a register act's

**F-197d** owed-act: three provisioning routes have owners that state them as prose for a person rather than as a command a tool can run, two of them being rows that probe and report and plan nothing and the third a route no row probes at all
· Raised: S9
· Disposition: open, the recipes wanting an owner that states them as an argument vector; inventing one would be the unowned derived fact the working rules refuse, and the verdict rather than the plan is what separates nothing to do from nothing this tool may do

**F-197e** method: a provisioner whose every fact is already satisfied cannot exercise its own install arm, so what its tests hold is the mapping from a probe's answer to a command and never the running of one
· Raised: S9
· Disposition: standing, held over injected tables rather than over the machine the tests run on; a claim of idempotence over an arm that never ran would be a check that decides nothing

**F-197f** upstream-defect: the corpus parse reads the git index without the translation the environment module already provides for a linked worktree, so inside the guest on a lane every corpus-reading tool ends in a traceback naming no git repository rather than in a verdict
· Raised: S9
· Disposition: closed by I13, the parse reaching that translation rather than repeating it, for the index listing and the staged-blob read alike

**F-197g** measurement: a landed decline's ground names the opam switches present at its landing; later milestones added switches, strengthening the original argument. The provisioner's `FACTS` table owns current membership, while the completion note retains its historical measurement
· Raised: S9
· Disposition: standing, the decline's cell left alone rather than repaired at its own site, no stock image carrying the required toolchain

**F-197h** owed-act: every figure any document stated about the provisioner's fact table was a hand-copy no rule read, the row count and the rows carrying a command among them, and three of the stated figures disagreed with the table on the day they landed with every gate green
· Raised: S9
· Disposition: closed, the four counts made quantities of the asserted-count rule and computed off the table by import rather than by a second parse of the file, so a repair rewrites them; no rule id is spent, extending a claim table being the cheaper of the two stated acts

**F-197i** method: a lane can leave an untracked file at a tracked path in the worktree its branch merges into, where the merge refuses and the selftest's sandbox reads it as an empty source, and every gate the lane runs is green over it because each decides about the worktree it runs in
· Raised: S9
· Disposition: closed, the path clear at the landing and the primary worktree's status empty; the standing reading is that a lane's own gates decide nothing about the tree it merges into

**F-256** method: a figure a checker rule holds live inside an item's cell loses its hold when the item lands, the cell becoming a completion-log note the tree keeps frozen, so an item whose cell carries a K-96 judged sentence or a K-24 claim is one whose landing must move or drop the hold in the same act
· Raised: S10b
· Disposition: closed, both holds dropped from the estimates group, the class-I outturn S10b's own cell stated and the pooled class-X fit S19's note states each staying as the measurement its gate took; the check before landing an item is whether estimates.py's judged lines or counts.py's claims read its cell

**F-257** measurement: no landed item carried prose after its child items, so every completion note was one contiguous span between its header line and the next item line
· Raised: S10b
· Disposition: standing, the move being one span per item with nothing attributed by hand

**F-258** measurement: the fragment links inside the moved notes named two headings of the checklist, the build-loop instruments section and the calibration record
· Raised: S10b
· Disposition: closed, the first resolving inside the log, which carries that section, and the second rewritten to point back at the checklist, which still carries the record

**F-000a** upstream-defect: the commit trace's default destination is block-buffered into a pipe while the injection diagnostics are unbuffered on the other descriptor, and the end-of-trace acknowledgement prints whatever the trace flag says because its call site passes a comparison where every other passes the flag
· Raised: S11
· Disposition: closed on this side, the rig giving the trace a file of its own; a diagnostic landing inside a half-written record reads as a divergence about a run that agreed

**F-000b** upstream-defect: a version-2 reply is two or three separate writes on a socket with no delay disabled, so the second waits on an acknowledgement this side has nothing to piggyback on
· Raised: S11
· Disposition: closed, quick acknowledgement re-armed after every read taking 1,022 instructions from 49.1 s to 0.66 s; disabling delay on this side does not reach the held write, which is the emulator's

**F-000c** upstream-defect: the packet's write and read raise an internal error above sixteen bytes, so the block operations abort a run under injection rather than reporting something narrower
· Raised: S11
· Disposition: standing, the generated stream excluding them, which is the packet not being the transport seen from the side that has to generate around it

**F-000d** measurement: the two emitters disagree about a word whose low two bits are not `11`, the fetch path still taking upstream's compressed branch where the profile excludes `C` and fixes the instruction length
· Raised: S11
· Disposition: closed at M0.20, which took the model's question the other way than the phrasing implies: the packet was right, the fetch's length decision is deleted, and a corpus check on the trap value decides it

**F-000e** upstream-defect: the source half of the packet's integer extension is declared and never written, both source addresses and their data always zero
· Raised: S11
· Disposition: standing, vacuously legal under the packet's own rule and what a comparison over the full field set would find first

**F-000f** measurement: the physical-address width is 64 and not 36, so a commit memory record's address is sixteen hexadecimal digits and the narrower space is the composition's rather than the address type's
· Raised: S11
· Disposition: standing, the bridge measuring the width off the records it compares rather than restating it

**F-000g** method: a schema-version bump can drift the meeting and elision tables away from the code that produces them, with every gate green
· Raised: S11
· Disposition: closed, K-85 holding §4's declared record kinds against §9's meeting and elision tables in both directions and both tables against the projection and the packet view themselves, which are run rather than read

**F-220** upstream-defect: the translator the deferred program logic's owed translation would ride states its terms in three first-party Nix derivations and in no licence file, the forge reporting null and its three generated opam files carrying no `license:` field because its `dune-project` has no `(license ...)` stanza for dune to propagate
· Raised: S12, in prose
· Disposition: standing, the grant permissive and total across the three packages the tree ships, each derivation's `src` being that tree, and the notice a redistribution retains composed from the project's own authors field rather than found in it

**F-221** method: a licence reading that searches licence filenames and the forge's own detection answers whether a licence file exists and never what terms the authors stated, so an upstream whose grant sits in its packaging is refused on an absence the reading has not established
· Raised: S12, in prose
· Disposition: closed, the rule stated in [THIRD-PARTY.md](../../THIRD-PARTY.md)'s reading section so that it governs every reading on that page rather than the one row that found it

**F-000z** measurement: the verified lowering route's compiler emits bare-metal position-independent code over the base integer extension with no capability back end, so the claim that its target exists is true of plain RISC-V and false against the purecap-only requirement
· Raised: S12, in prose
· Disposition: standing, the target gap read at the upstream rather than closed, and M1.6 meeting it end to end from the other side

**F-222** owed-act: two standing dispositions rest on a licence-file search rather than on a reading of the files that state terms, the cryptography milestone's unlicensed Jasmin candidate and the NTT deposit beside it
· Raised: S12, in prose
· Disposition: open, both booked for re-reading at their own rows against the rule F-221 states, neither being on any milestone this plan schedules before the co-simulation gate

**F-000h** measurement: the `$[test]` harness does reach the capability format's packing, killing all five live mutants of it, and names one property for every one of them because it stops at the alphabetically first to fire
· Raised: S13a
· Disposition: standing, which makes the argument for generation at that site resolution rather than reach and narrows M0.12's structural claim to the decode surface a property never sees

**F-000i** method: a mutation loop that writes into the checkout is a loop nothing else may read beside, the tree on disk being wrong for the length of one mutant however reversible the write
· Raised: S13a
· Disposition: closed as far as a lock reaches, the loop holding the lane's build lock so a second run of it and a build beside it are refused; an advisory lock reaches no reader that does not ask for it, so the printed warning stands beside it rather than being replaced by it

**F-000j** upstream-defect: the model lane's opam environment leaks into a prover child, and where that child shells out to the library manager it sees two definitions of one library and picks the wrong one
· Raised: S13a
· Disposition: closed, a prover child given its own switch's variables laid over the inherited ones; what it printed named neither switch

**F-000r** owed-act: a fifth mutation loop carries its own table, its own seeding and its own accounting, and merges the case whose seed no longer applies with the mutant that survived into one list under one label
· Raised: S13b
· Disposition: closed by I14, the loop reading the shared verdicts and reporting through the one summary, so a mutation that no longer applies and one the rule read and said nothing about are two verdicts counted and named apart; the boundary rule is unmoved, forbidding only the landing loop reaching into the quarantine and not the reverse

**F-000s** method: an item's stated blocker did not survive the act it blocked, an appended case and the rewritten run loop lying far outside the context a merge reads and the shared region coming through byte-identical
· Raised: S13b
· Disposition: closed, the region measured identical on both sides rather than inspected; what is real is a last mile and an ordering preference, so the ordering stands and the ground under it does not

**F-198** measurement: on a host stripped to the distribution's own PATH the gate group reports three of its five rows absent, and the apply arm forms a plan of exactly two commands both of which invoke an installer the host does not have and this tree states no route for
· Raised: S14
· Disposition: standing, and it is the ground of the decline: the arm a push workflow runs cannot be stood up from zero by anything here, which is the second of the two grounds arriving one layer below where it was first found

**F-198a** measurement: a workflow's own green is unobservable from this repository, there being no continuous integration by decision, no runner registered against either remote, and nothing here that exercises a hosted image
· Raised: S14
· Disposition: standing as the ground of the decline S14 took, an authored workflow having been held to nothing before it landed; the push workflow has since landed and runs the host gate wave and `run.py test` at every push and pull request to `main`, so what an unrun gate would have promised is measured

**F-198b** owed-act: three classes of fact a workflow must state have no owner in this tree, the runner label, the action references it pins, and the bootstrap route
· Raised: S14
· Disposition: open for the bootstrap route and for the guest and campaign runner labels. The action references are closed by K-115, which holds every workflow `uses:` line to a full commit with its release in a comment, and both to the action's reviewed THIRD-PARTY.md development-tools row, in both directions. The runner label is narrowed rather than owned: every workflow names an explicit runner image, and test_fanout_ci's `workflow-host-job-names` case refuses a `-latest` label in host-gates.yml and checks its single `host-gates` verdict and both shard platforms. Nothing holds the guest and campaign labels, and `.github/actionlint.yml`'s label list is a lint allowance, not an owner

**F-198c** measurement: the provisioner's apply arm ended in a traceback rather than a verdict where an installer was absent, found by pointing it at a host that is not the lane
· Raised: S14
· Disposition: closed, an absent installer reported per step with the run going on to re-probe, so the row it belongs to fails on its own terms and the exit convention holds

**F-198d** method: a landed decline falsifies the forward claims other cells made about the act it declined, and those are present-tense sentences no gate reads
· Raised: S14
· Disposition: closed, eight such sentences repaired to what is true across the plan and this register, with the rerun returning to the item that owns it and that cell deliberately not re-priced here; two of the eight stood a commit longer than the rest, which is the class arriving inside the item that names it

**F-526** owed-act: the host gate's shell-startup refusal reads the workflow's text, so a `BASH_ENV`, `ENV` or `BASH_FUNC_` name a step builds at run time, `PYTHONPATH`, `PYTHONHOME` or `LD_PRELOAD` set at the workflow or job level or by a `GITHUB_ENV` write, and a directory a `GITHUB_PATH` write puts ahead of `python` can each still change what a gate step runs while every host-gates reading passes
· Raised: S14, in prose
· Disposition: open, a reading of each gate step's effective environment and PATH: no workflow- or job-level `env` beyond a declared set, and no `GITHUB_ENV` or `GITHUB_PATH` write in a step ahead of the gate

**F-527** measurement: `tools/vos/opam_client.py`'s version comparison was a structural translation of opam's `src/core/opamVersionCompare.ml`, which is LGPL-2.1 with the OCaml linking exception and itself a modified Dose3 `debian.ml`, so the published revisions from f0edea18 to the one merging 05130fa3 carry a fragment under the reciprocal terms THIRD-PARTY.md says no tracked file is governed by
· Raised: S9, in prose
· Disposition: closed at 05130fa3, the comparison written again from Debian Policy 5.6.12 and the opam manual's version ordering alone, its author having seen five call lines of the translation before writing and the translation then serving only as a black-box differential oracle

**F-528** owed-act: K-115's licence-link reading still differs from GitHub's rendering in three spellings: a bare link's path runs on through an autolink placed directly after it, so the second link is never read; a scheme-less `www.` autolink is not read at all; and an HTML attribute value is read as a bare link, its trailing punctuation stripped; `_licence_links`'s docstring also calls the path group absent where it can be empty
· Raised: S14, in prose
· Disposition: closed by the K-115 link reader and its behavioral and mutation controls: `<` closes a bare link, scheme-less `www.github.com` links are read, and quoted or unquoted HTML attribute values keep their punctuation; the registry row and module account state those boundaries

**F-529** owed-act: K-119's declared residue leaves out two kinds of membership sentence its finder also reads as prose: one with markup or an entity among its three words, and one with a `.` before its first id
· Raised: S14, in prose
· Disposition: closed by the K-119 finder's lexical gaps across punctuation, Markdown marks, complete HTML tags and named or numeric entities, between the opening words and before the first id, with behavioral and mutation controls; ordinary words remain prose, the registry row and module account state the boundary, and the live reach census was re-read

**F-530** owed-act: the typecheck import scan's fail-closed branch for a finder that raises is held only for `ValueError`, not `ImportError`, and its wording for an own-line `# ruff: ignore` inside brackets omits that the line of code it reaches takes in the lines a backslash or a multi-line string joins to it, which the pinned ruff 0.16.9 suppresses
· Raised: S14, in prose
· Disposition: closed by the typecheck finder-refusal control over both `ValueError` and `ImportError`, and pinned-Ruff reach controls over bracketed backslash and multi-line-string continuations, with diagnostics on the continued lines and unsuppressed neighboring lines; the module docstring and tools/README.md state that reach

**F-531** owed-act: lane retirement's receipt and producer-lock scans claim more than they hold: a native output a guest pass moved before it died or timed out stays unrecorded while `retire`'s docstring says an interrupted retirement records each output once, the retained-target filter drops a target that does not exist rather than one whose output has gone, the record-lock regex's `64` spellings and the campaign lock read from its `with` body alone have no case, a block image is seen only as a string constant opening `--blkdev-image`, and an `fcntl` call naming its command by number takes a record lock neither scan reads
· Raised: S14, in prose
· Disposition: open, the docstring and comment narrowed to what the code holds, each untested reading given a case, block images found anywhere in a str or bytes constant, and numeric `fcntl` commands reported or the inventory's docstring narrowed to record locks spelled by name

**F-532** owed-act: opam 2.6.0's `OpamGlobalState.load_config`, on a root whose config states `opam-version: "2.1"`, calls `hard_upgrade_from_2_1_intermediates`, which, read but not run, writes the config back as 2.0 before `as_necessary` asks its question, and it takes any root version strictly between 2.0 and 2.1 as 2.1~alpha2, while `run.py provision`'s hard-upgrade reading names only 2.1~alpha and 2.1~alpha2, so its reading that the reviewed client declines over such a root is unverified
· Raised: S9, in prose
· Disposition: open, the path read through in opam 2.6.0's `opamGlobalState.ml` and `opamFormatUpgrade.ml`, whether a 2.1~rc root states `opam-version: "2.1"` settled, and provision's unread-switch wording held to what the client does over such a root

**F-533** owed-act: `run.py provision`'s hard-upgrade reading of a root's repository archives still differs from the reviewed client's in ways no case holds: a truncated gzip archive raises out of `opam_client._repo_file`, which catches neither `EOFError` nor `zlib.error`; Python's `tarfile` accepts headers ocaml-tar 3.5.0 refuses, base-256 numeric fields among them, so the reading answers where the client fails; the `_UPGRADES_READ` comment says a failing archive always fails the client although one visited after a nested archive does not; and no fixture holds the 2.0~beta5 boundary, a climbing member name, or a nested archive listed ahead of a failing one at the root of four repositories' tree
· Raised: S9, in prose
· Disposition: open, `_repo_file` catching the gzip errors, `_archive_nested` modelling ocaml-tar's header checks or its docstring narrowed to an archive `tarfile` cannot read, the comment qualified, and the three fixtures added

**F-534** owed-act: K-118's hook census reads a `- repo: meta` line that YAML takes as scalar text, inside a multi-line quoted scalar or continuing a flow plain scalar, as a real `meta` entry whose range takes any `rev:` line at its key column unread, so such a line can end a held entry's range early and stand the rev pre-commit loads after it while the reviewed rev line stays behind as text, and reporting merge keys, tags and directives does not close that path as the module's docstring and the K-118 row imply
· Raised: S14, in prose
· Disposition: open, a `meta` entry's range taking no rev line, since pre-commit refuses a rev on a `meta` or `local` entry, `repo:` read as a key only before a blank, the double-quoted, single-quoted and flow-plain shapes held by cases and a selftest mutant, and the docstring and K-118 row reworded to match

**F-535** owed-act: K-118's reading of the hook step's pip constraint files differs from pip 26.2.1's in two ways: it looks for a coding declaration in the first two lines of newline-translated text where pip splits the raw bytes at `\n` alone, so a bare CR can push a declaration pip honours out of the reading's view and leave the file read as UTF-8 where pip decodes it as latin-1; and `_PIP_PIN_RE` takes as one pin a line pip refuses, a tab before the first `--hash` or a release outside PEP 440, so "read as pip reads it" claims more than it holds
· Raised: S14, in prose
· Disposition: open, `_Owners._pip` deciding the declaration from the raw bytes as pip's `_decode_req_file` does, with a case and a selftest mutant, a space required before the first digest, and the release held to PEP 440 or the docstring saying a line pip refuses fails the install rather than being read

**F-000t** upstream-defect: the model's documentation emitter writes the emitting checkout's commit and dirty flag into the artifact where git answers it, so a generated file held byte-for-byte would move on every commit and would differ between two lanes describing one model
· Raised: S15
· Disposition: open, the fact met twice carrying the first site's disposition: this site's emitter no longer answers the git question, and the configure child F-000o names is still owed its work tree
· Restates: F-000o

**F-000u** measurement: a four-megabyte machine-written file entered the tracked corpus and a total-class rule read 2,809 pin restatements out of its bit literals, every one of them an object id on a line that had already named an upstream
· Raised: S15
· Disposition: closed on its own subject, the generated artifacts taken out of that rule's window because a machine-written file restates nothing; the coupling it names holds of every other total-class rule, one of which is reachable from an anchored comment in the model

**F-000v** method: repointing a parse at the generated artifact moved a selftest case's subject out from under it, the seeded model source no longer being what the reading opens, so the case reported the artifact stale and the rule it was written to prove survived
· Raised: S15
· Disposition: closed, the case re-anchored on the artifact's own clause body; the hazard is general, a case seeding a Sail definition now having to seed the artifact rather than the file

**F-000w** upstream-defect: two artifacts here cite instruction shapes the curated model does not carry, a vector segment form and a widened atomic each taken from upstream under a name this tree does not spell
· Raised: S15
· Disposition: closed, both repaired to cite the atomic clause that is really there

**F-000x** owed-act: the encoder table is a proper subset of the surface the model spells and no rule reads the gap, 593 of the enumerated mnemonics having no row in it
· Raised: S15
· Disposition: closed at I15 by generation rather than by a rule, the table having become a function of the same bundle and the residue standing at 14 names the artifact itself accounts for; the candidate rule is declined there and its id stays unspent

**F-000y** measurement: a count went stale where its own list shrank, a sentence naming five readers standing above a list of four after the quarantine took one out
· Raised: S15
· Disposition: closed, repaired there and in the two parser docstrings that named the departed module as a sibling

**F-223a** owed-act: three device windows every shipped composition declares and the attested devicetree advertises are claimed by no accessor in the model's MMIO dispatch, so an access to one falls through to the RAM path and answers zero instead of refusing
· Raised: S18
· Disposition: open, a model act reported and not closed; it is the distinction the sequencer's own window was claimed to make, met at the three windows a program runs into nothing at

**F-223b** owed-act: the emulator has no second bus initiator, so the obligations placed on a capability-checked DMA engine have no mechanism on this machine to be measured over
· Raised: S18
· Disposition: open, a model act reported and not closed; the artifact half of the DMA service's predicate is written without it and the on-machine half waits on it

**F-223c** owed-act: the recovery discipline a crash-and-recovery predicate would be stated over is still unchosen, so naming a post-crash store would take the register's decision rather than measure anything
· Raised: S18
· Disposition: closed by R-10-002a and its paired specification: complete authenticated prefix redo, durable checkpoint before acknowledgement/reuse, acknowledged-work preservation under ordinary reset and affected-store refusal under corruption; concrete implementation and target crash evidence remain M5.3/M5.4
· Restates: F-194b

**F-223d** owed-act: the intent vocabulary a deterministic translation cache would be keyed on is still unenumerated, so the cache's key has no closed variant set to quantify over
· Raised: S18
· Disposition: open, the fact met a second time at the item that owns the cache rather than at the one that authored the graph
· Restates: F-219c

**F-223e** method: a predicate that would have a trace reader compute what the machine already decides is a second implementation of the same algorithm, and belongs on the side that already holds it
· Raised: S18
· Disposition: closed, the containment half rewritten as the member's own attempted derivation reported through the exit verdict, on the corpus document's own ground for not re-deriving bounds inside the reader

**F-223f** owed-act: an item's name claims a plurality its own first bullet has ruled out, and no rule reads a cell's name against its bullets
· Raised: S18
· Disposition: open, reported rather than taken: the ruling belongs to the item that made it and the wording to the milestone, and the name is the one place the plan still reads the other way

**F-223g** method: a predicate authored from a register entry alone re-asks what a landed generated artifact already answers, so what an item owes is the entry's obligation set minus what that artifact carries
· Raised: S18
· Disposition: closed, the DMA cell cut to the two obligations the ring declaration and its generated contract do not carry, with the theorem holding each of the rest named beside it

**F-223h** method: a measurement is stated in the unit its instrument emits, and a bound derived in a unit nothing here emits is discharged where its own acceptance clause puts it rather than re-asked of a run
· Raised: S18
· Disposition: closed, the frame question restated over the slot order the commit trace carries, no counter on this machine reading a cycle at all

**F-223i** method: a condition a host rule already decides for every corpus member cannot fail where the bullet above it passes, so it discriminates against nothing at the item that restates it
· Raised: S18
· Disposition: closed, the assembling condition struck and the rule that decides it named in its place

**F-226a** measurement: the two execution modes cannot be pooled, an attended actual and an agent-parallel actual being different quantities with no item measured on both clocks and no artifact here stating a conversion
· Raised: S19
· Disposition: standing, the ruling taken at the item and each series fitted over a record of its own; the arithmetic agrees from the other side, the pool the whole calibration rests on falling on opposite sides of one in the two modes, though that straddle rests on M6.0b alone and the ruling is taken on the unit rather than on it

**F-226b** measurement: the overrun pattern separates the two execution modes on the taken prices and not on the record's own basis, where the class-X-authored pool is the most overrun-prone pool in both, 2 of 2 attended and 1 of 2 under fan-out against 9 of 45 and 1 of 7 for class I, so the mode difference is the pool ratio alone and its straddle of one is M6.0b's
· Raised: S19
· Disposition: standing as a negative result, the asymmetry the item set out to record being an artefact of reading the pattern on one basis and the ratios on another; recorded as a measurement and deliberately not as a second prior, a series this small being no population to fit one over

**F-226c** measurement: the two-item pool every open class-X cell is priced against is closed to new members by execution mode rather than by scarcity, both class-X-authored items landed since the fit having run under fan-out; the other two class-X landings are outside it on grounds that are not the mode, M1.6 having read rather than authored and M3.4a's scope having moved
· Raised: S19
· Disposition: open, reported and not closed; what moves the count is a lane landing an open class-X cell at one attention, which is a choice about how a lane is run and not this item's to schedule

**F-226d** method: the calibration record's earliest-estimate convention measures a different thing in each series, six of the ten fitted agent-parallel items having been re-priced downward at one act before any of them ran, one upward at another and three not at all, for a 20.5 h gap between the two bases
· Raised: S19
· Disposition: standing, both bases recorded at the item so the gap between them is visible rather than latent, and the ruling holding at either

**F-226e** method: an item whose scope moved between its pricing and its landing is outside the calibration fit and carries n/a, which is the convention the agent-parallel record now states at the case that raised it
· Raised: S19
· Disposition: closed on the convention half, the attended record's n/a keeping its narrower meaning; the residue split itself stays open where it was raised
· Restates: F-205l

**F-226f** owed-act: an agent-parallel actual is a sum over an item's authoring, verification and repair passes and no cell records how many, so two items stating one figure may be one pass or four with nothing telling them apart
· Raised: S19
· Disposition: open, reported and not closed; recording it changes what every future agent-parallel cell carries, which is the plan's to state and not one item's to impose on the cells already landed

**F-234a** method: a register act closes a gap the plan reported and nothing carries the answer back to the cell that reported it, the entry's disposition moving while the bullet goes on saying the question is unstated
· Raised: S20
· Disposition: closed, M3.6a's five taken gaps now naming the entry that answered each; the general case stands, K-61 reaching no checklist finding bullet and K-82 holding the register total and never the two halves' agreement

**F-234b** method: a disposition moved to closed while the plan bullet it indexes still read *reported rather than closed*, the register owning disposition and the note owning content so the half-repair is the expected shape
· Raised: S20
· Disposition: closed, M1.9's and R1c-i's bullets past-tensed and each naming the act F-142i and F-204 already record

**F-234c** measurement: a landing falsifies the decline that priced it, four present-tense sentences across two cells and two dispositions here asserting there is no continuous integration in this repository after the push workflow landed
· Raised: S20
· Disposition: closed, each repaired to what is true and the workflow named; it is F-198d's class run in the opposite direction, from the act back onto the decline rather than from the decline onto the forward claims

**F-234d** method: a figure an artifact computes about itself was transcribed into the plan rather than cited, and drifted by twenty-three members while the artifact went on computing the right one
· Raised: S20
· Disposition: closed, M3.6a's generated-family and early-release figures re-taken from the artifact that computes them

**F-234e** measurement: a count of a proof file's obligations moves when a later item adds to that file, so a cell that counts its own artifact understates it while the exit-evidence figure beside it stays frozen and right
· Raised: S20
· Disposition: closed, the count deleted rather than re-taken, the next statement moving it again and no rule reading it

**F-234f** method: a denominator nothing owns goes stale at the next landing where the numerator does not, three sites carrying one against a total a sibling act had already moved
· Raised: S20
· Disposition: closed, each denominator dropped where a live site or a rule's own passing line already states it

**F-234g** method: a roster sentence stops enumerating, and the same document names the omitted item complete in its own summary with nothing reading either
· Raised: S20
· Disposition: closed, the validation list replaced by the rule it was enumerating and the lane list and two sequencing rows cut to what is open

**F-234h** owed-act: the truth of a prose sentence is what no rule in the registry is about, and ten of the thirty claims repaired here are figures rather than judgments, so the gap is not confined to sentences a rule could not reach
· Raised: S20
· Disposition: open, reported and not closed: what holds a figure is an owner per figure, which is K-24's device and one edit per figure rather than a rule

**F-235a** measurement: the tools' own page enumerates the commands under one entry point in a table transcribed from the entry point's order, and it stopped at seventeen where the entry point carries eighteen, the command that landed after it writing its prose and its console lines and no row
· Raised: S21
· Disposition: closed, the row written where the entry point's order puts it; nothing under `tools/vos/checks/` reads that table, so the drift is a person's to catch and the page's own prose is what caught it

**F-235b** measurement: a sentence describing the one input directory this repository does not author describes one artifact where the directory now carries two, and sends the byte-identity claim to the artifact whose generator this gate cannot run
· Raised: S21
· Disposition: closed, both artifacts named and the claim split the way the rule's own table splits it, outright for the encoder table's generator and against the index and the owner record for the bundle's

**F-235c** measurement: the capability-format reader names five documents outside the model and the page describing it says four, the fifth having landed in the same commit that wrote the sentence
· Raised: S21
· Disposition: closed, the figure re-measured against the reader's own file constants and the sites they carry

**F-235d** measurement: the rule registry's closing section declares every rule named under exactly one of four classes, on the stated ground that a class list which stopped growing would be that document's own defect, and one rule was named under none
· Raised: S21
· Disposition: closed, the rule added to the total class with the ground its own membership takes, an enumeration the tool holds itself rather than one a sentence locates

**F-235e** measurement: a rule row locates its window by a directory in the cell that says what passing means and by the enumerated sites in the cell that says on what ground, so the row contradicts itself and only the ground was carried when the window last widened
· Raised: S21
· Disposition: closed, the locator deleted from the passing-means cell, which is this document's own repair for a claim that has drifted from what its check decides

**F-235f** measurement: the checker's own module map closes its enumeration at eighteen groups, with the words *three further* and *last*, where the tool runs twenty-three, and five groups landed under a map nothing holds
· Raised: S21
· Disposition: closed, the five written into the map's own column form rather than the two closures being dropped, a map that names some of a tool being weaker than one that names all of it

**F-235g** measurement: a lane split written when the generated table held one row says the emitter cannot run at this gate at all, and the table has since gained a host row whose generator is Python over this checkout and is re-run at every landing
· Raised: S21
· Disposition: closed, the split restated per lane in the docstring and in the paragraph refusing to run the generator, the registry row for the same rule having carried the host row a landing earlier and the module's prose not

**F-235h** measurement: a docstring counts the sites restating the interpreter floor by hand at seven where the table holds nine, and states the window as a directory the ninth sits outside, the neighbouring docstring in the same module having been carried at the act that added it
· Raised: S21
· Disposition: closed, the hand counts replaced by the enumeration's own name on the precedent the module already sets one rule up, and the window restated as the sites

**F-235i** measurement: three wall-clock figures for the host gate wave stand in the wave's own docstring, and a fourth beside a rule's cost, at a tool whose README declines to quote one and over a mutant population that has since grown by half
· Raised: S21
· Disposition: closed, the figures deleted rather than re-measured, on the ground the register already carries: a median is a property of the checker it was taken at and this host does not reproduce a wave figure within a factor of two
· Restates: F-128n

**F-235j** measurement: the wave's own docstring says nothing runs the gates but a person, by hand, before anything lands, over a workflow that has run the wave and the tools' tests at every push and pull request since it landed
· Raised: S21
· Disposition: closed, the sentence repaired where it stands and the workflow named beside it; the page and the working rules were carried at the landing and this docstring was not
· Restates: F-198d

**F-236a** measurement: the reviewer onramp incorrectly denied the existing CI workflows and described every gate as manually run
· Raised: S22
· Disposition: closed, the sentence rewritten to say which of the six commands runs unattended and which do not; F-198a's ground and F-181's disposition rest on the same fact and are reported rather than closed here, being standing findings of other items

**F-236b** measurement: the `test_cheri_insts.sail` header incorrectly described its properties as the only capability-instruction tests despite the purecap corpus
· Raised: S22
· Disposition: closed, the clause deleted and the header stopped at the half that holds

**F-236c** measurement: a second unit-test header called its properties the whole of the machine's own regression corpus and the commit that falsified it is the commit that last edited the file, creating eleven purecap programs while it had the sentence open
· Raised: S22
· Disposition: closed, the sentence deleted, the `riscv-tests` explanation beneath it still true and kept

**F-236d** measurement: one program's trap accounting is stated in two tracked files and both are wrong in opposite directions from one authoring commit, the source header undercounting a path the program takes eight times and the corpus document breaking a correct total of eight into five capability violations where the program raises six
· Raised: S22
· Disposition: closed at all three sentences in one act, against the program itself and the count the manifest records

**F-236e** method: a rule that recomputes a quantity from a source does not read the prose restating that quantity beside it, so a member's check count can be machine-confirmed while the member's own header and the document's own row each state a different number
· Raised: S22
· Disposition: open, reported and not closed; holding a header against a check count means deciding which sentence in a comment is a count, which is a reading and not an arithmetic, and the three sites now agree so a rule would report ok about a tree already repaired

**F-236f** measurement: a corpus program's header states the register convention at a different register from the document that owns it, `c10` upward against `c8` upward, eight lines above the same file's own move into `c8` and refuted for every member
· Raised: S22
· Disposition: closed by taking the owning document's figure, the restatement kept because a program's header is read by somebody holding that program open

**F-236g** measurement: a landing repaired one of two sites in one document that state the same fact, rewriting the section that says the encoder table is generated and carries the vector arithmetic while the absence table went on giving *encoded by neither the assembler nor a member* as its ground
· Raised: S22
· Disposition: closed by narrowing the ground to the member half, which is the half that holds and the half the row's own closing cell already names, and by qualifying the section preamble, whose blanket claim that no row is a corpus-side gap the narrowed row would otherwise contradict

**F-237** measurement: one hash-separation field was described three ways as a total-separation `extend_separates` no hash function realizes, where RotFirmware.v's field is the finite `extend_separates_on_the_chain` discharged by conversion over a concrete extension; the three sites were Keccak.v's finding c, the M3.4a bullet, and F-205g
· Raised: S23
· Disposition: closed, all three repaired to the finite-instance reality, F-205g's own text reworded with them

**F-238** measurement: a completed item was missing from the summary's own `Completed:` roster, which ran S19, S20, S21 and jumped to M0.1, S22 having landed as one of the three stale-claim lanes and been dropped from the roster no rule reads
· Raised: S23
· Disposition: closed, S22 inserted where it belongs

**F-239** measurement: a crown-jewel row named one primitive's functional reference where two exist, row 14 naming only Keccak.v after AesGcm.v landed the day its clause was written
· Raised: S23
· Disposition: closed, AesGcm.v named beside Keccak.v, the row's partial class unmoved so no coverage standing moves

**F-240** owed-act: a crown-jewel statement artifact exists for a row that reads not authored, DischargeSequence.v stating row 26's ordering as rows 14 and 17's artifacts state theirs, but row 26's conferred vehicle is a devicetree rider and its flip cascades to the crown-jewels totals and the coverage standings
· Raised: S23
· Disposition: open, reported to the crown-jewels owner as a judgment the R-05-150 review rules rather than a mechanical repair

**F-241** owed-act: the findings register's continuous-integration framings are stale against host-gates.yml and the F-229h README repair, at F-198a, F-181 and F-198b and at the README wave-figure characterization of F-128n and F-235i
· Raised: S23
· Disposition: open, each self-corrected in its own disposition, kept deliberately by F-236a, or another item's disposition to restate, so left to the item that owns each

**F-242** measurement: a sweep finding was verified false, the off-clock gap list not undercounting because row 23's probing-model statement is authored by the Post-M10 probing cell and so sits outside the no-item-authors gap, unlike row 24 which is only stood over
· Raised: S23
· Disposition: standing, recorded so it is not re-proposed as a repair

**F-243** measurement: a proof-file comment claimed a sibling carries no edge, template, pool or format, where SupervisionTree.v carries capability-grant edges and PoolLow/PoolExhausted pool signals
· Raised: S24
· Disposition: closed, HandlerGraph.v's nouns scoped to the handler graph's own subjects so the no-shared-subject argument holds

**F-244** measurement: a proof-file comment attributed R-07-028's discharge to M6.0b, the IDL profile unrelated to the initial capability distribution, where R-07-028 is stated by M3.3 and its discharge is deferred per field-bindings
· Raised: S24
· Disposition: closed, EndpointIPC.v's attribution corrected to M3.3-stated and discharge-deferred

**F-245** measurement: a proof-file comment credited M1.2's axis-6 paragraph with M1.9's own "lands two items later" phrasing, M1.2's axis-6 now recording M1.9 ahead of it
· Raised: S24
· Disposition: closed, MemoryPlan.v's attribution corrected

**F-246** measurement: a no-shadow inventory named the four record types where RingContract.v exports five, labels beside the other four and present at authoring
· Raised: S24
· Disposition: closed, CopyRingService.v corrected to five, the no-shadow property itself verified true at zero collisions

**F-247** measurement: a proof-file comment named `shared_cell` where the function is `is_shared_cell`
· Raised: S24
· Disposition: closed, CopyRingService.v corrected

**F-248** measurement: PartitionContext.v's gap-list and the M4.2a plan cell report seven register gaps, a budget reading and two further findings as owed, all closed by S1's R-07-029a, R-07-031b, R-07-027a, R-07-037c, R-07-037d, R-15-220a, R-11-023's amended Accept and a struck registry row, with S1 having carried the closures to the findings-register index but not to the note's prose
· Raised: S25
· Disposition: closed, both prose sites carried back at S25 with three co-stated sites inside PartitionContext.v; the register index (F-157 through F-164) was already current, which is the one-fact-one-owner split

**F-249** measurement: CyclicExecutive.v reported R-11-023's criterion narrower than the check and unresolved, where R-11-023's amended Accept enumerates the four quantities and makes never-occupants load-bearing
· Raised: S25
· Disposition: closed, carried back

**F-250** measurement: Keccak.v's item d named the AEAD as residue at M3.4c and absent, where it moved to M3.4d and AesGcm.v authors AES-GCM
· Raised: S25
· Disposition: closed, item d repaired, the same class as S24's crown-jewels row-14 fix

**F-251** measurement: Keccak.v claimed the 12-round known answer was cross-checked against a standard library's SHA-3, a cross-check the Sail harness header scopes to eleven digests rather than to a permutation state
· Raised: S25
· Disposition: closed, narrowed to what the harness header records

**F-252** measurement: AesGcm.v's reading 5 said five AES step mappings and named four, AES having four round steps
· Raised: S25
· Disposition: closed, corrected to four

**F-253** measurement: SupervisionTree.v said the design literals are five and listed four at three sites
· Raised: S25
· Disposition: closed, corrected at the header, the count block and the each_unit_once comment

**F-254** measurement: an audit finding flagged SupervisionTree.v:47's "S12 records the purecap Bedrock2 backend does not exist" as blocks-a-fresh-read, reading "S12" as the file's obligation label rather than the S12 reconnaissance checklist item, which does record it
· Raised: S25
· Disposition: standing, the claim verified correct and the label collision disambiguated rather than repaired as a defect

**F-255** method: stale-claim repairs require statement review, illustrated by four corrected factual errors and five co-stated sites requiring alignment
· Raised: S25
· Disposition: standing, the four corrected and the five aligned; independent statement review addresses this class

**F-265** method: the critique's work-list paragraph counts its open items by class in a sentence no rule reads, a search of tools/vos for "open items are" and "work list" returning no check, so a miscount after a deletion passes every gate
· Raised: S26
· Disposition: standing, recounted by hand at S26 to the two B items and reported rather than held, a rule over a non-normative document's own bookkeeping being an edit no lane was allocated, K-109 reserved and unused

**F-266** measurement: the critique's line 80 restated the reduced-software-tier composition where no register entry owned it, against the critique's own rule that a disposition another document owns is cited and never restated
· Raised: S26
· Disposition: closed, R-01-002a booking the composition and the line citing the entry in place of the sentence

**F-267** measurement: four restatements disagreed with their owners: R-15-172 forfeits pooling rather than leaving pools mostly empty; R-15-173a's anchor precedes r-15-247; CJ-VELUS and CJ-HAL are two targets over six inventory rows; and R-06-015a's budget is per proof over the closure
· Raised: S26
· Disposition: closed, all four corrected against their owners at 4984708

**F-268** owed-act: the reading R-17-048a now schedules at each re-pin act of the CHERI lineage has no dated baseline, no artifact recording which emulators, independent CHERI implementations and re-checking provers are eligible at the current pin, so the first reading at a re-pin act is a survey rather than a diff
· Raised: S26
· Disposition: open, an S-item of S17's shape being the act if a baseline is wanted ahead of the next re-pin, none scheduled and the sentence as landed owing nothing before that act

**F-269** measurement: the refutation check item 38's second arm owed, a grep of the register for biometric, fingerprint, face and trusted-path sites returning 22 lines at 4984708, found one contained consumer whose output the machine accepts, the biometric matcher R-12-016 places in the contained non-TCB class, so a quality-only residue stated over the whole class would be false for that device
· Raised: S26
· Disposition: closed, R-12-004 carving the matcher out as a bound on authority under R-12-019 and R-17-054 rather than as a quality figure or a proof, the consent front-ends being taken by the trusted-path agent under R-15-144 and so outside the class

**F-324** measurement: the ungraded branch's array sits on the same planar tier as the cores (R-15-108a), a tier R-15-161 keeps off gate-all-around and CFET and R-17-063b keeps on a frontside-powered fully-depleted SOI node an infra-red probe resolves, while the density band the budget is derived from is stated for high-density SRAM at leading nodes, so the band does not name the process assumption it is stated under
· Raised: S27
· Disposition: open, reported and not closed; every reading of it moves the budget down or leaves it alone and never up, so it does not block the alignment, and the act that would close it is the macro measurement R-15-247m already owns

**F-325** owed-act: two derivations of the same quantity disagree by a third and no rule holds them together, the inspirations tree deriving about 2.6 MB/mm² usable per full-reticle tier, which is 54.7% of its own raw macro figure, where the register's band with the metadata above the payload gives 27.6 to 46.0 Mb/mm² of payload, so the same all-array half field is near a gigabyte under the one and 1.381 to 2.30 GB under the other
· Raised: S27
· Disposition: closed by c66c9421, which replaced the inspirations tree's derivation with a citation of R-15-170, R-15-173a and R-18-004b, leaving the register the one owner of the quantity

**F-326** method: the next unallocated checker-rule id was named as unspent at two sites, a completion-log note recording what its own gate measured and an open finding's disposition beside it, so allocating that id falsifies a sentence in each, and only one of the two is a document an act may carry, gate-time evidence staying as written
· Raised: S28
· Disposition: closed at S28, the open disposition carried to the act and the gate-time note left as written; what generalizes is that a claim about which id is free is a claim about the registry's state and belongs where the registry is read rather than in a note that freezes

**F-327** owed-act: the rule holding the map's device regions reads the compositions and the configuration template and never the SoC map package the RTL reads, which carries the same per-region bits and is generated from the primary composition rather than authored beside it
· Raised: S28
· Disposition: open, reported and not closed; the generation is K-88's subject so the source is held and the package inherits it, and what would close it is a re-derivation of the package beside the rule rather than a second reading of the same bits

**F-328** method: R-15-013's criterion states that both its rosters are read off the citations, every declined hedge citing the clause at the point of decline, but no standing decline carries that citation in its own register entry, the citation standing in the prose specification which R-05-152 makes commentary rather than the artifact the gate audits, and the register reaches four of the five only through R-15-200's criterion naming PMP, the IOMMU, MTE and the Harvard split in passing, while the shadow-stack decline is reached by none of them
· Raised: S29
· Disposition: open, reported and not closed; the admissions do carry the citation in their own criterion lines, so the defect is one-sided, and what would close it is a citation added at each declining entry rather than a roster kept somewhere. **The shadow-stack decline is the member an act built on R-15-200's roster would miss**, that roster naming four mechanisms and not it, so a closing act enumerates the declines from R-15-013's own subject rather than from the one criterion that happens to list some of them

**F-329** owed-act: the enumeration R-15-013a obliges is not bounded from outside, a reviewer always being able to name one more function a structure performed in the architecture it is taken from, so the criterion decides that a named function carries a disposition and never that the naming has finished
· Raised: S29
· Disposition: open by construction; it takes R-15-010's shape, an enumeration whose members each carry a recorded disposition and where a member the review gate adds stands as a finding until disposed, which makes incompleteness visible without making it decidable, and the residue is the review gate's rather than a rule's

**F-330** method: the Current summary's completed roster is a derived fact stated by hand beside figures the tool recomputes, and no source under tools/vos read it, so two consecutive landings added themselves to the recomputed lists and not to the roster and both passed every gate over a sentence stating a set it no longer described
· Raised: S30
· Disposition: closed at S30 by K-102, which holds membership in both the roster's directions of standing-in, an item counting as named by its own id, by a parent, or by its children; what generalizes is that a sentence sitting among recomputed figures is the one most likely to be assumed recomputed

**F-331** method: a seeded defect whose site is shared with a list another rule recomputes is read by both rules and isolates neither, and the selftest reports the case as a survivor rather than as an ambiguous site, so the seed reads as a rule that does not reach its subject when what is wrong is the choice of site
· Raised: S30
· Disposition: open, reported and not closed; K-102's own case is narrowed to a run the roster alone carries, and what would close it generally is the selftest naming which rules read a seeded site rather than only that more than one fired

## Q · Assessment actions

**F-259** measurement: the estimates' headline blended five workload classes sharing no comparator into one parity-or-better sentence and restated the general-scalar band's ends and an approximate midpoint at three sites the band rule's pattern never reaches, the vector-crypto row excluding secret operands and the second-class row calling token generation bandwidth-bound beneath it
· Raised: Q1
· Disposition: closed, the headline split into five claims each naming its comparator, the row or entry owning its figure and its status, the secret-operand path and the token rate preserved as unknowns, and no figure restated

**F-260** measurement: the porting guide restated the old headline as parity-to-many-× outside the estimates, so a repair to one document left the tree with two headlines
· Raised: Q1
· Disposition: closed, the sentence naming the scalar comparator and the non-secret scope and linking the split headline, with the critique's paragraph and the plan's own Q1 cell repaired in the same landing

**F-261** measurement: the README's five overview repairs stand at seven sites under the six site predicates, with no link into the repository over the design highlights and no README edit owed, an expected line number measuring one off because a table's header rule sits where the row was expected
· Raised: Q1
· Disposition: closed, verification only and no edit, the predicate recorded beside the count

**F-262** method: a result carries host elapsed time, target model cycles, FPGA observations and silicon measurements as four column families that are never summed, averaged or converted, a host benchmark figure entering a target column being a record that says something nobody measured, and a wall-clock verdict needing the model's latency magnitudes and the operating point on the model family and the operating point alone on the FPGA and silicon families
· Raised: Q1
· Disposition: closed, two predicates of the product-gate contract stating it, Q4a's host benchmark runs being the first consumer

**F-263** owed-act: the product-gate contract's five declared parameters, sustained device power, enclosure temperature, update turnaround, the inference KL-divergence ceiling and the top-1 agreement floor, are proposed with a ground and what would change each and bind nothing, the envelope being the one R-18-004a's fifth Accept says reaches no pre-silicon gate and Q10 reserves to the product's owner
· Raised: Q1
· Disposition: open, the ratification the product's owner's; a verdict read against a proposed value is a reading and one predicate of the contract refuses a report that says otherwise

**F-264** owed-act: no register entry states an input-to-response bound across a change of focus, R-11-023 fixing the focus rebinding at a major-frame boundary and R-11-006 fitting the slots to that frame, so that the interval an input latched before the boundary waits is composable from the major frame and R-11-022a's bound, R-17-007 timestamping the change to the unfocused and no entry stating the composed interval as an obligation, which is the interval the product-gate contract's worked example fails a candidate on
· Raised: Q1
· Disposition: open, reported as a register gap and not closed, a bound over the focus rebinding being a register act

**F-276** owed-act: the memory plan's export declares owner and bank absent by name because R-08-011's plan as M1.9 states it carries neither, so R-08-012a's bank-spreading term is stated over banks the plan does not model and R-08-045's per-line-item charge is read over region indices with no line item named
· Raised: Q5a
· Disposition: open, reported and not closed; whether the plan gains a `bank_of` and an owner field is a register act at R-08-011 and R-08-012a, and the export carries each absence with its ground until one is taken

**F-277** method: R-08-012a's first objective, the proven simultaneous peak, is decided by live ranges and lengths alone, so a search that moves slot bases cannot improve it and reaches only the span, the unused reservation and the padding after it
· Raised: Q5a
· Disposition: closed, the report printing the footprint unmoved on both sides and the search contract refusing a footprint gain attributed to a base search as PS-7

**F-278** measurement: the demo plan's bases were chosen to exhibit refutations rather than to be tight, so the admitted assignment 32 bytes tighter in island 0 and 16 in island 1 at `2957352` establishes that the machinery reaches an assignment the standing one is bettered by and credits nothing to the product
· Raised: Q5a
· Disposition: closed, the report's verdict line and the contract's PS-4 stating that any gain over the demo plan is over witness values carrying no composition claim; the checklist's gains table for Q5 is not realized by it

**F-279** measurement: the scout brief refused OR-Tools on ortools 9.15.6755 shipping cp310 to cp313 wheels only, and the same PyPI record read 2026-09-05 lists 34 wheels over cp39 through cp314, so the ground was false the day it was written
· Raised: Q5a
· Disposition: closed, the contract and the note refusing the solver on the item's own order instead: CP-SAT is admitted only where a coupled placement or scheduling search justifies it, the enumeration completes over its declared set with nothing coupled, and a dependency is selected at the milestone that reads its licence and pins it

**F-280** method: the island quantum is the gcd of the standing plan's bases from the island's base, which makes the standing plan a member and the set walkable and also makes a plan at coarser offsets yield a coarser grid, the finer grid at every granule multiple (356,944,861,377 and 7,321,746,600 points at `2957352`) being counted and never walked
· Raised: Q5a
· Disposition: closed, the predicate stated once in the tool and printed at the head of every report, the finer set's size printed beside the enumerated one, and completeness claimed over the declared set alone under PS-3

**F-281** owed-act: docs/implementation/placement-search.md quotes the tool's candidate-set predicate verbatim in its §2 and restates the check-to-entry pairs of `CONSTRAINTS` in its §4 table, and no rule holds either restatement against tools/vos/memplan.py, so a change to the tool leaves the document stale with no finding
· Raised: Q5a
· Disposition: open, reported and not closed; no rule is added under the fan-out for it, so the landing is declared Tier A rather than Tier B under K-88, and the holder is a K-68 co-stated pin or a rule of K-58's shape at a later act

**F-282** owed-act: docs/background/critique.md:154 says nothing in the corpus prices packings, and this landing prices a packing on span used, unused reservation and padding over a witness plan, so the sentence is a claim to re-read on landing while the paragraph around it (critique.md:144-159) names no item and is not answered by a witness-plan search
· Raised: Q5a
· Disposition: closed, the sentence repaired where it claimed the corpus prices no packing: the placement search is named there with the three scores it ranks and the bank and latency-class terms it carries none of, so the paragraph's objection stands unsoftened and the paragraph itself stays

**F-283** owed-act: the item's fourth bullet compares placements on the admitted workload and no composed roster exists to compare on, the demo figures being witness values, R-18-004d's demonstration set unauthored, R-18-004b's per-class resident bytes summed by a whole-program plan that does not yet exist and the absolute limits Q1's to state, and the cost inputs the Q table names are all pending so nothing is rounded
· Raised: Q5a
· Disposition: open, Q5b's; the report's status line states the comparison as not taken and why, and the residual lines print every cost input as a symbol

**F-294** measurement: the lowering route's checked relation covers only the first of the four boundaries between an operational Gallina source and this machine, the derivation closing under no axioms, the printer beneath it carrying no theorem in either of its two editions, the compiler beneath that carrying a theorem about a target the register forbids, and nothing relating any of it to the model
· Raised: Q2a
· Disposition: standing, the boundary count being what the demonstration measures rather than something it can close, and the note claiming one boundary and naming the three it does not reach
· Restates: F-131a

**F-295** measurement: the maintenance cost of this route runs asymmetrically, a constant moved in the generated owner costing zero lines of the component and one regeneration while a precondition moved in the component stops the derivation at every reduced site and emits nothing, so regeneration absorbs a declaration change and does not absorb a specification change
· Raised: Q2a
· Disposition: standing, measured by two probes on one component and recorded as the term a widening of the technique pays

**F-296** measurement: the capability printer's stubbed arms on this component are the whole set the program needs and no more, sixteen distinct arms against the nineteen the lowering item measured on its own program
· Raised: Q2a
· Disposition: standing, nothing here resting on the capability output and the arm set being the size of the gap against the backend the compiler milestone's five open children author
· Restates: F-131i

**F-297** upstream-defect: the verified backend's register-operation compiler takes no instruction-set argument and maps multiplication, high-multiplication, division and remainder to their own instructions unconditionally, so a pipeline instantiated at the base integer set emits M-extension instructions wherever an array access scales an index
· Raised: Q2a
· Disposition: standing, the alphabet being a property of the compiler's definition rather than of the instance a caller declares, recorded so that a later reading of the verified exit does not take the declared set for the emitted one

**F-298** measurement: the generated C of this component is 5.9 times a hand-written C of the same check by bytes and 2.4 times by instruction, the route re-materializing each bound test and giving every refusing path its own status assignment, with the printer's preamble a seventh of the difference
· Raised: Q2a
· Disposition: standing, and the proof side of the comparison is not taken, no refinement of this check existing in the tree, so the figure decides size and alphabet alone

**F-299** owed-act: the generated interface artifact fixes every encoded width, size and case count and fixes no field order, carrying the descriptor's order only as the summation order of two size definitions, so a consumer computes its offsets by restating the typed profile's section 4.2 prose and no lemma holds the restatement to it; because the direction and content-type widths are both one byte, a profile that swapped those two fields would move no numeral, fail neither reflexivity lemma in the component and change no emitted byte while each read took the other field's byte
· Raised: Q2a
· Disposition: open, an order object in the artifact its own generator writes would close it and neither the artifact nor this lane's component is where that act sits, and the recipe states the field order as restated rather than read in the meantime

**F-300** owed-act: the lowering item names a wire parser as its component and the tree carries none, the wire-format inventory row reading not authored, no item on the plan authoring one, and no decoder over bytes existing under the proofs tree, so the demonstration authors its own component under the tools tree
· Raised: Q2a
· Disposition: open, the inventory row unmoved by this landing and the shipped parser still owed

**F-301** owed-act: two register entries assume a single lowering path carrying both proof transport and an admissible target, one requiring the synthesis be counted as transport rather than an anchor and the other admitting a verified compilation step with no clause about where the transport stops, and a second program lowered through the same route is again the exit with the C and without the theorem
· Raised: Q2a
· Disposition: open, a register act reported again and not closed, and whether the two are one gap or two is a reading this item does not take
· Restates: F-131e

**F-302** owed-act: the intermediate language the register entry, the specification and the plan all name for this route is emitted by neither of its exits on a second program as on the first, the reaching exit emitting C source text and the verified exit encoded machine words
· Raised: Q2a
· Disposition: open, a register act reported again and not closed
· Restates: F-131j

**F-303** owed-act: the proof gate's switch carries four Rocq libraries beside its prover today, installed by other work, where two tracked sites state that emptiness as a deliberate property of the gate's reach, the licence page's QuickChick paragraph and the comment restating it in the QuickChick command's own source
· Raised: Q2a
· Disposition: closed at Q38e, neither named site stating the emptiness any longer and the four that still did, gallina.py's docstring and the Vectors.v, FreezeModel.v and Properties.v headers, placing the Stdlib-only harnesses in the proof switch, which carries the standard library they load

**F-304** owed-act: R-18-004a(vii)'s inference member and R-18-004b's bandwidth line are jointly satisfiable only at an M-class grant well above the 8 GB/s that entry states as its minimum, and the 20 GB/s aggregate floor is where the room for it has to be found, that aggregate being required to carry scanout, the compositor, the decode pool and the camera ring concurrently with the grant; the floor's own three-billion-parameter model at a real four-bit density demands 9.29 GB/s on its weight stream alone and 12.50 GB/s with the cheaper cache, 62% of the aggregate
· Raised: Q4a
· Disposition: closed, R-18-004a(vii) retired in [requirements-register.md](../requirements-register.md); no mandatory floor member requires host LLM residency (optional local LLMs use plug-and-play R-04-010b modules or optional R-12-085 software inference with ternary quantization recommended), and R-18-004b's M-class and aggregate bandwidth floors remain over general-purpose workloads plus any composed optional inference

**F-305** owed-act: R-18-004a(vii) states a parameter count and a nominal bit width where R-18-004b's bandwidth comparison needs bytes, and no entry fixes what *four-bit* costs per parameter; every published four-bit format of a model this size costs more, 4.955 bits on the file measured, and the 4.5 bits of the `q4_0` format this publisher does not ship is that block type's own density rather than a whole-file cost, so it is a lower bound on a conversion that keeps a wider embedding as the measured file does
· Raised: Q4a
· Disposition: closed, R-18-004a(vii) retired in [requirements-register.md](../requirements-register.md); nominal four-bit weight density no longer binds the mandatory release floor, and ternary quantization (`PQ2_0`, `PTQ1_0`, `BITCOS`) is recommended whenever optional LLMs are composed

**F-306** method: a commit recorded in a licence table as a named upstream release was the upstream's build tag seven commits past that release, its own binaries reporting a development version; `git tag --points-at` at the pin is the one command that settles which, and a release name read off a release page is not evidence about a commit. Correcting the prose left the tracked machine-readable record the prose cites still asserting the release name, which no gate reads and which an adversarial re-measurement found
· Raised: Q4a
· Disposition: closed, the licence row, the report and the manifest all restated to the commit and its build tag with the release tag's own commit and the distance beside them, the licence reading having been taken at the pin's own files throughout

**F-307** method: a per-file throughput table taken in eight windows over nearly three hours under agent fan-out and across a power change put the widest file fastest in all four of its columns, the reverse of what bytes per token predict, where the same files in one invocation resolved the four-bit file above every wider one at 5.7 combined standard deviations in both of two passes and did not separate the three widest from each other at three repetitions; a cross-configuration comparison is one process in one window with the power state sampled beside it, and the claim it supports is the one its printed errors resolve
· Raised: Q4a
· Disposition: standing, recorded so a later measurement item takes the unit of comparison and the resolution test rather than re-deriving them, the failure being in the measurement design and in reading an unresolved ordering as a result, not in the instrument or the model

**F-308** measurement: the CPU backend of the pinned benchmark maps the weight file and then repacks the block-quantized matrices it has an interleaved kernel for into a second buffer, which for four of five files is every tensor less the 784,384 bytes of `f32` normalizations and for the fifth is its embedding alone, so a host maximum resident set over-states a target's by close to the whole weight set
· Raised: Q4a
· Disposition: standing, recorded so a resident-bytes figure for the target is built from the tensor bytes and the loader's buffer lines rather than read off a host process

**F-309** measurement: on the ladder measured, two five-bit formats 0.131 bits per parameter apart differ by a factor of 5.6 in mean KL divergence and 8.3 points of top-1 agreement, tens of combined standard errors wide, one carrying a single scale over 32 elements where the other carries a super-block scale and minimum plus a per-sub-block scale and minimum over 256; against the four-bit k-quant that same legacy format costs 13.1% more bytes per token for a quality result that resolves on no column, so ordering candidate formats by nominal width pays for width and misses the format that buys quality at the same width
· Raised: Q4a
· Disposition: standing, recorded so a later quantization comparison scores measured bytes against a measured comparator read against its own standard errors rather than against a format's name

**F-310** measurement: narrowing the block type does not narrow a whole file, the tied head and the block scales staying wider, so across one publisher's own ladder the widest-to-four-bit ratio is 1.72 rather than the 2 its nominal widths suggest, the four-bit file's 0.955 bits of excess over four splitting into 0.56 for the `q6_K` embedding and down-projections and 0.39 for the `q4_K` block scales; the performance estimates' 'factor of two to four directly on bandwidth' is stated against a different comparator and is neither confirmed nor refuted, and what is added is that the achievable ratio is a property of the whole file
· Raised: Q4a
· Disposition: standing, no estimate figure edited, the estimates' own row being pinned by the counts group's claim table and a fall being the integrator's to take if it is taken at all

**F-311** measurement: the only permissively licensed dense GGUF at or above the floor's size publishes no unquantized weight at its pinned revision, so the widest weight and therefore the quality comparator's base is an eight-bit file and every divergence in the column is measured from an 8.5-bit file rather than from the model. The base scored against itself returns zero mean KL divergence, 100.000% top-1 agreement and a delta-p RMS of 0.001%, so two of the three columns pass; its ln perplexity ratio to itself is 0.00398 plus or minus 0.00161 rather than zero, which that agreement cannot honestly produce, and the residual bounds what a perplexity comparison over this corpus and chunking resolves
· Raised: Q4a
· Disposition: standing, recorded so a later quality threshold states which base it is a threshold against and which of the tool's columns it may lean on; the cause of the ratio column's residual is not settled at the pin here

**F-312** measurement: the tokenization and sampling time the host benchmark's own documentation excludes cost under a tenth of one percent of total across five end-to-end runs, so what a separate end-to-end run is worth here is the first-token latency and the maximum resident set rather than a correction to the throughput figure
· Raised: Q4a
· Disposition: standing, recorded so a later run takes the end-to-end pass for the two figures the benchmark does not report rather than for a correction it does not need

**F-313** measurement: R-18-004b's usable second-class payload is at least 4 GB less an exclusivity fraction of at most 20%, summed over R-15-247s's second list for the whole roster, and it states no per-consumer figure by design, so a single-consumer measurement cannot be closed at that entry and the 3.2 GB it composes to is a floor rather than a value; the floor's own projected inference model takes 88% of it under the cheaper cache before any other consumer is placed
· Raised: Q4a
· Disposition: standing, no per-consumer figure asserted anywhere, the entry's own criterion forbidding one; what a composition may give inference is the memory plan's at composition

**F-314** method: two of five downloaded weights ended at `curl` exit 56 at 57% and 32% of their length and were refused only by comparison against the digest the publisher's own tree listing states; a file verified by existence, by a plausible size, or by a digest computed over the bytes received would have yielded figures for a truncated model
· Raised: Q4a
· Disposition: standing, both files re-fetched whole and every measured digest recorded beside the listed one in the tracked manifest, so a reader can re-check the identity of every byte measured

**F-315** owed-act: R-18-004a(vii) places the inference model wholly resident on the second class and fixes nothing about the KV cache, and R-15-247s's second list names bulk by volume and model weights and names no cache, its criterion being latency-criticality, which a cache read once per generated token can be argued either side of; at the floor's declared context that cache is 1.21 GB under an f16 format and 0.64 GB under `q8_0`, a third to a half of the weight stream, so the class it sits on moves the measured four-bit demand between 12.46 and 18.50 GB/s and moves the resident comparison by the same term
· Raised: Q4a
· Disposition: closed, R-18-004a(vii) retired in [requirements-register.md](../requirements-register.md); no resident LLM is required by the first-release floor, and on any optional R-12-085 host inference composition KV-cache placement stays the whole-program static memory plan's (R-08-012a) with ternary quantization recommended

**F-332** measurement: the pinned capability-helper property suite loads at neither Sail 0.20.2 nor the narrowed capability record, `EXTZ` being a type error and the property bodies reading `internal_E`, `reserved`, the flags field through `getCapFlags` and `setCapFlags`, and `uperms`, so the pin's `smt` target cannot be pointed at this model and connecting it is a transcription rather than a run of the pin
· Raised: Q3a
· Disposition: closed, the 24 properties restated at the frozen widths in model/model/unit_tests/cap_properties.sail with the upstream notice retained at model/LICENCE.cheri-verif, THIRD-PARTY.md's pin row moved from `pinned to read later` to `read` and its two no-tool-runs-either-target sentences rewritten; S12's frozen note is unaffected, stating what the upstream's targets do rather than what this tree runs

**F-333** owed-act: five of the pin's 24 properties are unstatable here because `getRepresentableLength` and `getRepresentableAlignmentMask` left with `cram` and `crrl` at M0.6f, and the contract they stated, which moved to the static memory plan, is restated by no property and booked as a checkable claim by no register entry
· Raised: Q3a
· Disposition: open, reported to R-15-007k and R-08-011 as their obligation rather than the capability format harness's, and named by property in the transcribed suite's header so the gap is visible where a reader looks for them

**F-334** owed-act: R-15-007a says the format's own property harness owes the containment domain as a case, and the harness now states it, `propSetBoundsContains` and `propSetBoundsWellFormed` both proving over the whole input space while the probe that drops the domain is satisfiable, but an SMT verdict over the Sail functions is evidence and not the representation-correctness proof the entry names, and the entry's malformed-set clause asks for a characterization over all 19-bit bounds triples where what is proved is a statement about the set `setCapBounds` reaches
· Raised: Q3a
· Disposition: open, reported and not closed; whether a proved `$[property]` discharges the owed case, whether the entry's wording moves, and whether the malformed-set clause takes any of this are register acts

**F-335** measurement: the suite's two guarding premises were put to the solver as the properties that drop them rather than assumed, the property asserting that every `Capability` round-trips through the in-memory form coming back satisfiable, so `encodableCap` is not identically true, the three concrete reset capabilities coming back proved, so it is not identically false, and the containment property with its domain inverted coming back satisfiable, so the 2^36 bound in `propSetBoundsContains` restricts something, while the same bound in `propSetBoundsEncodable` is read off `setCapBounds`'s own exponent choice and no probe pins it
· Raised: Q3a
· Disposition: standing, recorded in the suite's header with each probe's body so the guarded implications are not read as vacuous and either reading is reproduced by pasting the body back and running `run.py model smt --property` on it

**F-336** method: `perms_narrow` is a thirty-two-way search the SMT backend unrolls, so a property naming one costs about 390,000 bytes of SMT-LIB and a fifth of a second of solving while a property naming three and a probe naming two each ran past 900 s of emission with no file written and were stopped, which puts the enumerated permission lattice's binary relations, monotonicity in the subset order among them, outside the SMT route until the emission is narrowed
· Raised: Q3a
· Disposition: standing, the three load-side strips R-15-074 asks about stated one per property for this reason; R-15-007b's join is statable at one call and is left to Q3b

**F-337** owed-act: a `run.py seed smt` oracle cannot reuse an emission, a mutant changing the model, so each mutant pays the suite's whole 751.1 s emission before any solving and a sample of ten costs over two hours in one lane before the oracle itself is written, which is why the fourth seed oracle is not built here
· Raised: Q3a
· Disposition: open, referred to Q3b as its first act, where choosing a property subset by emission cost rather than by subject is what makes it payable

**F-338** method: cmake's `git describe --tags --always --dirty --broken` runs under `GIT_DIR` and `GIT_WORK_TREE` and consults the submodules, and a gitlink populated on a Windows checkout reports modified from WSL, so `run.py model reference` printed `0affe37-dirty` with `upstream/sail-cheri-riscv-verif` populated and that same revision without the suffix with it de-populated, at one commit and one worktree with the host-side `git status --short` empty in both readings
· Raised: Q3a
· Disposition: standing, reported and not repaired, the describe site being in the vendored `model/` tree that stays byte-identical to its pin; a lane de-populates before the build whose stamp it quotes, which is what this one did, and the durable repair is `--ignore-submodules=all` at whatever site the tree eventually owns

**F-339** method: the lane's report quoted K-63 as resolving 1,689 requirement citations across 98 model files, and three readings taken since give 1,661 across 97 in the completion log, 1,665 across 97 on main without this suite and 1,690 across 98 at the merge, so the pair matches no tree this repository has had while the file count it was quoted beside did match, and it survived a figure sweep because it sat inside a sentence of evidence rather than in a table, where a number reads as rhetoric rather than as a claim
· Raised: Q3a
· Disposition: closed at landing, the note citing the rule as green rather than carrying a count `check.py` recomputes, on the ground that such a figure moves with work the item never touched and a note is frozen where the rule is not

**F-345** owed-act: exact restoration of a saved merged-register image does not establish revocation sanitation
· Raised: Q22a
· Disposition: open; M4.4 connects the sanitized image or filtered load result to PartitionContext's restore relation, and R2 establishes the actual distributed acknowledgement and device boundary. The bounded host qualification supplies no runtime or universal theorem.

**F-346** measurement: independently safe witness policies can grow conflicting histories after signing a shared prefix
· Raised: Q22b
· Disposition: closed at qualification by requiring bound terminal-quorum continuity or explicitly authenticated rebootstrap under a fresh trust scope. M5.5 supplies the reference-model theorem; M6.2c's production validator remains separate open work.

**F-347** owed-act: a caller-provided public TLS exporter can bind a valid measurement quote to another endpoint's connection
· Raised: Q22c
· Disposition: open at implementation; the qualified model obtains the exporter through the protected local key-owning context and retains one authentication lifetime per connection. M6.9a/M6.9b must realize that boundary, with the theorem at M6.9c.

**F-348** measurement: R-15-111's acceptance criterion grounded the absence of a die-to-die link anywhere in the machine on R-15-146, the peripheral electronic-enable rule, where the owning entry is R-15-162; a citation that resolves and names the wrong owner is the stale-claim shape no citation rule reads
· Raised: Q23a
· Disposition: closed at landing, the citation repaired to R-15-162 in the same act with the ensemble-link clause beside it

**F-348a** measurement: universal session-tag rules exclude the handshake that establishes the ensemble session
· Raised: Q23a
· Disposition: closed at landing, R-12-015d names bounded scheduled establishment processing, while application delivery and origin leaps remain disabled before establishment; the payload entries and coverage cells carry that scope

**F-348b** measurement: a valid slot tag does not authenticate a frame's arrival instant within the same accepted slot
· Raised: Q23a
· Disposition: closed at landing, cross-slot replay rejection is stated separately from the bounded within-slot delay an adversarial wire can impose, booked at R-17-025a beside the compromised-leader timing walk

**F-348c** measurement: the ensemble entries deny a shared mask set while R-17-061b requires copies of one mask set
· Raised: Q23a
· Disposition: closed at landing, R-15-162 and R-15-228b distinguish separate physical dies, packages, memories and unit identities from their common mask-set design

**F-357** method: a terms record gave a row to a candidate its own sources dispose of before terms are reached, splitting a class and contradicting the record's closing paragraph
· Raised: Q27c
· Disposition: closed at repair; CakePB and VeriPB move into the exclusion paragraph with the ground named, the plan's Q27a bullet and the cited foundations reading grouping CakePB with the Lean developments as failing R-05-020's first condition on its prover. Terms decide a consumer only for a candidate that reaches the terms.

**F-358** method: the admitted arm denied that any lower-bound argument exists on either side of the port, contradicting the clause it qualified and the artifacts that compute those bounds
· Raised: Q27a
· Disposition: closed at repair; the scaling experiment's proved-lower-bounds section, R-08-012, R-08-012a and the planner's own fixed floor each state the bound, so the arm now reports the gap as measured and names what is actually absent, a machine-checked theorem behind any of them. The error ran in the direction that made the refusal look better supported than the record does, which is why a forfeit list is read against the artifacts that compute the quantity it forfeits.

**F-359** owed-act: no register entry makes the RTL correspondence record a required artifact
· Raised: Q22d
· Disposition: open, R-15-092's Accept states the fields for an elected version and nothing makes the record required the way R-15-100a makes the absence contract required; requiring it is a new entry or an amendment to that Accept and belongs to the register's owner

**F-360** owed-act: R-18-010's assurance rungs are stated per core and no rung admits a package
· Raised: Q22d
· Disposition: open, both worked examples are packages, which is why both rung lists are empty rather than short and why the tier cells read R-01-002b as a ceiling over the unit; extending the ladder to non-core blocks, or ruling that it deliberately does not reach them, is the register's act

**F-361** method: the register states no tier below evidence tier, so a lower tier cannot be read as a third one
· Raised: Q22d
· Disposition: closed at authoring, the predicate's lower evidence tier is read on R-01-002b's own two-list test as a shorter rung list and a weaker claim rather than as a sub-tier this work would be inventing; a sub-tier is a register act

**F-362** owed-act: no artifact owes the address map a theorem endpoint
· Raised: Q22d
· Disposition: open, its meaning is agreement with the model's `pmaCheck` in `model/model/sys/mem.sail` and no artifact states that relation; assigning an owner is the plan's act

**F-363** upstream-defect: `run.py rtl crosscheck` reads the format package from the checkout with no source override
· Raised: Q22d
· Disposition: open, reported and not repaired, each trial replicated its Verilator invocation by hand; this cell prices boundary qualification and a bounded experiment rather than a tool mode

**F-364** method: a general clause is not a declaration, and ten of the coverage section's rows name their carrier on one alone
· Raised: Q23b
· Disposition: open, no entry names any of the ten and R-09-007's enumeration reaches none; that the clause is not read as exhaustive is visible in the register, R-15-228d putting the frame size in a different artifact by name

**F-365** method: an inventory row's status is not lifted by a stated grammar
· Raised: Q23b
· Disposition: open, crown-jewel row 10 gains this descriptor set as a member and stays `not authored`, the descriptor, its Narcissus correctness pair and its canonicity theorem all being owed; whether one stated grammar promotes the row is K-95's lift and its repairer's

**F-366** owed-act: the link code's family is admitted by the selection predicate but chosen by no measurement this tree carries
· Raised: Q23b
· Disposition: open, the predicate admits both of R-15-119's families, the frame length is unfixed, and the reach and raw error rate are physical quantities none of the five gating artifacts buys, so the family is recorded as owed rather than written

**F-367** owed-act: the endpoint's register offsets are declared by no entry
· Raised: Q23b
· Disposition: open, R-15-002b constrains where the aperture sits and nothing assigns an offset inside it, the same class of gap as the composition constants and recorded beside them rather than filled

**F-368** measurement: a report whose subject is undeclared magnitudes stated a lower bound on one of them
· Raised: Q23e
· Disposition: closed at repair; the lead sentence asserted no plausible link is short of 6.45 MB/s, a bound on the one constant the same report says it cannot decide and which R-12-015d makes bounded above by an undeclared throughput. The phrasing is conditional with a named owner, and the ordering of the terms was always the result

**F-369** method: a refusal derived over two declared parameters reads as a property of the shape unless the alternative is priced
· Raised: Q23e
· Disposition: closed at repair; the refusal above two members was the declared cycle's and the ring's rather than tensor-wise sharding's, and a fully connected collective reverses it at 2.5 times the crypto charge. Pricing the rejected option took fourteen lines of the instrument and moved a verdict

**F-370** measurement: three figures sat outside the file the report said every figure came from
· Raised: Q23e
· Disposition: closed at repair; an FFN width no tracked artifact states, a head count owned by another report's section and a cache constant hand-copied from it are all derived in the instrument with predicates now, the derived cache bytes agreeing with their source section to the byte. The rule the miss breaks is the item's own Check clause

**F-371** method: an entry naming three terms and no composition function invites the reader to supply one
· Raised: Q23e
· Disposition: closed at repair; R-15-171a's rate was read as the minimum of three independent ceilings where R-11-017a's own text puts all three into one member's interval arithmetic as ordinary tasks and grants, so the independence was asserted against the entry the sentence relied on. Stated as an upper bound, with the composition named as Q23d's

**F-372** method: the plan's Owns clause for the module socket named two glosses as states and omitted three
· Raised: Q24a
· Disposition: closed at landing; R-15-228h fixes absent, isolated, detected, reset, authenticated, active and quiescing, where *present* is the condition a card is in from `detected` onward and *admitted* is a property of a unit and design pair rather than of the socket. The contract records both as glosses with the state each produces, and the cell carrying the clause is replaced by this item's landed summary

**F-373** method: a session model can state key ownership and decide nothing about it
· Raised: Q23c
· Disposition: closed at authoring; ownership is stated where it decides an admission or a refusal and is otherwise left to the entry that owns it, a model asserting a property it never tests being a claim rather than a reference

**F-374** method: an event-level oracle that reads a verifier's own predicate off the claim decides nothing
· Raised: Q23c
· Disposition: closed at repair; the oracle takes its predicate from the reference model rather than from the artifact under test, an oracle sharing the subject's own decision procedure being unable to disagree with it

**F-375** owed-act: the link's named contribution cannot bear on the composed conclusion and no entry lets it
· Raised: Q23f
· Disposition: open, R-17-014a calls R-15-228d's schedule and R-12-015d's session the link's contribution, which asserts they do work, but as predicates over a link alone they reach nothing the target concludes; making them bear is a register act

**F-376** owed-act: no entry decides what relation a link's two endpoint labels must stand in
· Raised: Q23f
· Disposition: open, R-15-228b, R-15-228d, R-12-007a, R-12-015d and R-17-003d state the frame grammar, the slot table, the index-only payload and the session, and none states a label relation across the wire; the obligation's instance rests on one and the entry supplying it is owed

**F-377** method: the plan's own Execute clause for this item mis-cited the entry it leans on
· Raised: Q23f
· Disposition: closed at repair; R-05-157 says only that T is the formal reading of the security claim and of G2, and the demand for a distinguishing instance a specification rejects belongs to a different entry, so the clause now cites the entry that asks it

**F-378** owed-act: the survey's strongest language sources resolve to obligations no cell prices
· Raised: Q27b
· Disposition: open, RustCompCert, Lean-MLIR, Tree Borrows, VerusBelt, RustHornBelt and Quiver are the six best-qualified results the sweep added and every one resolves to an obligation booked outside the priced work; opening a cell for any of them is the plan's act and not this record's

**F-379** method: two of the four consumers already held their source before this act ran
· Raised: Q27b
· Disposition: closed at authoring; R-18-018's fourth sub-deliverable names VerusBelt in the register itself and Q19c's cell names Diaframe with its terms, and the conventions give an existing start-from no second discount, so both are recorded as held rather than as newly available

**F-380** method: a draft reported a register obligation as booked nowhere when the register's own trace lines decide it
· Raised: Q27b
· Disposition: closed at repair; R-05-119 and R-05-121 are placed by their trace lines, and a false gap reported against a map is worse than no report because it commissions an act nobody owes

**F-381** upstream-defect: the workflow's expression contexts are held by GitHub at validation time and by no gate here
· Raised: I17
· Disposition: standing, a violation is invisible to `run.py --check --tests` and surfaces as a run that does not exist, which is indistinguishable from the repository having no runs for an unrelated reason; a rule over a one-subject corpus was declined against the cost of transcribing the context table into a tracked artifact, and the residue is named instead

**F-382** method: two restatements of the workflow's command line outside the tools lane went stale with this landing
· Raised: I17
· Disposition: closed at landing; AGENTS.md and the reviewer on-ramp both named the command without `--summary` and both now carry it. No rule holds the pair and the checker is green with it stale, which is what makes the miss a finding rather than a nicety

**F-383** method: the report's preamble carried an acceptance disjunct the item's Done-when did not, relaxing the predicate the report was graded against
· Raised: Q26
· Disposition: closed at landing; the Done-when reads "each scored against the artifact that owns its supply" and the preamble adds "or is declared unscorable with the act that owes the supply named", which is where quantity 2 lands. The disjunct is right and its place was the cell: the plan makes an acceptance predicate the cell's to author before the lane opens, so that an instrument does not arrive carrying its own acceptance criteria, and this one arrived with the instrument. The cell closes with this landing, so the relaxation is recorded against the landing rather than authored into a cell that is no longer open

**F-384** owed-act: the host-run per-pass peak this item asked for is owed by no item after its landing
· Raised: Q26
· Disposition: open, and no artifact owns it; the item asked for a per-pass peak taken from a host run of the same act the device will perform, the report declined it and named M1.10, and M1.10 owns a recorded peak per pass rather than a measurement of a host run while its own join line reads that Q26 prices what those compartments occupy. The host-run form falls between the two and is recorded as an unowned product rather than assigned to M1.10, whose text excludes it; assigning an owner is the plan's act

**F-392** owed-act: no entry tied a second-class domain's retention across a transition to what it holds, so a session-derived domain, the KV cache above all, could stay RETAINED in plaintext through the lock one entry states as keys-not-resident, and the set a wake retained was by no rule the public one
· Raised: Q33, in prose
· Disposition: closed, taken at R-15-247t, which labels every second-class domain at composition and confines RETAINED to the image-derived ones, with R-09-019 and R-15-190a amended to read the label

**F-393** owed-act: no entry bounded the latency of any re-execution of the measured chain, the TRNG contract reporting the start-up sample budget as a term with nothing pushing the other way
· Raised: Q33, in prose
· Disposition: closed at the register, taken at R-09-006b, which makes every re-execution's worst case a composition constant; the ceilings it is read against are DP-6 and DP-7 of the product-gate contract, proposed and binding nothing until ratified, and the development vehicle's own ceiling stays F-000l's

**F-444** owed-act: R-15-247t names the content of some region kinds and not others, so which plan fact decides the label of bulk regions, vector and matrix extents and application payloads, where the KV cache and base-image blocks fall, is unstated
· Raised: Q33, in prose
· Disposition: open, a register act at R-15-247t and R-15-247s, the derivation reading a declared provenance meanwhile

**F-445** owed-act: which island owns a session-derived domain in a macro shared at bank granularity is unstated, and with it how the conjunction rule meets ON exactly when resident
· Raised: Q33, in prose
· Disposition: open, a register act at R-15-189e and R-15-247t

**F-446** owed-act: whether an RoT-sequenced re-entry re-runs the start-up entropy tests is unstated, and so whether verdict-before-draw binds within each re-entry suffix
· Raised: Q33, in prose
· Disposition: open, a register act at R-09-006b and R-15-198a, the entropy clauses applying to the cold path only meanwhile

**F-447** owed-act: whether the reset table is a walk or a dependency graph is unstated, which decides how "and of no other island's" is stated
· Raised: Q33, in prose
· Disposition: closed at R-15-198 and R-15-198a. The table is a dependency-ordered walk with declared suffix entry points. Each release checks its own island's domain readiness and completion. [Reset table contract](../hardware/reset-power-sequence-table.md#2-composition-structure-row-12)

**F-448** owed-act: R-15-198a runs the entropy tests concurrently with every image-derived fill and re-verification, which cannot be read positionally with R-09-006a's verdict before the first draw, R-15-190b's re-verification before an island's kernels are released and R-15-198a's own staging order
· Raised: Q33, in prose
· Disposition: open, the register's owner with RotFirmware.v's reading of the verdict, every admitted table being proved to put the inference island's fills after the verdict

**F-430** owed-act: R-07-037g's lag bound of one request plus one call bound omits the sink, a conforming two-member trace ending at served-time lags of 22/5 against a bound of 4 and the heavy member reaching 67/5 over slot time
· Raised: Q34a
· Disposition: closed, answered by R-07-037g's register act at `d60d7cd5` and discharged universally in Q34b (`proofs/ElasticDispatch.v`: `sink_inclusive_lag_bound`, `cooperative_eevdf_lag_bounded`, `cooperative_eevdf_shortfall_bounded`, and `mutant_omitted_coop_padding_exceeds_lag_bound`)

**F-431** owed-act: the share bound's time base is unstated, and over slot time the intra-slot steps and idle tails accrue shortfall, a single member ending two slots of 12 served 6 of 24 units at lag 18 against a bound of 4
· Raised: Q34a
· Disposition: closed, answered by R-07-037g's register act at `d60d7cd5` (`ServedTime` base) and proved in Q34b (`proofs/ElasticDispatch.v`: `cooperative_eevdf_lag_bounded` and `cooperative_eevdf_shortfall_bounded`)

**F-432** owed-act: which lag the share bound quantifies is unstated, and with it whether dispatch applies EEVDF's published leave rule: without the adjustment a member with work pending starves inside the bound, and with it its accounting lag is 0 while its service lag is -13/2
· Raised: Q34a
· Disposition: closed, answered by R-07-037g's register act at `d60d7cd5` (accounting lag with published virtual-time leave adjustment and work conservation) and proved in Q34b (`proofs/ElasticDispatch.v`: zero-sum preservation `coop_published_leave_preserves_zero_sum` and `zero_sum_implies_eligible_exists`)

**F-433** owed-act: which members are live for the share bound is unstated
· Raised: Q34a
· Disposition: closed, answered by R-07-037g's register act at `d60d7cd5` (every enumerated member competing while active with work pending) and proved in Q34b (`proofs/ElasticDispatch.v`: `coop_step_invariants` and `cooperative_eevdf_lag_bounded`)

**F-782** owed-act: R-08-047b bounds a heap allocation to its size class rather than to the length requested, `HeapNarrows`'s grant carrying no requested length, and no entry decides which of the two "exactly that one allocation" means
· Raised: Q34c
· Disposition: closed, answered by R-08-047b's register act at `d60d7cd5` (granule-exact narrowed request length without runtime `CRRL`/`CRAM`) and proved in Q34c-i (`proofs/ElasticPool.v`: `std_size_classes_discharge_r15_007k`, `requested_length_granule_exact`, and `narrowed_grant_preserves_bounded_exactly`)

**F-783** owed-act: `HeapNarrows` omits zeroing, so the heap library's stated obligation does not carry R-05-126's eager zeroize into reuse inside a member's chunk, R-05-126's acceptance being worded over slots while R-17-045's relies on it
· Raised: Q34c
· Disposition: closed, answered by R-08-047b's register act at `d60d7cd5` (eager zeroing before every reuse inside member chunks) and proved in Q34c-i (`proofs/ElasticPool.v`: `HeapZeroedAtHandoff`, `HeapGuarantees`, `meta_run_refines_heap_guarantees`, and `unzeroed_reuse_satisfies_heap_narrows_but_not_zeroed`)

**F-462** owed-act: no VST configuration is qualified at the locked prover, the VST/Iris line three register entries name not installing beside the prover and VST's non-Iris line, which those entries do not name, installing only with a CompCert that bounds the prover below its motivated upgrade
· Raised: Q35a
· Disposition: open, a register question at the review gate on whether R-06-012, R-10-008 and R-18-026 keep naming VST/Iris, whose line Q35e found not building at the prover with its port unpriced (F-488); Q35e refused the non-Iris line with Q35h to Q35j as its priced repairs

**F-463** owed-act: every VST or CompCert Clight development loads axioms and parameters outside R-05-164's empty declared set, and no entry decides whether they enter R-06-011 or the *Ax* ledger
· Raised: Q35a
· Disposition: open, a register act at the review gate with Q35e's measured summary and Q35h's bounded admission (F-781) as its inputs: no released checker from 9.1 produces a Floyd client's summary without admitting VST's soundness module, 9.0.x being unmeasured; the source-side route, twelve of VST's functor-body seals made transparent ascriptions, is an unmeasured option conditional on M1.1a's and the opam guide's reading of a carried patch

**F-464** owed-act: stock VST's theorems are stated over a host-configured stock Clight rather than the compartment-annotated Clight over a capability-widened value type the contained compiler consumes, and no entry decides whether VST enters as a program logic under R-05-020 or over which C semantics
· Raised: Q35a
· Disposition: open, a register act at the review gate with Q35e stating which C semantics each foundation covers and any bridge to the contained compiler's Clight

**F-465** measurement: the package solver no longer selects the VST release the M3.4c-i reading recorded, a non-Iris release published after it installing beside the prover in simulation while the Iris line either replaces the prover or finds no solution
· Raised: Q35a
· Disposition: standing, the third-party record holding the current reading and M3.4c-i's note remaining the measurement of its day

**F-466** owed-act: R-07-050's fast-path proof has no cell, and R-07-050's trap and context-switch scope makes the slot-boundary timer trap's executive calls plausibly part of it
· Raised: Q35a
· Disposition: open. [U-26](../../PLAN.md#u-26) owns the instrument decision. The fast-path scope reading remains a register question.

**F-467** owed-act: neither of Vélus's correctness theorems covers the library-mode product the supervisor route trial exchanged, both assuming a compiled main node and the assembly-level one also an axiom about builtins
· Raised: Q35a
· Disposition: open, M6.1b-ii's complete producer recording which Vélus theorem, if any, and in which mode, covers the Clight AST it generates and that the printed, normalized text the accepted compiler parses stays outside every theorem

**F-477** owed-act: the emitted machine term fixes its composition's configuration, hart identity included, so the frozen profile's primary, V and root-of-trust compositions emit three terms, and R-05-019b's one term did not say whether it admits one per composition
· Raised: Q35b
· Disposition: closed by Tier-A amendment to [R-05-019b](../requirements-register.md#5-languages--verification), admitting one canonical emitted term per distinct shipped composition from the shared frozen Sail model sources and locked toolchain; the canonical-term record currently identifies the primary composition's hart-0 term

**F-478** owed-act: the model's `generated_rocq_rv64d` target emits at the configuration CMake generates rather than the frozen profile, 19 of 254 configuration leaves differing, so its term describes another machine
· Raised: Q35b
· Disposition: closed at Q35f, whose target reads the primary composition's configuration and whose `run.py model rocq` refuses another

**F-479** upstream-defect: the vendored prelude's four integer quotient and remainder declarations carry `rocq:` extern keys that the Rocq backend of Sail 0.20.2 and 0.20.3 does not read, so each is emitted as an axiom
· Raised: Q35b
· Disposition: closed at Q35f, which spells the keys `coq:` and checks `Z.quot` and `Z.rem` against the prelude's round-toward-zero contract by Rocq evaluation

**F-480** owed-act: 31 floating-point operations the adopted instructions call have no definition at the pinned toolchain and are irremovable without a new IEEE 754 semantics, the eight called comparisons joining them if their SoftFloat agreement fails
· Raised: Q35b
· Disposition: closed by Tier-A amendment to [R-06-011](../requirements-register.md#6-trusted-computing-base) under `R-05-164`, admitting all 31 named SoftFloat 3e and `Zvfbfmin` bfloat16 axioms solely for the emitted canonical Sail machine term (`R-05-019b`) and proofs loading it; after Q35f these 31 are the term's whole axiom list

**F-481** upstream-defect: `rocq-sail-stdpp` 0.20.2 and 0.20.3 require Stdlib's Reals and `Eqdep` in the modules the canonical term loads, loading five Stdlib axioms the term does not use, outside R-05-164's empty declared set
· Raised: Q35b
· Disposition: open: Q35g's library change removes all five from a term that loads it without `SailStdpp.Real`, measured at the locked prover; they leave the canonical term's closure when the opam guide carries the changed library (F-778) and the model target drops the import (F-777), or by a review-gate act under R-05-164

**F-482** owed-act: the tracked model bundle's MD5 map records 121 of the 132 source files the model's project lists, so K-88's host half and the Sail context tool cannot see an edit to the other eleven
· Raised: Q35b
· Disposition: closed by the supplemental complete source identity generated from the Sail project's own listing, bound to the project file and exact bundle bytes; K-88 and Sail context retrieval check every selected source, and guest regeneration compares both artifacts

**F-483** measurement: no `rocq-sail-stdpp` release admits Rocq 9.3, 0.20.3 having joined 0.20.2 with the same published `rocq-core` bound and paired with the locked Sail 0.20.3, so neither installs beside the locked Rocq 9.3.0
· Raised: Q35b
· Disposition: standing, the blocking input of Q35b's owed compile, which the opam guide records; the 0.20.3 release's 30 `src-stdpp` modules compile at Rocq 9.3.0 unchanged (Q35g), so its published `rocq-core` bound alone keeps it out

**F-484** owed-act: most of the emitted term's interactive proofs open without `Proof`, which Rocq 9.3 reports by default and the gate's settings make an error
· Raised: Q35b
· Disposition: closed for Q35o's canonical candidate. The stock executable reports the diagnostic. The candidate preserves the elaborated readings and compiles both files without diagnostics at locked Rocq 9.3.0 on private support. Q35o still owes hosted emitter qualification and Q35b still owes compilation on qualified production support. [Frozen comparison](sail-rocq-emission.md#canonical-main-frozen-comparison) · [Strict replay](sail-rocq-emission.md#canonical-candidate-replay)

**F-485** owed-act: four called host-interface hooks, the block-device trace, input and persistence and the terminal write, are uninterpreted monadic axioms in the term, and removing them needs a decision on how the term models the host
· Raised: Q35b
· Disposition: closed at Q35f, whose term models the machine and not its host and whose record compares that with the emulator statement by statement; Q35c's breakdown reads what the logic observes

**F-785** upstream-defect: pinned Islaris cannot build unchanged in the locked proof environment, and its absent compiled example root prevents the exact assumption/kernel audit
· Raised: Q35c
· Disposition: open, the machine-logic foundation/opam owners' separately scoped unpriced source-compatibility continuation after Q35m's reproduced refusal; the positive standalone Iris probe supplies no combination evidence

**F-786** owed-act: pinned Katamaran's binary-adequacy source imports Program.Equality, whose separately compiled and kernel-checked probe names the undeclared Stdlib.Logic.Eqdep.Eq_rect_eq.eq_rect_eq axiom
· Raised: Q35m
· Disposition: open, machine-logic foundation and opam carriage owners resolve the dependency import under unchanged statements and exact assumption policy before compatible carriage or Q35k; the complete Katamaran closure remains unavailable and no allowlist expansion is accepted

**F-486** upstream-defect: `rocqchk` 9.2.0 raises an "Incompatible resolver roots" anomaly checking VST 2.17's `VST.floyd.SeparationLogicAsLogicSoundness`, which every Verifiable C client loads, so the gate reads no summary for any Floyd client over either CompCert route
· Raised: Q35e
· Disposition: open for VST requalification. The [9.3.1 checker](../implementation/evidence/opam-20261224/rocq-regressions.md#freehold-resolver-tests) passes the standalone cases. The earlier 9.3.0 checker remains affected. [Q35h's record](checker-resolver-anomaly.md#disposition)

**F-487** owed-act: the kernel checker's summary names checked fields of alias-sealed and functor-sealed modules as axioms, 204 fields of VST's `Share` and `R` in the recursively checked `SequentialClight` closure, and no rule decides whether the gate covers them by the same run's checking evidence or an R-05-164 amendment enumerates them
· Raised: Q35e
· Disposition: closed at Q35i: the checker replaces a sealed field with what its implementation uses only where it checks a bodied constant of that canonical name under the seal, so every field of an alias-sealed or functor-sealed module is named whether or not the library was checked, and the gate covers such a field of a checked library by the compiler's reading of the implementation its seal hides; whether VST's 204 fields are closed under that reading is unmeasured, and the 16 declared names of its closure remain F-463's act

**F-488** measurement: VST's Iris line does not build at the locked prover, the solver refusing `rocq-vst` 3.2beta, `coq-vst` 3.1beta and `coq-vst-iris` and the 3.2beta archive stopping at `shared/resource_map.v` line 611
· Raised: Q35e
· Disposition: standing, the qualification record holding the reading; a port is unpriced, its failure census unmeasured, and F-462 carries the register question

**F-489** owed-act: VST's non-Iris libraries build at the locked prover without CompCert's non-commercial package from the 2.17 archive's bundled subset, whose 28 compiled CompCert sources are dual-licensed, but no route yet produces a Verifiable C client's input outside that term, `clightgen` carrying CompCert's terms
· Raised: Q35e
· Disposition: open, owed only if the review gate admits VST: a producer of Clight input outside the non-commercial term, a hand-authored AST, or a review-gate act admitting such input under R-05-020 with its tracking under the containment rules, and whether the build's reading of the unlisted `VERSION` engages that term; F-205a's owner reads the library route, which does not reach `sha/`, `hmacdrbg/` or `hmacfcf/`

**F-490** owed-act: RefinedC at `2e89846b` builds at the locked prover only with `coq-lithium`'s `coq = 9.1.0` bound ignored, on development Iris and stdpp source pins that displace the lock's `rocq-stdpp` 1.13.0, and its theories install only with its frontend
· Raised: Q35e
· Disposition: open, owed only if the review gate admits RefinedC: an upstream bound or released packages, or the opam guide admitting source pins or a theories-only project package, with the lock act

**F-491** owed-act: the gate's compile settings refuse both checked foundations' clients, RefinedC's typing import raising `notation-incompatible-prefix`, Floyd's import `mismatched-hint-db` and `clightgen`'s output `deprecated-from-Coq`, and the gate also refuses a source that configures warnings
· Raised: Q35e
· Disposition: open, the gate's warning policy or the upstream notations, priced with any admitted foundation's carriage

**F-492** owed-act: RefinedC's closure loads two Lithium test parameters, `li_test.check_wp` and `li_test.get_tuple`, beside the axiom `Ax.eq_rect_eq`, and the gate refuses all three although `Print Assumptions` reports neither client theorem using them
· Raised: Q35e
· Disposition: open, the review gate's R-05-164 act on the proposed three-name amendment, or an upstream Lithium without `li_test` reducing it to one name

**F-493** owed-act: CN-to-Coq is refused at the locked prover by `cn-coq`'s own `coq = 8.20.1` bound, and its `provable` relation is a placeholder holding of every constraint, so the closure does not close solver-discharged obligations foundationally as the specification's R-10-008 text says
· Raised: Q35e
· Disposition: open, a register question on R-10-008 and the specification's section 10 wording

**F-494** upstream-defect: CompCert 3.18's release archive declares version 3.17 in its `VERSION` file, so `clightgen`'s banner and a generated Clight file's `Info.version` do not identify the producing release
· Raised: Q35e
· Disposition: standing, the release identified by its opam package version and archive hash instead

**F-495** owed-act: every source-level foundation's theorem is about an input an unverified front end produced, over a C semantics the contained compiler does not consume, and no relation connects that input to the compartment-annotated, capability-widened Clight the contained compiler parses from the same C
· Raised: Q35e
· Disposition: open, the source-level foundation owner's bridge proof and actual frontend correspondence, scoped by Q35j's compiled statement, and the review gate's F-464 admission act

**F-732** upstream-defect: Sail typechecks its library's emulator implementation of the memory outcomes for every target, so guarding the library's emulator-memory file for Rocq leaves its primitives' callers unresolved
· Raised: Q35f
· Disposition: closed at the item, the model restating the declarations for Rocq as internal-error definitions

**F-733** measurement: the half-width arms cannot be guarded by target, so the sixteen half-width names leave the canonical term's axiom list but stay in the term as internal-error definitions
· Raised: Q35f
· Disposition: standing, behind guards no shipped composition opens

**F-734** measurement: the canonical term's block-device persistence choice over-approximates the emulator, so a property needing a command to complete needs an assumption on the choice
· Raised: Q35f
· Disposition: standing, Q35c's breakdown reading it

**F-735** owed-act: no CI runs `run.py model rocq` or the float comparison differential, so the canonical term's binding, axiom list and SoftFloat agreement are lane evidence rather than standing gates
· Raised: Q35f
· Disposition: open, a hosted lane running the emission and holding the term's digest and axiom list to the record

**F-736** measurement: Q35b's canonical-term record named a profile digest the profile's reformatting had moved without moving the term
· Raised: Q35f
· Disposition: closed at the item, the record stating both digests

**F-737** upstream-defect: upstream sail-riscv still spells the prelude's quotient and remainder externs under the `rocq:` key, which Sail 0.20.3's Rocq backend does not read
· Raised: Q35f
· Disposition: standing, the model spelling them `coq:` and no upstream report taken; Sail's default branch `sail2` accepts `coq:` and `rocq:` extern keys alike since `51799150` (2026-09-30), in no release (Q35g)

**F-777** owed-act: the model's Rocq target still emits `Require Import SailStdpp.Real` in the canonical term, which Sail 0.20.3's existing `--rocq-alt-modules` can remove with no Sail change, as Q35g's backend change does on a probe model
· Raised: Q35g
· Disposition: open: a change to `generated_rocq_rv64d` passing one space-separated `--rocq-alt-modules` list without `Real`, made with the opam guide's carriage of the changed library; it moves the term's generation identity and the record's section 2

**F-778** owed-act: Q35g's changed `rocq-sail-stdpp` reaches the proof switch only by the opam guide's act, whose rule admits commit pins in QuickChick's recipe alone and returns this library only by a release
· Raised: Q35g
· Disposition: open: the opam guide carries the changed 0.20.3 release with a recorded exception and a hosted re-lock, the diff already tracked under the licensing map, or awaits an upstream release carrying the change, whose submission needs the user's approval; Q35b's owed compile waits on it

**F-779** upstream-defect: Sail 0.20.3's Rocq backend emits a model with a real-typed register that does not compile, because its register encoding requires `Countable` of each register type and `R` has no instance
· Raised: Q35g
· Disposition: standing: the model declares no real-typed register, and no upstream report is taken; Sail's `sail2` changed theorem-prover register naming after 0.20.3 (#1759, fixing #1757), and whether the defect persists there is unread

**F-780** upstream-defect: `rocqchk` 9.2, 9.3.0 and master at `981bb63f` abort with `Type error: IllFormedConstant` on a constant typed through the alias field of a sealed module inside an applied functor, where 9.1.1 raises the "Incompatible resolver roots" anomaly on the same file and `rocq c` accepts it
· Raised: Q35h
· Disposition: closed by the [9.3.1 post-fix check](../implementation/evidence/opam-20261224/rocq-regressions.md#freehold-resolver-tests) of `AliasTypedField.v` with no axioms. F-486 owns VST adoption and requalification.

**F-781** measurement: the kernel checker's `-admit M` leaves M's whole dependency closure unchecked except the libraries named on the command line, which it checks even inside that closure, so the smallest admission over VST 2.17's client, the soundness module admitted and its 653 other interned libraries named, names 282 constants, 60 of them the admitted module's own sealed fields
· Raised: Q35h
· Disposition: standing: an input to F-463's review-gate act; Q35e's admitted summaries counted 98 fields of unchecked libraries beneath the admitted module, and [Q35h's record](checker-resolver-anomaly.md) cites the receipt listing the 282 names

**F-774** method: for an assumption a seal hides from the loaded environment the compiler's `Print Assumptions` is the proof gate's only reading, rocqchk's summary naming no such constant unless a field it checked under an interactive seal uses it
· Raised: Q35i
· Disposition: standing, a residual of the cover's design recorded in the tool guide's proof-gate passage; the hidden case refuses through the compiler's reading, as every such field refused outright before the cover

**F-775** measurement: the proof gate's assumption parser refuses a `Print Assumptions` entry carrying Rocq's `used in … to prove` lines and an entry printed without a type, so a hidden admission or axiom reached in either form refuses as a parse fault rather than by name
· Raised: Q35i
· Disposition: standing, both forms refusing; a declared axiom printed in either form would refuse as unframed, which R-05-164's declared set meets when it grows

**F-776** owed-act: the proof gate compares a declared entry with the kernel summary by fully qualified name and with `Print Assumptions` by the printed entry, whose name is the shortest unambiguous path in the query's environment, so no declared spelling satisfies both readings
· Raised: Q35i
· Disposition: open, owed before R-05-164's declared set grows a name; latent while that set is empty, on F-487 and F-463's join path

**F-496** owed-act: every project switch recipe creates its switch empty and imports its lock, and `opam switch import` records no switch invariant, so a provisioned switch's `opam switch export` omits the lock's `compiler:` section and a lock re-exported from it would drop that section
· Raised: Q36
· Disposition: open, the recipes in `env.py` and `quickchick.py` setting the invariant each lock's compiler section names, or the opam guide stating why each lock keeps a section its recipe does not reproduce

**F-497** measurement: `rocqchk` 9.2.0 and 9.3.0 each refuse the compiled object of #22287's upstream reproducer with a type error, while both compilers report its proof of `False` closed under the global context
· Raised: Q36
· Disposition: standing, a reading of that one reproducer rather than of the defect, which the opam guide records beside the audit's lexical cover and its dependency-source residue

**F-498** measurement: the CIC corpus exporter's test fixtures differed from what Rocq 9.2.0 and 9.3.0 print for probes of their shapes under the exporter's settings, dropping declaration, type and `Arguments` lines, wrapping a type those settings print on one line, and reordering or reindenting others
· Raised: Q36
· Disposition: closed at Q36, every fixture replaced by a verbatim block of Rocq 9.3.0's output, which prints each probe shape byte for byte as 9.2.0 does

**F-499** owed-act: Rocq 9.2.0's `Print All Dependencies` walks bodies and not types, so the CIC qualification's count of symbols reaching no transparent constant, which it read as those that cannot require delta reduction, includes symbols whose type alone reaches one; over the current sources 155 of the 1,266 such symbols reach one at the locked Rocq 9.3.0, which walks types as well
· Raised: Q36
· Disposition: open, M6.2b-0b's corpus qualification re-reading that figure at the locked prover

**F-500** measurement: every model build tree kept the Sail binary its first configure found, the model's `find_program` caching an absolute path inside a switch named by its version, so a lock change left an existing tree emitting with the earlier compiler while its log and build receipt named the new one, and `emit` configured only a tree without `build.ninja`
· Raised: Q37
· Disposition: closed at Q37, the configure binding `SAIL_BIN` to the environment's `sail` and `emit` configuring every tree, each held by a `model_host` case

**F-501** measurement: Sail 0.20.3 hashes its compiler-carried `corelib.sail` in the model bundle under that bare name, which K-88's host half and the Sail context tool read as a model source the checkout lacks
· Raised: Q37
· Disposition: closed at Q37, `sailbundle.COMPILER_FILES` naming it apart from the model's and the library's owners, held by a `model_bundle` case

**F-502** measurement: at Sail 0.20.2 the constant folder evaluated six `$[test]` functions' calls at compile time, so the emulator's unit tests did not execute `fence_drains`, `setCapAddrChecked` or `capToMemBits` there; Sail 0.20.3 emits the calls
· Raised: Q37
· Disposition: standing

**F-503** measurement: Q36's restatement left the canonical-term record calling Rocq 9.2.0 the locked prover, inside both support-library releases' bound
· Raised: Q37
· Disposition: closed at Q37, the record's blocking-input bullet restated at Rocq 9.3.0

**F-504** measurement: the gate's pinned-setting and `Timeout` readings, anchored at a sentence head, missed a setting after a bullet, brace or focusing selector, which the locked Rocq 9.3.0 keeps in effect beyond the proof
· Raised: Q38a
· Disposition: closed at Q38a, the control prefixes every head reading shares covering bullets, braces and selectors

**F-505** measurement: the machine-bound tacticals compile silently in forms a numeral-anchored lexical reading passes: an Ltac identifier argument, Ltac2's first-class `Control.timeout` and `Control.timeoutf`, and a comment between the word and its argument
· Raised: Q38a
· Disposition: closed at Q38a, each word refused wherever it stands as a whole identifier outside comments and strings

**F-506** measurement: the gate's attribute prefix stopped at a `]` inside a quoted attribute value, hiding a decorated statement from the witness scan and a `warnings` attribute from the pinned reading, and the pinned-attribute pattern was quadratic in its input
· Raised: Q38a
· Disposition: closed at Q38a, quoted values read whole by a linear pattern

**F-507** owed-act: `strip_comments` drops a comment holding no newline and so joins its neighbours, so `Set(* c *)Kernel Conversion Dep Heuristic.` compiles with the flag on while no lexical reading sees it
· Raised: Q38a
· Disposition: closed at Q38d, the shared lexer reading a comment as one separator

**F-508** owed-act: `sentences` splits at a full stop inside a string literal, so a quoted attribute note hides the statement it decorates from the witness scan and a `warnings` attribute after it from the pinned reading
· Raised: Q38a
· Disposition: closed at Q38d, a sentence ending only at a full stop outside string literals

**F-509** owed-act: the witness scan's definer table lacks `Remark` and `Proposition`, which its statement table lists, and `Property`, so a statement under any of them never quantifies over a record
· Raised: Q38a
· Disposition: closed at Q38d, every Rocq 9.3 theorem keyword read as a statement that quantifies

**F-510** owed-act: `Load` of a file outside `proofs/` runs commands no lexical reading sees, and the gate only withdraws cache reuse for it
· Raised: Q38a
· Disposition: closed at Q38d, Load, Cd, the load-path commands and Declare ML Module refused before compilation

**F-511** owed-act: `Ltac2 @ external` binds a plugin primitive, the timeout tactical among them, under any name, which no lexical refusal can follow
· Raised: Q38a
· Disposition: closed at Q38d, Ltac2 @ external refused before compilation

**F-512** measurement: the memory-plan reader dropped a plan value completed from a base with `with` when its type was unwritten or a comment held a `match` or a full stop
· Raised: Q38b
· Disposition: closed at Q38b, every value completed from a base that assigns a field of `Plan` refused over comment-blanked text

**F-513** measurement: Q38b's first head read a `Fail`, `Succeed` or other decoration on a line above a declaration as absent in apex, memplan, consttab and mutate, and the corpus exporter counted declarations under `Fail` and `Succeed`
· Raised: Q38b
· Disposition: closed at Q38b, each reader reading such a decoration as its command's

**F-514** measurement: mutate opened a region at a Rocq line whose first character lies inside a comment or a string
· Raised: Q38b
· Disposition: closed at Q38b, such a line opening no region

**F-515** owed-act: the memory-plan export omitted `interior_empty_region_plan`, built over inline `cons` chains, and the alias `witness_Plan`
· Raised: Q38b
· Disposition: closed by the [placement exporter repair](../implementation/completion-log.md#placement-export-coverage)

**F-516** owed-act: apex and memplan look back for a decoration over text whose strings are not blanked, so a string holding a full stop ends the look-back early
· Raised: Q38b
· Disposition: closed at Q38d, the look-back starting at the full stop the string-aware split finds

**F-517** owed-act: the decoration grammar is spelled once in each of five readers outside the gate beside the gate's `CONTROL_PREFIXES`, where a parse is written once
· Raised: Q38b
· Disposition: closed at Q38d, the shared lexer writing the decoration grammar once for the gate and every reader the finding names

**F-518** owed-act: mutate's region keywords omit `Variant`, `CoInductive`, `CoFixpoint`, `Structure` and `Let`, so such a line joins the region above it
· Raised: Q38b
· Disposition: closed at Q38d, each opening a region of its own

**F-519** owed-act: K-91's reader ends an `Example` at the next column-0 `Proof.`, so a `Proof using` line or a decorated `Example` fails K-91 for a wrong stated reason
· Raised: Q38b
· Disposition: closed at Q38d, an Example ending at its own full stop

**F-560** measurement: the proof reading's first `--objects` route certified an object older than a changed source as that source's meaning
· Raised: Q38c
· Disposition: closed at Q38c, only a passing compile read: the gate's, bound to its receipt's digests, or one the command makes

**F-561** measurement: Rocq 9.3 names a universe-polymorphic constant's fresh `Check` levels after the query file and a process-wide counter, so a batched reading renames them
· Raised: Q38c
· Disposition: standing

**F-562** measurement: under `Set Printing Universes`, About states template polymorphism with its levels and a Prop note, a sentence the CIC corpus exporter, which does not set the flag, never reads
· Raised: Q38c
· Disposition: standing

**F-563** measurement: the proof reading's identity does not bind the installed library set, so two readings compare only when taken against one install
· Raised: Q38c
· Disposition: standing

**F-564** measurement: two compiles of identical sources with identical flags gave different `ElasticDomain.vo` and `MemoryPlan.vo`, so an object digest is no reproducibility identity for those modules
· Raised: Q38c
· Disposition: standing

**F-588** measurement: Q38d's first string-aware split let a declared token holding a quote or `(*` hide a later setting, Load or statement, which the base had refused
· Raised: Q38d
· Disposition: closed at Q38d, the shared lexer's unreadable declarations refused before compilation

**F-589** measurement: the control prefixes needed a blank after a control word or a quoted target, so `Time#[local]Set`, `Redirect"out"Load` and `Profile "a""b" Set` compiled with the setting unread
· Raised: Q38d
· Disposition: closed at Q38d, a word prefix ending where its word does and a quoted one where its string does

**F-590** measurement: the shared split ended a sentence at stdpp's `∀..` and at a declared token ending in a full stop, `.` and `...` among them, losing the witness demand after it
· Raised: Q38d
· Disposition: closed at Q38d, no sentence ending at `..` and each such declaration refused

**F-591** measurement: the declared-token refusal reads only a source's own declarations, its soundness resting on an audit of the installed switch, and it refuses loudly a declaring string holding a word that ends in a full stop
· Raised: Q38d
· Disposition: standing, the audit recorded and the over-refusal loud

**F-592** measurement: the shared decorations read a control flag before a bullet, brace or goal selector as the following declaration's, while the locked compiler runs `Fail }` and `Succeed {` as the brace's and keeps the declaration
· Raised: Q38d
· Disposition: closed at Q38d, the decoration run starting again at each bullet, brace or goal selector

**F-593** measurement: Q38d's second round's first cases for F-516 and F-518 passed their own regressions, F-518's iterating the table under test and F-516's placing the flag in the head's own run
· Raised: Q38d
· Disposition: closed at Q38d, cases spelling the keywords and pinning both call sites

**F-594** measurement: mutate's region keywords had no word boundary, so `Letter` opened a `Let` region, and it read heads line by line, misreading a decoration that reaches its command through a comment or a multi-line attribute
· Raised: Q38d
· Disposition: closed at Q38d, whole-word keywords and the decoration run read across lines

**F-595** measurement: apex ended a definition's body at a string's full stop before a capital on the next line, silently dropping a consumer's read
· Raised: Q38d
· Disposition: closed at Q38d, the body running to the full stop the shared split ends it at

**F-596** owed-act: mutate's definitional region ends at the next keyword line rather than its own full stop, so a definition inside a proof makes the proof's later literals mutable, and so does a following `Compute` line
· Raised: Q38d
· Disposition: open, reported and not closed, a region change that re-baselines every proof's mutant population

**F-597** measurement: apex and memplan read a column-0 declaration spelled inside a multi-line string of a non-Definition sentence as a declaration
· Raised: Q38d
· Disposition: standing, the live tree holding none

**F-598** owed-act: mutate's tables lag Rocq 9.3's grammar, its region keywords omitting `SubClass` and other defining vernaculars, `Module RingDma.` in RingContract.v among the live instances, its mutable set omitting `Variant`, `CoInductive`, `CoFixpoint`, `Structure` and `Let`, and `Export Set` read as `Set`
· Raised: Q38d
· Disposition: open, reported and not closed, a table change that re-baselines the mutant populations

**F-599** measurement: `proofsearch`, an advisory navigation reader outside the five readers F-517 names, still spells its own decoration prefix
· Raised: Q38d
· Disposition: standing, the reader validating nothing

**F-567** measurement: K-117's first head passed 16 `&` binders that Rocq 9.3.0 compiles and 9.1.1 rejects, inside record, class and instance braces and sigma bodies, and paired each rig module with its switch by hand
· Raised: Q38e
· Disposition: closed at Q38e, the brace and binder-list reading checked against 63 probes compiled under both releases, and each module's prover calls read from its syntax tree

**F-568** measurement: K-117 opened a sentence at the second dot of `..`, so an `if` before a recursive notation's `..` left its `is` unrefused
· Raised: Q38e
· Disposition: closed at Q38e, the backward reading asking the shared sentence end

**F-569** owed-act: `compare_component.py` names its switch but states no Rocq release, so K-117 holds its row older than 9.3.0 by its fail-closed default rather than by a release it reads
· Raised: Q38e
· Disposition: closed at Q38g, `ab484dbc` binding `compare_component.py`'s switch and release to gallina's oracle constants, which K-117 reads as Rocq 9.1.1

**F-570** owed-act: `quickchick properties` and `quickchick check` fall back to the CertiRocq switch at Rocq 9.1.1, so K-117 carries a second 9.1.1 row over Properties.v's closure that Q38f's Check does not expect, and `seed coq --quickchick` still compiles every proof source at 9.1.1
· Raised: Q38e
· Disposition: closed at Q38f, `7d5bb6e0` asking only QuickChick's switch for the randomized half, Q38h having held `seed coq --quickchick`'s compile to `Properties.v`'s `Require` closure

**F-571** owed-act: Vectors.v's header says Properties.v needs an install this repository has not made, and Properties.v's header names the undeclared switch `quickchick-9.1.1`
· Raised: Q38e
· Disposition: closed at Q38f, `a269146c` restating both headers

**F-572** measurement: K-117's lexical reading refuses the intro patterns `(H & H')` and `as (a & b)` and a `&=` notation token, which Rocq 9.1.1 and 9.3.0 both compile
· Raised: Q38e
· Disposition: standing, the live set holding none and the rule's docstring and registry row stating them

**F-623** owed-act: Q38l's join reads the `-- ` notes of seed's journal as part of the verdict before them, and its closing-line pattern and shortfall count miss the undecided mutants Q38f's closing line counts, so a run with an undecided mutant reads as never closing
· Raised: Q38f
· Disposition: closed at Q38f, `51c65691` skipping the notes and counting the undecided mutants, held by fixtures written by seed's own journal

**F-624** measurement: no contract stated what a `seed coq` run with an undecided mutant exits
· Raised: Q38f
· Disposition: standing, such a run exiting 1 as one with a survivor or an unseeded mutant does, Q38l's route reading the journal rather than the exit

**F-625** measurement: `seed coq`'s enumerative mode shares Q38f's journalling, so it journals each compile and leaves a stopped compile's mutant undecided, beyond the Owns' `--quickchick`
· Raised: Q38f
· Disposition: standing, its verdicts otherwise unchanged

**F-626** owed-act: `quickchick properties`, `vectors` and `freeze` and `kernel vectors` stopped with a traceback on a per-file timeout or a signal
· Raised: Q38f
· Disposition: closed by [named Gallina oracle failures](../implementation/completion-log.md#gallina-oracle-diagnostics-and-walk-completeness)

**F-627** measurement: `quickchick.RECIPE` and `INSTALL` pass `-y`, which also answers opam's root-format question
· Raised: Q38f
· Disposition: standing, Q38l's route running them only over the fresh root its bootstrap creates and the guides keeping `provision --apply`'s import out of the local guest

**F-628** measurement: a stopped Gallina compile left QuickChick's extracted program running, which loaded every later compile's timing
· Raised: Q38f
· Disposition: closed at Q38f, `67472e21` ending the compile's whole process group

**F-629** owed-act: a drawn set whose program built and then crashed scored its mutant stillborn
· Raised: Q38f
· Disposition: closed at Q38f, `176015d5` and `7e41851b` implementing the owner's ruling: an ordinary exception kills the mutant, resource exhaustion, a signal or an unclassifiable status leaves it undecided, a program that did not build stays stillborn, and a prover a signal ended leaves it undecided

**F-630** owed-act: the walk reader accepted internally consistent rows that omitted part of their declared domain
· Raised: Q38f
· Disposition: closed by the [declared walk population comparison](../implementation/completion-log.md#gallina-oracle-diagnostics-and-walk-completeness)

**F-708** measurement: a proof refusal earlier in a run's compile waves is dropped when a later compile is ended by a signal or gallina's per-file limit, leaving the mutant undecided rather than killed
· Raised: Q38f
· Disposition: standing, erring toward undecided, the owner's ruling treating a signal as the limit is treated

**F-709** measurement: Q38f's seed.py comment said a refuted set kills the mutant however the run ends, while a drawn compile stopped at the per-file limit is undecided before its output is read
· Raised: Q38f
· Disposition: closed at Q38f, `23d80862` narrowing it

**F-710** measurement: no test held gallina's reading of GNU time's signal line, both signal cases using a status above 128
· Raised: Q38f
· Disposition: closed at Q38f, `f0e87ba8` holding it with a status below 128

**F-711** measurement: the drawn-set reader's message shapes, read from QuickChick 2.2.0's plugin source, are held only by tests on synthetic output
· Raised: Q38f
· Disposition: standing, Q38f's seed jobs having met the refutation shape alone, the tests on synthetic output holding the crash, signal and unfinished shapes

**F-712** measurement: the instrument route's join keys a mutant by its file, line and rewrite, so two sampled mutants on one line with the same rewrite would collapse into one identity and a verdict swapped between them would go unreported
· Raised: Q38f
· Disposition: standing, the planned sample of `CyclicExecutive.v` holding no such pair

**F-713** owed-act: a seed step whose baseline compile reaches gallina's per-file limit reads as failed in the instrument route rather than undecided, seed journalling the stopped baseline as no baseline and closing on none
· Raised: Q38f
· Disposition: open, owned by no item, the current subject's baseline compiling far below the limit and the step's log naming the limit where it happens

**F-714** measurement: S13a's note says the randomized half runs under QuickChick with counterexample shrinking, while `forAll` never shrinks
· Raised: Q38f
· Disposition: standing, S13a's note left as recorded and `a269146c` removing every current-state claim that the harness shrinks

**F-715** method: a Check clause requiring that no tracked file name a retired switch meets the route's landing rule, which retains report copies that record the switch each run found, as Q38f's did
· Raised: Q38f
· Disposition: standing, Q38f's owner reading its clause as excepting retained evidence, which the landing rule requires and the retained-evidence guide forbids rewriting

**F-716** owed-act: Q38f's closing diff may not touch seed.py, a route input, so seed.py's `--recipe` help still describes the recipe's switch as other than the provisioned one
· Raised: Q38f
· Disposition: closed at Q38f, `e4a71a14` restating it after the closing landing

**F-717** measurement: Q38f's replayed conditional commits carry the guest-built candidate lock until the closing's lock commit replaces it, so a guest lock sits in the closing merge's second-parent history
· Raised: Q38f
· Disposition: standing, no revision on `main`'s first-parent line carrying it and the two locks differing only by `dune.3.23.1` among the roots

**F-601** measurement: CertiRocq's `plugin/static/camlrocq.ml`, the copy `certirocq_plugin.cmxs` packs, offers `GPL-2.0-or-later` or the INRIA Non-Commercial License Agreement, not the `LGPL-2.1-or-later` the first reading gave every printer file
· Raised: Q38g
· Disposition: closed at Q38g, THIRD-PARTY.md naming each printer file's GNU option

**F-602** measurement: Q38g's host case for the oracle's candidate recipes passed ten mutants its docstring excludes
· Raised: Q38g
· Disposition: closed at Q38g, the case holding each recipe to the released repository and the default alone and to installs of released versions into its own switch

**F-603** owed-act: Q38g's conditional CertiRocq licence row repeats the LGPL reading of `camlrocq.ml` and names neither Coq's `theories/ExtractionVanilla/` files nor Rocq's `benchmarks/lib/Makefile`, both `LGPL-2.1`, beside the OCaml runtime headers it names
· Raised: Q38g
· Disposition: closed at Q38g, `ec052b59` naming every non-MIT file group of the archive with how each reaches the build

**F-604** measurement: the messages of Q38g's lane commits `e4c0a26b` and `6312d09c` describe a hosted run of the oracle's checks, a route the user's ruling withdrew before their merge
· Raised: Q38g
· Disposition: standing, the merge's message recording the withdrawal

**F-605** measurement: CertiRocq's package compiles and installs `libraries/CpdtTactics.v` under `CC-BY-NC-ND-3.0`, whose text does not say whether a compilation to `.vo` is an Adaptation
· Raised: Q38g
· Disposition: standing, the user's ruling of 2026-09-30 accepting local builds for research use with nothing distributed

**F-606** measurement: the guest's wall clock read about 20 h 06 m behind until about 21:10 on 2026-09-30 and then jumped forward
· Raised: Q38g
· Disposition: standing, guest durations taken from monotonic process times or stated as corrected for the jump

**F-607** measurement: the 5.1.1 candidate's switch name is `ORACLE_SWITCH`'s own and an existing switch's in the guest's default root, so that candidate's recipe cannot create its switch there
· Raised: Q38g
· Disposition: standing, gallina.py's comment requiring a root that does not hold the switch and `ORACLE_SWITCH` naming the 4.14.4 switch since Q38g

**F-608** measurement: the default root's `verifiedos-certirocq-0.9.1-ocaml-5.1.1`, which `ORACLE_SWITCH` names, carries no `rocq-certirocq`, so `provision`'s CertiRocq fact cannot hold there
· Raised: Q38g
· Disposition: closed at Q38g, `ORACLE_SWITCH` naming the 4.14.4 switch, whose fact `provision` read as holding over a fresh root that carries it

**F-609** owed-act: Q38g's Wasm checks, fresh-root import and `provision` reading cannot be decided under the user's rulings
· Raised: Q38g
· Disposition: closed at Q38g, the user's ruling of 2026-10-01 running them once in the local guest, where each passed

**F-634** measurement: MetaRocq's archive carries five files under terms other than its MIT licence, among them `bytestring.v` under `LGPL-2.1` with an exception whose text it does not carry, extracted into the plugins every oracle run loads
· Raised: Q38g
· Disposition: closed at Q38g, `464ec037` naming each in the MetaRocq row with how it reaches the build

**F-700** measurement: the CertiRocq snapshot's other new archives compile, run or install files under terms their top-level licences do not state
· Raised: Q38g
· Disposition: closed at Q38g, `bf681e77` naming the built groups in their rows

**F-701** owed-act: THIRD-PARTY.md's rows for OCaml's compiler, the Rocq prover, dune, Zarith, Menhir and CompCert rest on their archives' top-level licence files, while those archives carry other in-file terms
· Raised: Q38g
· Disposition: open, a census of those rows' in-file terms, owned by no item

**F-702** measurement: CertiRocq's release archive carries `benchmarks/lib/SqlQueries3.v`, which its header licenses to the CertiRocq project alone as a benchmark
· Raised: Q38g
· Disposition: standing, nothing building or installing it, every CertiRocq build that unpacks it local under the user's ruling of 2026-09-30, and the CertiRocq row recording it

**F-703** measurement: `compare_component.py` accepted `9.1.1.1`, `9.1.1+dev` and `9.1.1~rc1` as Rocq 9.1.1 and labelled a run's switch declared by its name alone
· Raised: Q38g
· Disposition: closed at Q38g, `a6c81a4a` reading the release exactly and the declared label from the export's installed packages, held by `test_compiler_component`

**F-704** measurement: the CertiRocq snapshot imported into a fresh root re-exports without its `compiler:` section until its invariant is set, after which it reproduces the lock byte for byte
· Raised: Q38g
· Disposition: open, F-496's act, the lock guide stating the set-invariant form meanwhile
· Restates: F-496

**F-705** measurement: `fd46e3a7`'s message makes its merge conditional on a hosted run and a lock from that run's artifact, a route the user's rulings withdrew
· Raised: Q38g
· Disposition: standing, Q38g's note and its records commit stating that the tracked lock is the local export and that no hosted runner built or checked CertiRocq

**F-610** owed-act: K-117 holds every proof source while `seed coq --quickchick` compiles every one in QuickChick's Rocq 9.1.1 switch, so no authored source may take Rocq 9.3's syntax until that compile narrows or QuickChick's switch moves
· Raised: Q38h
· Disposition: closed at Q38h, which held that compile to `Properties.v`'s `Require` closure and, once Q38f had moved QuickChick's switch to Rocq 9.3.0, wrote that closure's three sources in Rocq 9.3's syntax, K-117 then reaching no proof source but `EndpointIPC.v` and `RingContract.v`

**F-611** method: Q38i's retired-instruction procedure has no permitted site while guest runs are excluded, and Guest CI's wall times over the same sources vary by up to 71% between runs
· Raised: Q38h
· Disposition: standing, a cost claim about a rewrite that leaves every statement and transparent body as elaborated and Q38i's evaluation sites untouched resting on that identity

**F-637** owed-act: Guest CI's report step and Host CI's analysis, hook and report steps ran checked-out code under `!cancelled()` after the dispatch check refused a revision
· Raised: Q38h
· Disposition: closed at landing, each such step run only when the dispatch check did not fail, and the checkout-guard test reading that condition in both workflows

**F-638** owed-act: Guest CI's model lane stated step limits summing to 365 minutes under a 360-minute job limit
· Raised: Q38h
· Disposition: closed at landing, the limits restated from the lane's measured durations with a margin for the report and upload, and the limit test holding both lanes

**F-639** owed-act: the enumerative `seed coq` accepts a `--file` outside `proofs/` and fails at its first mutant, its stage holding no copy of that file
· Raised: Q38h
· Disposition: standing, no current-state statement offering such a subject and `--quickchick` refusing every subject outside `Properties.v`'s closure

**F-640** owed-act: the boot signature campaign's report step runs checked-out code under `!cancelled()` after its dispatch check refuses a revision, and neither of its dispatch checks carries an id
· Raised: Q38h
· Disposition: closed, both checking jobs identifying their dispatch check, the report step requiring that check not to have failed and `test_fanout_ci`'s refused-dispatch reading holding both jobs

**F-641** method: Rocq 9.3 checks an `Ltac` definition's hypothesis names when it reads the definition, so a body naming a hypothesis it does not bind, such as one `injection … as` introduces, is refused
· Raised: Q38h
· Disposition: standing, each `Local Ltac` Q38h adds binding the names it reads by its own intro patterns or taking them as parameters

**F-642** owed-act: Q38h's Owns let a lane rewrite `MemoryPlan.v` by regenerating the memory-plan export, while its Check held that export byte for byte, although the export records the source's MD5
· Raised: Q38h
· Disposition: closed at landing, the Check excepting the `source_md5` the export's generator writes for a rewritten `MemoryPlan.v`

**F-643** owed-act: K-117's table does not read the dated Q19a review replay, `proofs/campaigns/q19a-render-cache.py`, which compiles `CopyRingService.v`'s prefix in a Rocq 9.2.0 switch it names at run time
· Raised: Q38h
· Disposition: standing, Q38h leaving that prefix as the base writes it as a campaign anchor

**F-644** measurement: in `Keccak.v`'s `squeeze`, the constant-increment mutant of the `0` pattern compiles under `if … is` where the explicit match's mutant did not
· Raised: Q38h
· Disposition: standing, the population unchanged and a later mutation run deciding that mutant instead of counting it stillborn

**F-645** measurement: in `MemoryPlan.v`'s `aggregate_demo_plan`, the constant-increment mutant of `slot_of`'s `0` pattern compiles under `if … is` where the explicit match's mutant did not
· Raised: Q38h
· Disposition: standing, the population unchanged at 679 and a later mutation run deciding that mutant instead of counting it stillborn

**F-646** measurement: six forms meet a clause of Q38h's Owns by its letter where the clause's target cannot be written in place: two `(_ : nat)` binders a named binder follows, which `&` would read as an application, and four repeated sequences reaching a goal a bullet or brace focused before they began, which no `Local Ltac` called where they start can reach
· Raised: Q38h
· Disposition: standing, each form named among Q38h's unwritten rewrites and kept as the base writes it

**F-647** owed-act: Q38h's rewrite lanes left twenty sites that met a clause by its letter for reasons the Owns does not give: bases that are projections, constants or applications, or-pattern first branches, and sequences whose bullet focuses the first goal their own tactic creates
· Raised: Q38h
· Disposition: closed at Q38h, `q38h-rw9-20261001` writing nineteen and `q38h-rw8-20261001` the twentieth under the integrator's rulings

**F-648** method: the Fixpoint exception in Q38h's Owns, unless an enclosing `Fixpoint` recurses on its scrutinee, admits a narrower and a broader reading, and the broader would return to `match` 28 matches the batch wrote as `if … is`
· Raised: Q38h
· Disposition: standing, Q38h's note stating the batch's reading: a match is left only where its scrutinee is the enclosing `Fixpoint`'s decreasing argument or what a recursive call receives as that argument

**F-578** measurement: Q38i's cast clause and its Check's compile fall cannot both hold in ArithmeticComposition.v, CredentialHandles.v, InferenceAdmission.v and TwoSourceExtractor.v, whose 16 such proofs evaluate goals too small for a fall beyond single-run noise, and the cast raised ArithmeticComposition.v's recheck by 2.8% in two single runs
· Raised: Q38i
· Disposition: standing, the four modules keeping their scripts

**F-579** measurement: Q38i exempted three single-evaluation candidates in MlDsa.v because dated records bound its source digest
· Raised: Q38i
· Disposition: standing, the cast clause's own exemption

**F-580** measurement: three proofs whose goals unfold to equalities, `Disciplined demo`, `Disciplined demo_pr` and `Admissible demo`, keep their scripts, the cast reading a goal's equality syntactically
· Raised: Q38i
· Disposition: standing, each script unchanged

**F-581** measurement: HmacDrbg.v's `pr_true_run` and `first_draw` keep no literal, with which the module's recheck counted 2,042.8e9 retired instructions against 2,019.9e9 while its one-run peak was 8,125,480 KB against 9,312,124 KB
· Raised: Q38i
· Disposition: standing, Q38j finding that two kernel workers at the runner's 10,030,124 KiB peak less the literals' 1,186,644 KB saving, with proofenv.py's 2 GiB reserve, would need 19,784,112 KiB against the runner's 16 GB, so the literals would buy no second worker

**F-582** measurement: values two Examples evaluate inside a `forallb` over a family, PqArith.v's ML-DSA-ring transforms of both probes and StorageBridge.v's decode and walk of the medium flipped at offsets 272 and 144, keep no literal, and three round-trip Examples over PqArith's probes are not rewritten through its lemmas
· Raised: Q38i
· Disposition: standing, the benefit unmeasured beside the two modules' recheck falls of 20.44% and 28.77%

**F-583** measurement: a literal lemma closed by a cast of `eq_refl` of its folded constant cost the recheck 2.5 and 6.2 times what unfolding it first costs
· Raised: Q38i
· Disposition: closed at Q38h, every literal, literal lemma and `vm_reflexivity` definition Q38i wrote byte-identical to the base's, each lemma keeping its unfolded form

**F-584** measurement: single-run retired-instruction figures of unchanged small modules moved by up to 0.75% in compile and 0.62% in recheck between two sets, so a 0.1% or 1% threshold is decidable for a module under about 10e9 instructions only by repeated interleaved runs
· Raised: Q38i
· Disposition: closed at landing, Q38j holding each run to its own replay and Q38h taking no retired-instruction figure (F-611)

**F-585** measurement: a rerun of the dated ML-KEM mutation campaign's definitions-only compile would evaluate Q38i's seven literals under every mutant and PqArith's proof oracle would kill through the literal lemmas, although all 17 recorded selections name the same mutants
· Raised: Q38i
· Disposition: standing, the campaign stays as recorded

**F-586** measurement: the dated q19a render-cache campaign's review prefix of CopyRingService.v now carries the module's tactic and the cast, both of its anchors still resolving
· Raised: Q38i
· Disposition: standing, the campaign stays as recorded

**F-587** measurement: `wait4` peaks of small `rocqchk` processes read 129 to 131 MiB in two sets and 46 MiB in a third for the same modules, and Sha256.v's rose from 1,458,428 KB to 1,626,180 KB at equal instructions
· Raised: Q38i
· Disposition: closed at landing, Q38j's budget resting on the runner's whole-set kernel peak, which repeats within 456 KiB across three runs

**F-612** measurement: three full rechecks of the same 57 sources on Guest CI's proofs runner took 152.67 to 246.83 s to compile and audit and 725.79 to 1,242.86 s to recheck
· Raised: Q38j
· Disposition: standing, Q38j holding each run to its own replay of the wave schedule

**F-613** measurement: Guest CI's 16 GB proofs runner checks every module in one kernel worker, whose peak of 10,030,124 KiB sits 4.3% under the 10 GiB budget
· Raised: Q38j
· Disposition: standing, a per-component kernel budget, the one route to two workers there, owned by no item

**F-614** measurement: a model weighted by Q38i's compile retired instructions puts a dependency schedule 11.3% below the wave schedule at the runner's 4 compile workers and 22.1% below at the profiling guest's 12
· Raised: Q38j
· Disposition: standing, the compile and audit phase being 16 to 17% of a full recheck's wall time on the runner

**F-635** method: the comparison of each run's compile and audit phase with the wave schedule replayed over its own spans leans both ways, the analysis the replay leaves out disfavouring the dependency schedule and the fuller occupancy its spans are measured under favouring it
· Raised: Q38j
· Disposition: standing, both leanings stated in `wave_makespan`'s docstring, a phase below its replay deciding no gain smaller than the occupancy the spans carry

**F-636** measurement: with the longest chain of dependents first, a model weighted by Q38i's compile retired instructions puts the dependency schedule at its 923.3e9 longest weighted chain, 28.9% below the wave schedule at 4 compile workers and 24.1% below at 12
· Raised: Q38j
· Disposition: standing, beside F-614, whose figures are a wave-then-name priority's

**F-566** owed-act: no register entry owns the response to a known inconsistency of the locked prover; the lexical refusals covering #22287, #22387 and #22510, and Q38k's for #22386 and #22389, stand on the lock guide's prose and the audit's code, while R-05-018a's acceptance rests on the compile, the R-05-163 audit and `rocqchk`, which R-05-016a records as sharing the kernel's defects
· Raised: Q38k
· Disposition: open, reported and not closed, a register act at R-05-016a and R-05-018a rerunning the review gate

**F-573** measurement: Q38k's first head passed a cofixpoint word joined to a token the source declares, `#_cofix`, `²cofix` and Ltac2's `Std.cofix_²sevens` among them, which the locked compiler compiles to guarded cofixpoints
· Raised: Q38k
· Disposition: closed at Q38k, words read through ASCII word characters alone and every declaration of a token able to hide one refused

**F-574** measurement: Q38k's first numeral reading was held by no case, 13 of the review's 14 mutants surviving, and missed `#00x1p5cofix` once a notation declares `#0`
· Raised: Q38k
· Disposition: closed at Q38k, 15 probe-backed numeral cases and a decimal reading that stops before `0x`

**F-575** measurement: a cofixpoint word joined to a token a dependency declares stays outside the lexical refusal, the locked compiler reading `+c1cofix` as `+c`, `1` and `cofix` after Stdlib's `+c`, one of 21 such tokens in the locked libraries
· Raised: Q38k
· Disposition: standing, the lock guide stating it as the refusal's residue

**F-576** measurement: the machine-bound tactical refusal passed `do 1timeout 5 (exact I)`, and `#_timeout 5 (exact I)` once a notation declares `#_`, both of which the locked compiler compiles silently
· Raised: Q38k
· Disposition: closed at Q38k, the tactical reading sharing the coinductive reading's lexer model

**F-577** measurement: `run.py proof-reading` repeated only two of the gate's five refusals before compiling, so it would compile a copy holding an unreadable token, a coinductive form, a hiding token or a dynamic source
· Raised: Q38k
· Disposition: closed at Q38k, the reading refusing all five before anything compiles

**F-600** owed-act: Q38f's conditional commits restate a comment in tools/vos/env.py and the header of tools/quickchick/Properties.v, both inputs of Q38l's route, which Q38f's closing landing may not touch beyond its lock, gallina.py, quickchick.py and provision.py
· Raised: Q38l
· Disposition: closed at Q38f, `f0587334` rewording both to hold before and after its switch moves

**F-615** owed-act: seed's journal records no mutant's operator, which Q38l's join was to read from it, so the join reads each one from a `seed list` listing of the same sample at the same revision
· Raised: Q38l
· Disposition: closed at Q38l, the seed jobs listing their population and the Owns naming the listing

**F-616** owed-act: `run.py provision --apply` imports the QuickChick snapshot wherever its switch is missing, the local guest among them, where Q38l's route builds and checks no QuickChick switch, and provision.py lies outside Q38l's Owns
· Raised: Q38l
· Disposition: closed at Q38f, `eaef8c4b` restating `provision`'s QuickChick recipe to the hosted lock, the guides stating its exclusion from the local guest as the user's ruling

**F-617** measurement: K-75 reads a workflow job's interpreter only where the job installs one, so a job that installs none lies outside its sites
· Raised: Q38l
· Disposition: standing, K-75's registry row stating the residue

**F-618** owed-act: Q38l's plan refuses more than its Owns listed: a sample with a sign or a leading zero, a recipe or `INSTALL` not declared as a non-empty literal, a base that is not a full commit and a checkout other than the dispatching commit
· Raised: Q38l
· Disposition: closed at Q38l, the Owns' plan clause naming each

**F-619** owed-act: Q38l's import comparison and seed population listing are steps its Owns did not name, each under an unmeasured 300 s limit that the seed step's limit subtracts
· Raised: Q38l
· Disposition: closed at Q38l, the Owns' limit clause naming both

**F-620** owed-act: `instrument-ci read` refuses as closing evidence more than Q38l's Owns listed: a run not completed or not passed, a build artifact with no export, a closing parent that is not the closing commit's first parent, and a route input only the closing commit's tree reaches
· Raised: Q38l
· Disposition: closed at Q38l, the Owns' reader clause naming each

**F-621** measurement: GitHub may answer a dispatch of the instrument route whose `build` lies outside the input's choice before the plan runs
· Raised: Q38l
· Disposition: standing, the plan's build refusal held by its host test as its ref refusal is

**F-622** owed-act: the instrument route's build job exports its switch with a plain `opam switch export`, so whether a `RECIPE` switch's export keeps the pins the import job compares is undecided
· Raised: Q38l
· Disposition: closed at Q38f, the export of run 36922031556's `recipe` build keeping each pin's URL and commit and its import job finding the pins equal

**F-631** owed-act: Q38l's control precondition named gallina.py's later edits as the oracle's candidate switches and its opam environment alone, while `34c6595c` changed the closure readers `seed coq --quickchick` compiles through and Q38g moves the oracle's own switch
· Raised: Q38l
· Disposition: closed at Q38l, the Check naming both, neither changing what the control runs

**F-632** measurement: Q38l's import comparison ran under `!cancelled()` without its side guard as a conjunct, which F-637's rule refuses
· Raised: Q38l
· Disposition: closed at Q38l, the comparison carrying the guard, staging alone running after a refused guard and `test_fanout_ci`'s refused-dispatch reading holding the route

**F-633** owed-act: the instrument route records a step undecided for a no-space report or gallina's per-file timeout, bounds staged files and artifacts, refuses a non-regular file, records a job failed outside its wrapped steps, passes over an earlier attempt's artifact and refuses a receipt that disagrees with the plan, none of which Q38l's Owns named
· Raised: Q38l
· Disposition: closed at Q38l, the Owns naming each

**F-706** owed-act: the instrument route's join report and summary and `instrument-ci read` give a step's peak as the per-minute sampler's figure, which reads 0 KB for a step that ends before the first sample, as the control's `quickchick properties` did at 543,612 KB by GNU time, while Q38l's Owns makes that step's recorded peak the basis for raising seed's `--jobs`
· Raised: Q38l
· Disposition: closed at Q38f, `5147fc97` giving each step's peak as the larger of GNU time's and the sampler's, and `ae2c71be` naming the step rows a report written before it differs in when `instrument-ci read` re-joins it

**F-707** measurement: the instrument route's plan accepts a `base_revision` dispatch whose side's seed.py binds no subject it can read, and that side's seed job builds its switch before its population listing refuses for want of a subject
· Raised: Q38l
· Disposition: standing, such a run deciding no verdict and costing only runner time

**F-565** upstream-defect: the previous proof switch's Rocq 9.3.0 carries the cofixpoint guard-checker inconsistencies #22386 and #22389, which Rocq's critical-bug list reports fixed in V9.3
· Raised: Q39
· Disposition: closed by #22388 and #22392 in the proof lock. [Rocq 9.3.1](../implementation/evidence/opam-20261224/rocq-regressions.md#release-tests) passes both regressions. The proof audit retains the cofixpoint guard on other versions. Production revalidation belongs to Q45-ii.

**F-525** upstream-defect: the previous proof switch's Rocq 9.3.0 carries #22387, module subtyping of inductives whose constructor types differ in let-ins, which Rocq's critical-bug list reports fixed in 9.2.0 and 9.3
· Raised: Q39
· Disposition: closed by #22394 in the proof lock. The proof audit still refuses functors and module signatures in authored sources. [Rocq 9.3.1](../implementation/evidence/opam-20261224/rocq-regressions.md#release-tests) passes the module-subtyping regressions.

**F-784** measurement: OpenTitan AST's pinned secondary partition ties detector pairs inactive, and its software-selected sensor/alert policy supplies no FreeHold physical detector or immutable fail-stop qualification
· Raised: Q41
· Disposition: standing, structural source reference only; Q41a owns actual cells and the fail-stop boundary and Q41b owns process-specific characterization

**F-787** method: a failed resident-read attempt can retain the request while terminal completion consumes it
· Raised: Q49e-iii
· Disposition: standing, the [callback comparison](../../components/storage/resident-reads.md#callback-effects-and-completion-identity) preserves the observed attempt separately from terminal delivery

## M0 · Hardware reference

**F-001** upstream-defect: the CHERI upstream embeds an older `sail-riscv` than the base it would be reconciled against, so the two are not one shared base under two configurations
· Raised: M0.1
· Disposition: closed, M0.5 taking current `sail-riscv` as the base and transplanting the capability layer onto it

**F-002** measurement: fixed-width fetch deletes the gating and not the 16-bit path, so the parcel check, the illegal-parcel cause and the compressed decode mapping stay load-bearing with no real clauses behind them
· Raised: c2
· Disposition: closed at M0.20, which deleted the 16-bit path as well: the three named here lost their last user when the fetch's length decision went, and what carries a word whose low two bits are not `11` is `ILLEGAL`, whole

**F-003** upstream-defect: the alignment relaxation lives in four places rather than one, and only two of them are visible from the extension registry
· Raised: c2
· Disposition: closed, all four taken in the batch

**F-004** upstream-defect: the dormant emulator target's handwritten register initializer was already stale from the previous batch, and no typechecker could see it because that target is dormant
· Raised: c2
· Disposition: closed, the initializer and the two module lists corrected here; deleting the dormant target is S3's

**F-005** upstream-defect: the retired-instruction counter has a consumer that is not architectural, so deleting it would have deleted the differential rig's instruction ordering with it
· Raised: c3
· Disposition: closed, a model-internal retire counter with no CSR address replacing it

**F-006** upstream-defect: the memory API's reservation flag was never only that, selecting the concurrency interface's reserved-read and conditional-write kinds
· Raised: c3
· Disposition: closed, the parameter derived from the access rather than deleted, and no longer passable independently of what it describes

**F-007** method: a profile refusal that hangs rather than fails cannot be left to a test-runner timeout, because a hang blocks where a refusal only excludes
· Raised: c3
· Disposition: closed, the sweep capping each run and booking a hang as a refusal that blocks

**F-008** measurement: the page-size constant survives the walker's deletion, memory-attribute regions still needing their alignment so that no attribute changes inside one access
· Raised: c3
· Disposition: closed, the constant renamed for the property it now carries rather than deleted

**F-009** measurement: the scalar-operand vector forms have to be re-homed rather than deleted, which leaves encodings duplicating integer ones
· Raised: c4
· Disposition: closed, the duplication struck by R-15-040d and the model act carried at M0.19

**F-010** measurement: the accrued floating-point flags have no destination and two comparisons still read them, so no sticky flag is software-visible and a program detecting an invalid result tests the result
· Raised: c4
· Disposition: standing, the invalid-operation flag being the result at the two sites that keep it

**F-011** upstream-defect: the scalar files were carrying the vector unit's classification predicates, which the float library's width-generic tests already make
· Raised: c4
· Disposition: closed, each three-way dispatch collapsing to one line and only the canonical NaN and three flag constructors moving

**F-012** upstream-defect: the vector-start cut deletes an implementation-compatibility hack, the scalar moves having computed an element count only to match the bound other implementations chose
· Raised: c4
· Disposition: closed, the count, the geometry read and the question going together

**F-013** measurement: the trap on an unallocated CSR address was already total and needed no work, the accessibility predicate defaulting to false
· Raised: M0.6d
· Disposition: standing, the batch's own excluded test being the evidence

**F-014** measurement: deleting the two interrupt fields deletes their two sources with them, leaving the timer and nothing else
· Raised: M0.6d
· Disposition: closed, the interrupt generator and the software-interrupt door going entire

**F-015** measurement: the external-interrupt bit was the sole reason the pending register read one value into its destination and another into its own read-modify-write
· Raised: M0.6d
· Disposition: closed, the split collapsing and the platform OR, the read-type enumeration and the read function going with it

**F-016** method: an enumeration left with one reachable value is narrowed rather than kept, which is the rule the privilege type set applied to two more
· Raised: M0.6d
· Disposition: standing, and it also removed a non-injective mapping whose two arms encoded one cause

**F-017** measurement: the capability transplant forces the narrower base's deletion rather than merely profiting from it, the ported encoding having no 32-bit instantiation in this tree
· Raised: e1
· Disposition: standing, such a configuration being a machine with no capability format to run under

**F-018** measurement: fixing the register width changes the generated C++ interface and not only the model, a configuration-dependent width being emitted as a length-carrying type and a static one as a native integer
· Raised: e1
· Disposition: closed, the emulator harness's callback signatures following it

**F-019** upstream-defect: the narrow-mode query was already unreachable and the enumeration under it nearly so, the one-reachable-value rule arriving here from the configuration rather than from a deleted mode
· Raised: e1
· Disposition: closed, both deleted with the base

**F-020** measurement: the narrow-base half of the test corpus was never evidence for this profile, exercising a base the profile does not have
· Raised: e1
· Disposition: standing, its removal costing no coverage and every excluded row staying excluded for its own reason

**F-021** upstream-defect: the relocation guards are dead at the source, a constant false gating both relocation paths
· Raised: e2
· Disposition: closed, the port folding them out rather than transplanting unreachable branches

**F-022** measurement: the tag plane needs no new machinery, the concurrency interface already carrying a capability tag on its read and write requests
· Raised: e2
· Disposition: closed, the tag memory arriving as a parameter of the interface the curated tree already instantiates

**F-023** measurement: the granule keying is the model's to do, nothing below the model rounding an address to a granule
· Raised: e3
· Disposition: closed, the write path shifting the address down by the capability size and writing every granule the access spans

**F-024** measurement: the transplant cannot delete the default data capability on its own schedule, every test in the imported corpus addressing memory with an integer base register
· Raised: e4
· Disposition: closed, hybrid mode and that capability standing until M0.6f, which the finding also gave its exit criterion

**F-025** measurement: the trap raise has to sit in the postlude, a check reading the executing capability being core surface while raising a trap calls machinery compiled after it
· Raised: e4
· Disposition: closed, the five hooks moving to the first point at which both halves are in scope

**F-026** upstream-defect: the read path was discarding the tag, the checked read returning default metadata unconditionally under an upstream note about folding metadata across splits
· Raised: e5
· Disposition: closed, the fold now the conjunction over the splits at the write path's own polarity

**F-027** owed-act: the capability load collides with the cache-block zero, the two separated only by a zero destination and a small immediate, which upstream never meets
· Raised: e5
· Disposition: closed, the destination separating them and the frozen dialect re-encoding the surface at M0.6f

**F-028** measurement: the two executors neither start at the same instruction nor report a register write at the same width, and the store side is not comparable at all
· Raised: e5
· Disposition: closed, the streams aligning on the first program counter the curated model retires and M0.12 widening the write record

**F-029** measurement: the imported corpus cannot reach agreement past its own prologue, which is a fact about the corpus rather than about the transplant
· Raised: e5
· Disposition: closed, the regression the rig carries being that the agreeing prefix must not shorten

**F-030** measurement: the exponent field carries the case flag, because the field table leaves no bit beside it
· Raised: M0.6f
· Disposition: standing, the packing forced by the table rather than chosen and costing no mantissa bits where the upstream packing costs three

**F-031** measurement: the byte-exact threshold the frozen widths deliver is not the one the register stated, and the padding above it follows the mantissa width
· Raised: M0.6f
· Disposition: closed, R-15-007c amended to the delivered figures, both made model properties, and every consumer moved with them

**F-032** measurement: an integer register is wider than an address, so a register's integer reading is its whole data field and not the address field alone
· Raised: M0.6f
· Disposition: closed, R-15-007i amended to say so, the round trip resting on decode being total

**F-033** measurement: the imported test corpus goes with the default data capability, and it goes entirely rather than family by family
· Raised: M0.6f
· Disposition: closed, eleven extension-by-extension filters collapsing into one ground and the suite excluded from registration

**F-034** method: membership in the profile is by enumeration and never by inheritance, which reaches instructions and an object-type decision the item's own list does not name
· Raised: M0.6f
· Disposition: standing, the same rule freezing the object-type space and its reserved codepoints

**F-035** measurement: the revocable interval's width is the model's to bound and the covered union is a predicate rather than a list, a composition property meeting a fixed-width register
· Raised: M0.6g
· Disposition: closed, the validator refusing a composition that does not fit and every consumer quantifying over the predicate

**F-036** measurement: deleting the indirect interrupt interface is what puts the pending array in the address map, the array having nowhere else to be
· Raised: M0.6g
· Disposition: standing, the file having two doors and the receiver's being also how a bit is cleared

**F-037** measurement: the flush instruction's model content is the enumeration rather than the barrier, the flush set being one structure this model does not have
· Raised: M0.6g
· Disposition: standing, what the file carries being why every other structure is absent from the set

**F-038** method: the generated test-matrix configurations are a second declaration of the platform, so a key added to one and not to the template is a build failure rather than a divergence found later
· Raised: M0.6g
· Disposition: standing, schema conformance being where it bites

**F-039** method: the model's own property harness runs under the generated maximum configuration rather than the profile's, so a property reading a configured policy is a property about the wrong machine
· Raised: M0.6g
· Disposition: standing, profile-conditional behaviour belonging in the differential corpus

**F-040** measurement: the vector gate is the class and not the context, two predicates both reading as vector availability while only one is the static property the requirement names
· Raised: M0.6h
· Disposition: closed, the repair being what stops a partition dirtying the unit and then trapping the clear that erases it

**F-041** measurement: the scrub has to become an arm of the access type rather than a convention of its caller, reading and writing and belonging over main memory alone
· Raised: M0.6h
· Disposition: closed, the access union gaining a second arm and the four matches a case each

**F-042** measurement: the welded block size stopped belonging to the instruction it was defined beside, four instructions in three modules now reading it
· Raised: M0.6h
· Disposition: closed, the constant moved beside the granule it is a multiple of, where M0.13 scores it against two geometries

**F-043** method: a telemetry channel and a fail-stop with no architectural state to hang on are not invented in the model, an error model the machine does not have being a model of the harness
· Raised: M0.6h
· Disposition: standing, what the file carries being where each half lands instead

**F-044** measurement: what the scrub is in an architectural model is the tag-preserving pass, and that is visible only against the write path
· Raised: M0.6h
· Disposition: standing, an ordinary store of a granule's own bits clearing its validity tag, which is why the scrub is a block operation rather than a loop

**F-045** measurement: the reclaim's clear lands in memory where the load filter's lands in a delivered value, the two being one protocol's two halves rather than two spellings of one act
· Raised: M0.6h
· Disposition: standing, the clause reading each granule as bits and a tag and writing back the bits it read

**F-046** measurement: the item's honest reach is small and stating it is part of the deliverable, nothing about ordering being observable end to end on one hart
· Raised: M0.7
· Disposition: standing, what the model now does being to state the memory model rather than to guarantee it

**F-047** measurement: the reserved fence-mode trap is the profile diverging from the base ISA's semantics rather than from its encoding
· Raised: M0.7
· Disposition: standing, and it is a deleted rule rather than an added check, the reserved values trapping by reaching no clause

**F-048** upstream-defect: the drain condition reads the ordering bits directly, which is a semantic divergence from the upstream fence and not only an encoding one
· Raised: M0.7
· Disposition: standing, the unconditional reading being strictly stronger and belonging in front of a reviewer for that reason

**F-049** upstream-defect: one barrier enumeration member had been dead since the first curation batch and nothing said so, an enumeration member with no construction site not being an error in Sail
· Raised: M0.7
· Disposition: closed, the narrowing taking it and the orphaned handwritten support with it; the neighbouring herdtools directory is booked and S3 deletes it

**F-050** method: a deletion the model cannot state leaves an unwritten requirement and a discharged one indistinguishable from inside the tree, so the discharge is a citation of the absence contract
· Raised: M0.7
· Disposition: standing, the row numbers landing in the one file already making the claim

**F-051** measurement: the hart identifier was a selector into a table that did not exist, so any composition could declare any identity and the criterion had no instrument at all
· Raised: M0.8a
· Disposition: closed, the core roster closing it

**F-052** measurement: the class table cannot derive the vector geometry, the geometry knob being type-level and so realized one build at a time
· Raised: M0.8a
· Disposition: closed, the binding being a refusal rather than a computation, and corrected at M0.8b for the emulator lane

**F-053** upstream-defect: the minimum-vector-length ladder stopped short of this profile's geometries and would have described a wide build as narrower than it is
· Raised: M0.8a
· Disposition: closed, both rungs landing here and the generated tree unmoved

**F-054** upstream-defect: the processor node hardwired hart zero, the identifier being an emitter literal while the composition's was configurable
· Raised: M0.8a
· Disposition: closed, both following the composed identifier, the label staying a label

**F-055** measurement: the roster is one devicetree property rather than a node per core, and both halves of that are forced by the format and by the emulated hart count
· Raised: M0.8a
· Disposition: standing, the class column being an index the class nodes emit beside their own names

**F-056** method: a devicetree source is a grammar rather than a rendering, and the compiler is what says so, neither of its refusals being visible from inside a string-concatenating emitter
· Raised: M0.8a
· Disposition: closed, the compile and the measured blob size entering the exit evidence

**F-057** measurement: the generated tree outgrew the region it is written into and nothing said so, the emulator's bound sitting on a path no ordinary run takes
· Raised: M0.8a
· Disposition: closed, the region widened, a count taken back out of the tree, and the loop firing the emulator's own bound in both directions
**F-058** measurement: the type-level geometry is compile-time for the prover lanes and load-time for the emulator, and only the second half had been written down
· Raised: M0.8b
· Disposition: closed, correcting the reading M0.8a's own finding left, the emitted model reading the configuration it is handed

**F-059** measurement: the model has one inactive-element mask and the confidentiality obligation attaches to a third of it, the other two reasons being architectural registers a partition reads back
· Raised: M0.8b
· Disposition: closed, the separation derived from the existing function rather than restated

**F-060** measurement: the model pads every masked-off access rather than only the failing one, which is stronger than the requirement and is forced by a model that executes no cycles
· Raised: M0.8b
· Disposition: standing, a discarded check having no architecturally observable result

**F-061** method: two of the item's four requirements were already satisfied and nothing said so, what was missing being the statement, the citation, and anything that would notice either going
· Raised: M0.8b
· Disposition: standing, and it is the shape M0.7's own citation finding takes one milestone over

**F-062** upstream-defect: the extension-context dirty fired once per element and put the vector geometry into the commit trace, which makes a corpus member's digest a fact about which class ran it
· Raised: M0.8b
· Disposition: closed, the write made conditional on the value moving and the trace byte-identical at both geometries

**F-063** owed-act: the fault-only-first vector forms are neither all nor nothing, their defined result on a fault past the first element being to trim and retire
· Raised: M0.8b
· Disposition: closed, R-15-039b excluding them and this item carrying the deletion as a profile amendment rather than a curation call

**F-064** measurement: the assembler needs one vector operand that is spelled by being absent, a mask marking a masked operation and nothing marking an unmasked one
· Raised: M0.8b
· Disposition: closed, handled where the arity is checked rather than by giving each masked form a second mnemonic

**F-065** owed-act: the profile books the matrix extension as a unit and names no instruction, operand form or encoding, so there is nothing here to admit
· Raised: M0.8c
· Disposition: open, the enumeration being a register and profile act ahead of a model one, carried as item (ix) of R-15-014a's second act

**F-066** method: an empty profile cell is the symptom and a missing sorting rule is the defect, a unit booked without a surface needing to name the act that will book it
· Raised: M0.8c
· Disposition: closed, R-15-014b stating the rule and making a unit booked with neither a review-gate finding

**F-067** measurement: a scratchpad is a placement rather than a structure, which decides how much of one a Sail model can carry
· Raised: M0.8c
· Disposition: standing, the one irreducible new fact being whose it is and everything else a refusal over a field the address map already had

**F-068** measurement: the scratchpad is on neither latency class, and stating that relaxes an invariant rather than adding a third class
· Raised: M0.8c
· Disposition: closed, the validator's every-array-on-one-class clause narrowed rather than the class enumeration widened

**F-069** measurement: the matrix half of the partition switch's clear inventory is empty, which is an enumeration result rather than a milestone's residue
· Raised: M0.8c
· Disposition: standing, what a partition can dirty being the scratchpad and nothing else

**F-070** owed-act: the scratchpad has no size and no configuration in this tree declares one, the exploration that selects sizes not having run
· Raised: M0.8c
· Disposition: open, owed to R-15-108's exploration; the model carries the shape, refuses a wrong one, and carries no range

**F-071** measurement: the scratchpad is unreachable from the C-class emulator, so the item adds no corpus member and its properties install their own address map
· Raised: M0.8c
· Disposition: standing, a property about a structure no shipped configuration has being one that must supply it

**F-072** method: a new per-region property does not move the key-set gate, so an unmoved key count is not evidence that nothing was added to a configuration
· Raised: M0.8c
· Disposition: standing, schema conformance being what catches it instead

**F-073** upstream-defect: the build tree is one tree, and a second checkout's build fails at configure rather than at compile, the cache recording its source directory
· Raised: M0.8c
· Disposition: closed by I7, which derives a lane per checkout; the lever needed no tool change

**F-074** method: an item owes the checker no rule where the agreement it creates is between two facts one artifact states, a second reader of one file being no rule at all
· Raised: M0.8c
· Disposition: standing, the refusal firing on every run of every loop rather than on a document sweep

**F-075** method: what decides an instruction's availability predicate is whose instruction it is, so the switcher's gates on the static property and the partition's folds in the context
· Raised: M0.8d
· Disposition: standing, and M0.6h's answer is right for its instruction and wrong for this one

**F-076** measurement: no row enters the extension registry for a fork, because the registry builds the attested extension string and an unratified name there is an attested claim the machine cannot make
· Raised: M0.8d
· Disposition: open, the registry row arriving with the re-pin R-15-057a books, on the day the name means something

**F-077** upstream-defect: the draft's minimum-vector-length mandate is unreachable, the element group's width putting the effective floor above it at every legal multiplier
· Raised: M0.8d
· Disposition: open, booked as the second re-pin delta; the geometry check the model carries is strictly stronger

**F-078** method: a known-answer vector says wrong and a structural property says why, and the ordering between them is not a test file's to choose
· Raised: M0.8d
· Disposition: open, the harness running alphabetically so the symptom aborted the run ahead of the cause; a generated ordering is S13's

**F-079** measurement: where this model stops on the decoder half is the hard decision, belief propagation above it correcting a channel this model does not have
· Raised: M0.8d
· Disposition: standing, a clause computing one schedule's answer being a microarchitectural choice stated as an architectural result

**F-080** method: a whole-program corpus finds an encoding defect a property harness structurally cannot, a property calling execute on an already-decoded instruction never seeing a mis-encoded word
· Raised: M0.8d
· Disposition: open, the argument for carrying both, and the evidence S13 prices its generators against

**F-081** owed-act: a property that saves a list register and restores it by assigning the saved binding does not restore it, and only the harness's per-property reset hides that
· Raised: M0.8d
· Disposition: closed at M0.20 and the claim does not hold: a property that observes its own restore passes under that idiom, the emitted list being reference-counted so a saved binding aliases the register rather than copying it; the sites move to the other shape on a weaker ground

**F-082** measurement: the one-directional refusal set is the point, the symmetric one having refused every composition in this tree
· Raised: M0.8d
· Disposition: standing, the converse being an exploration that has not run rather than a malformed composition

**F-083** measurement: a data-independent latency contract is the signature rather than a comment beside it, the timing function taking an operation class and no operand
· Raised: M0.9
· Disposition: standing, a future consumer wanting an operand showing up as a changed signature rather than as changed arithmetic

**F-084** measurement: the scalar timing table is one table because the front end is one front end, so a per-class scalar latency would be a second front end stated by arithmetic
· Raised: M0.9
· Disposition: standing, the two per-class rows being per class because one kernel binary budgets a switch on every class it may run on

**F-085** measurement: the timing table is deliberately not in the attested devicetree, a latency being none of the five things that artifact enumerates
· Raised: M0.9
· Disposition: standing, the constants being inputs to an off-device derivation rather than values a booting kernel reads

**F-086** owed-act: the crown-jewel row does not move and the qualification flag is what keeps that honest, not one latency magnitude being measured anywhere
· Raised: M0.9
· Disposition: open, what would earn the flip being a total map from every instruction to its class

**F-087** method: the membership rule this item set out to owe cannot be written without becoming the defect it would catch, a mapping from each entry's prose to a class member being a third copy of the correspondence
· Raised: M0.9
· Disposition: closed, membership staying a person's and resting on the profile table an existing rule already holds

**F-088** method: the model's own requirement citations reached no rule at all, the model tree being outside the checker's corpus wholesale
· Raised: M0.9
· Disposition: closed by K-63, for the files the declared model window admits; widening the rule means widening that list

**F-089** upstream-defect: the reference could not name itself, the version stamp running in a build directory that is not a repository, so every emulator this tree built stamped itself unknown
· Raised: M0.10
· Disposition: closed, the stamp running in the tree it describes; cosmetic upstream and freeze-blocking here

**F-090** owed-act: the exit criterion had to be re-read, naming a test suite this machine cannot run and that was retired two items earlier
· Raised: M0.10
· Disposition: closed, the criterion replaced by this repository's own property harness and differential corpus, both printed beside the revision

**F-091** measurement: the revision stamp is set at configure time and the working tree decides it, so only a clean checkout names something a third party could reproduce
· Raised: M0.10
· Disposition: standing, the reference printing the dirty marker rather than refusing it and refusing an unknown revision instead

**F-092** measurement: the emulator's version string still reports the upstream release number, which is right rather than residue
· Raised: M0.10
· Disposition: standing, changing it being a divergence inside the one file every reconciliation reads, to say what two other commands say

**F-093** measurement: a fetch of an instruction wholly inside the executing capability's bounds raised a length violation, the per-granule check asking for a whole instruction from the second granule
· Raised: M0.12
· Disposition: closed, the check taking the width its caller reads and two properties holding both halves

**F-094** measurement: the store-side root arrives in the link register, so a program that calls overwrites its own authority
· Raised: M0.12
· Disposition: standing, every corpus member opening by moving it, and the composed initial distribution being where it stops being the program's problem

**F-095** owed-act: the block-size instrument cannot evaluate its own output, the second-class axis wanting three quantities that exist nowhere in this repository
· Raised: M0.13
· Disposition: open, and narrowed rather than closed: R4 has authored the second-class macro architecture, which defines the deck row and the page and carries both as measurands R5 returns, so the column axis has a definition and no candidate, while the row axis has neither, the first-class macro geometry being supplied by no item this plan schedules

**F-096** measurement: the first-class half is computable now, and it turns on a ceiling the destination register sets, a group wider than the register having nowhere to be returned
· Raised: M0.13
· Disposition: standing, the derivable candidate set following from that ceiling and the codeword floor

**F-097** measurement: the declared block size is interior to the derivable set, so a search that scored the array and stopped would return an interval that looked decided
· Raised: M0.13
· Disposition: open, the value inside the set being R-15-014a's second act rather than arithmetic

**F-098** method: holding a model number meant letting one rule read the model, which the selftest's sandbox had made impossible by standing every model path up as an empty file
· Raised: M0.13
· Disposition: closed, a named carve-out read by the sandbox and the rule alike, so an omitted path fails every baseline loudly

**F-099** measurement: two of the four sites that write the welded block size had no assertion behind them at all
· Raised: M0.13
· Disposition: closed by K-57, which reads the constraint arithmetic rather than the set the document states

**F-100** measurement: the per-class record is symmetric and the machine is not, three of its fields having no meaning on the latched class
· Raised: M0.14
· Disposition: standing, the difference held in the validator rather than left to a composition to declare

**F-101** measurement: the retention corner is two fields because only one of them is ever read, a mean with a tolerance inviting the ceiling into a guarantee
· Raised: M0.14
· Disposition: standing, a second consumer showing up as a new call site rather than as new arithmetic

**F-102** measurement: there is no separate fetch constant to declare, every cache being deleted so a fetch is a read of whichever class the code resides on
· Raised: M0.14
· Disposition: standing, the admission-visible delta being the difference of two numbers the record already carries, computed by M1.9

**F-103** method: a placeholder nothing distinguishes from a measurement is how it becomes an architectural input, so the qualification state is carried in the record and attested
· Raised: M0.14
· Disposition: standing, and no property asserts its value, a test fixing it being a test about the calendar

**F-104** measurement: the corpus member is a set of claims that nothing is observable, which is what makes it worth running
· Raised: M0.14
· Disposition: standing, the real difference being a latency constant invisible from inside the machine

**F-105** measurement: the first tag-plane rule found a real disagreement on its first run, an estimate document stating the codeword at the fallback width rather than the frozen one
· Raised: M0.15
· Disposition: closed, the repair rewriting both halves of the sentence and leaving what it argues untouched

**F-106** owed-act: the bank-count clause the item asks for has no operands, only the count being stated and the ceiling it would be compared against being an output of the count itself
· Raised: M0.15
· Disposition: open, the comparison arm opening when M0.8 and M1 land the operands; the rule ships as three bookings

**F-107** method: one field read five ways is one rule rather than five claims, a moved field leaving every spelling individually plausible and jointly wrong
· Raised: M0.15
· Disposition: closed by K-54, which also holds the DECTED megabyte and sidecar bands' ends by arithmetic over R-15-181a's bits and holds that code's width at or above the distance-6 floor

**F-108** measurement: the compound group stopped being about one document and only its name survived the widening, the two-class placement being the same defect at a different granularity
· Raised: M0.15
· Disposition: closed, the group's run split so that the placement is decided on every path

**F-109** method: a placement is held total over the charge rather than over its own words, so a byte the composition pays for that neither list accounts for is a finding rather than a silence
· Raised: M0.15
· Disposition: closed by K-56, which takes the charge as its enumeration

**F-110** measurement: the discharge needs no mechanism of its own, the ordinary write path already being the cells' write devices and already clearing the tags
· Raised: M0.16
· Disposition: standing, the exit-path discharge being a schedule over the write path and adding nothing to the decode surface

**F-111** method: a window that refuses and a window that is absent are different facts, and only the first can be stated by claiming the address
· Raised: M0.16
· Disposition: standing. A device can refuse a request within its aperture. The [unclaimed IO route](../hardware/platform-device-contracts.md#unclaimed-io-and-the-attested-device-tree) rejects reads in the gaps above the sequencer and watchdog during decode. Both cases raise a load access fault with the requested address in `mtval`.

**F-112** measurement: refresh and discharge are modeled differently on purpose, only one of them having architectural content to execute
· Raised: M0.16
· Disposition: standing, and the crossing direction is not taste, the retention floor being multiplied up rather than the sweep divided down

**F-113** measurement: the unit of work is the bank because the walk over the banks belongs to the firmware sequence table rather than to this model
· Raised: M0.16
· Disposition: standing, which also keeps the exit path a property rather than a measurement

**F-114** measurement: the fail-stop's negative reading has no source in a valid composition, this model having no charge to leave behind
· Raised: M0.16
· Disposition: standing, what the model holds being the shape, one read after a fixed dwell with no poll and no retry

**F-115** method: a validator group placed after another inherits what that one already refuses, so a message it repeats is unreachable rather than redundant
· Raised: M0.16
· Disposition: open, a candidate checker rule and the class M3.1 meets again; the arm here became the arithmetic's precondition

**F-116** owed-act: the bank-count search cannot be run, and what it is missing is every coefficient that would make it a search
· Raised: M0.17
· Disposition: open, owed to R5's macro evidence for two coefficients and to M0.8 and M1 for the third's operands

**F-117** measurement: the declared bank count is one doubling from the only shape constraint that can fail, and that constraint points the opposite way from both objectives
· Raised: M0.17
· Disposition: standing, the item's one substantive result, and the figure was a product of three quantities declared in three places

**F-118** method: a pruning predicate with no operands admits everything or nothing, and what changes that is a coefficient quietly acquiring a value
· Raised: M0.17
· Disposition: closed by K-58, which reads the coefficient table's status against the composition's qualification flag in the direction that bites

**F-119** measurement: the estimate document disqualifies its own figures as inputs to this search, its own row closing by saying so
· Raised: M0.17
· Disposition: standing, the contract's refusal list naming it so the disqualification is not rediscovered

**F-120** method: holding a second model number meant a second file inside the checker's reach, so the carve-out moved to where it can be seen
· Raised: M0.17
· Disposition: closed, the named list moving beside the model exclusion it carves out of, read by sandbox and parses alike

**F-121** owed-act: the frozen parameter set was short the per-class bank count, leaving open whether the assignment it did name was that parameter under another name
· Raised: M0.17
· Disposition: closed, R-15-108 now naming both, an assignment presupposing a set of banks rather than fixing how many exist

**F-122** upstream-defect: the retired harness's other half was broken at build rather than dormant, asking for a generated configuration no rule produces, and no gate could see it because the option is off
· Raised: M0.18
· Disposition: closed by the deletion, which removed the loop here rather than upstream

**F-123** measurement: the deletion costs the citation rule a sixth of what it reads and its subject does not move at all
· Raised: M0.18
· Disposition: standing, which is the shape of a window that admits by kind rather than by name

**F-124** upstream-defect: the vendored workflow directory stays byte-identical to its pin and its enumeration of reasons those workflows could not run grows by one
· Raised: M0.18
· Disposition: closed at S3, which deleted the tree whole, the act neither I4 nor I8 refuses

**F-124a** measurement: the corpus assembler never carried a vector-FP row at all, so the follow-through a decode-surface strike was expected to owe did not exist
· Raised: M0.19
· Disposition: closed, the encoder-row half of the rule that reads it unmoved and only its assembly-clause half moving

**F-124b** measurement: a rule measures the strike it structurally cannot catch, both its model-side readings falling by exactly two while its verdict is unchanged
· Raised: M0.19
· Disposition: closed, the profile spelling these forms in prose where the rule reads rows, which is what makes the two figures the item's evidence rather than a rule's

**F-124c** measurement: the profile contradicted itself about the fork inside one section, the amendment adding the paragraph that falsified the one four above it
· Raised: M0.19
· Disposition: closed, repaired in the striking requirement's own vocabulary; no rule reads the pair and none can, the co-read ledger's prose document being the specification alone

**F-124d** measurement: a completed item carried the same claim and its own next bullet already refuted it, naming three encodings the freeze could reclaim
· Raised: M0.19
· Disposition: closed, repaired where it stands, this item being that reclamation for two of the three

**F-124e** owed-act: an extension excluded by name has its exclusion carried by a configuration key rather than by a shape of the model, and no artifact says so
· Raised: M0.19
· Disposition: closed, held by K-87, which holds every excluded-by-name extension the model still gates on a key false in every shipped configuration

**F-124f** measurement: nothing left with the two struck clauses, every candidate checked against its callers by name rather than assumed dead
· Raised: M0.19
· Disposition: closed, the two live encodings the strike named the duplication against standing where they were

**F-228a** measurement: the fetch contradicted the two checks above it inside one function, asking the executive capability for four bytes and refusing a PC that is not four-byte aligned and then deriving a second, shorter length from the word it had authorised four bytes for
· Raised: M0.20
· Disposition: closed, the length decision deleted and the granule split kept for the precise fault addresses it is actually for

**F-228b** measurement: the packet was right and the commit trace was wrong, the trace's fetch callback taking the halfword after the compressed branch where the packet was set to the whole word before it, and the trap value carrying the same halfword where a program rather than a rig can see it
· Raised: M0.20
· Disposition: closed, a corpus check on the trap value deciding it; this is the answer to F-000d
· Restates: F-000d

**F-228c** measurement: what decides the boundary of a dead-surface deletion is which act killed the construct, six losing their last user with the fetch's length decision and the compressed register vocabulary having lost its own at the batch that took the compressed instructions
· Raised: M0.20
· Disposition: open for the second half, booked rather than swept, its ground being that batch's rather than this one's and nothing on the fetch or decode path reaching it

**F-228d** measurement: the claim that a property restoring a list register by assigning the saved binding does not restore it is false, the emitted list being reference-counted and the copy incrementing before it kills, so the binding and the register are one chain
· Raised: M0.20
· Disposition: closed, one property written on each shape and both observing their own restore and passing; what is true of the idiom is the weaker sentence the repaired comments now carry
· Restates: F-081

**F-228e** upstream-defect: the emitted list constructor overwrites its destination without releasing what it overwrote, so a cons whose tail is not the destination's current value leaks the old list
· Raised: M0.20
· Disposition: open, no site in this tree being that shape, every cons into a register here taking the branch that transfers the count to the tail

**F-228f** measurement: a corpus member's own trap count was stale in two artifacts and in two directions before this item touched it, the source header understating it and the document miscounting which traps it was made of
· Raised: M0.20
· Disposition: closed, both repaired; no rule reads either figure, the membership rule holding the check count and not the prose beside it

**F-228g** method: the property harness cannot reach the fetch at all, that function being private to a module the harness only requires, so the whole fetch path is decidable from the corpus alone
· Raised: M0.20
· Disposition: standing, and a sharper case than the configured-policy one it extends: there the harness reaches the code and answers about the wrong machine, here it does not reach the code

**F-228h** method: the corpus-image acceptance criterion cannot tell a member that grew from an encoding that moved, its subject being the encoder and its input being the corpus, so the first edit to any member reds a test whose own instruction is never to repair a red run by rerecording
· Raised: M0.20
· Disposition: closed, the rerecord admitted by measuring the old figure back under the current encoder and that procedure recorded beside the figure rather than left to the next lane to invent

**F-228i** method: a lane that leaves its derived arithmetic to an integrator cannot run the mutation selftest at all, the selftest's baseline being the checker that every landing reds, so it reports an unmutated sandbox that does not pass rather than a killed population
· Raised: M0.20
· Disposition: standing, the figure owed to the integrator's own run after the merge rather than to a lane, which quotes none

**F-228j** measurement: the model's revision stamp carries `-dirty` over a committed tree the host reads clean, with no build tree inside the checkout and no working-tree change to account for it, so the marker beside a revision figure does not decide whether the tree it was built from was edited
· Raised: M0.20
· Disposition: open, which side is right about the tree undetermined here and no cause asserted; the act is a reading of the two gits against each other, and until it is taken every revision figure in the plan carrying the marker is uninformative rather than wrong

## M1 · Toolchain spine

**F-125** upstream-defect: the pinned compiler's dual-licensed subset does not reach the verified backend passes, the target backend, or the capability backend, which are precisely what the re-homing takes
· Raised: M1.1a, in prose
· Disposition: standing, the decomposition read from the pin's own licence file rather than inferred from its lineage

**F-126** measurement: a width re-parameterization moves the definitions mechanically and does not move the proofs, every capability case upstream discharging by splitting on the pointer width
· Raised: M1.2, in prose
· Disposition: standing, the cost measured as tactic repair over two files, two of the goals having selected residuals by index

**F-127** upstream-defect: the pin's directed-store clause reads the address off the value being stored rather than off the authority it is stored through, a pattern variable shadowing the function's own parameter
· Raised: M1.2, in prose
· Disposition: standing, nothing here resting on it, recorded so that a lane re-deriving the rule reaches for the comment rather than the code

**F-128** upstream-defect: the pin's generated configuration puts an ABI flag on three tools and no cross toolchain is installed, and the assembly output reaches the non-capability backend
· Raised: M1.2, in prose
· Disposition: standing, the preprocessor line relaxed for the one output that needs it and the other two unused, the backend's assembly going through M1.4′'s in-tree assembler and composer

**F-520** upstream-defect: SECOMP's security layer carries no checked robust-preservation theorem at the pin, `security/RSC.v` not building and its axioms implying `False`, and the back-translation proof on `ccs-backtranslation`, a CompCert 3.12 base, rests on an admitted lemma that is false
· Raised: M1.2
· Disposition: open, owned by the proof map's U-25, whose clause-by-clause comparison with `RSC.v` refuses each axiom SECOMP#21 shows inconsistent and takes nothing resting on `step_fix_fix` as a start-from; the SECOMP proof-reuse record states both defects

**F-521** owed-act: the contained compiler is built by an unlocked distribution toolchain, Coq 8.20.1 and OCaml 5.4.0 with Menhir 20260209, whose kernel carries guard-checker defects Rocq 9.3.0 fixes, the tracked manifest binding the compiler records none of those identities, and its source's only copy has no remote
· Raised: M1.2
· Disposition: open, Q39 locking and re-checking the build and binding its identities, and whether the source gains a private backup or remote a decision owed to the user; if Q39 locks a kernel before Rocq 9.3, the kernel half stays open under the named follow-up item Q39 commissions and prices from its port census

**F-224** upstream-defect: the pin carries no stock target backend to start from, the one under its architecture directory being the compartment-aware modification of it and carrying two admitted lemmas in its assembly language file, both in that added layer's own material
· Raised: M1.2a
· Disposition: closed, the start-from ruled as the pin's own `riscV/` as the contained repository carries it, compartment layer and all, because it alone composes with the `Mach` layer and the security layer M1.1b keeps for robust preservation, and a stock tree would be a new pin, a new licence read and a backend that no longer composes

**F-224a** measurement: five of the eight axes of the delta have no counterpart in the start-from at all, nine capability tokens occurring zero times across its 28 files, so what those axes cost was a property of the tree being left rather than of the work
· Raised: M1.2a
· Disposition: standing, each of the five re-stated as an authoring half over the model with the removed half named beside it

**F-224b** measurement: the register-file axis inverts under the start-from change, the pin's three register defects going with the tree while the deletion the profile requires doubles, sixty-four of a hundred and sixty-nine instruction constructors naming a float register
· Raised: M1.2a
· Disposition: standing, the count taken over the start-from's own declaration rather than carried from the tree it replaces

**F-224c** owed-act: whether the compiler's block model with run-time allocation is a re-homing or a replacement against a flat dense space with composition-time allocation, which the landed start-from decision does not carry
· Raised: M1.2a
· Disposition: closed, ruled a re-homing because no stage of the compiler assigns an address to a block and composition-time allocation already exists, the run-time allocation the profile removes being a frame placement and a heap builtin pair rather than the memory type; the heap half's own site is in the common tree and lands on the seam below

**F-224d** measurement: the capability value carrier and the tagged memory it needs are a fork of the compiler's common tree rather than of its backend, measured at the upstream's own such fork, with the heap deletion's own site in that same tree, and no child of the split names any of it
· Raised: M1.2a
· Disposition: open, the seam reported and the checklist id for a child carrying it not allocated here

**F-224e** measurement: the licence split runs between the two halves of the delta, the backend the start-from supplies sitting outside the dual-licensed subset and the common tree the memory model forks sitting inside it
· Raised: M1.2a
· Disposition: standing, read at the pin's own licence file and leaving the containment arm where the provenance decision put it
· Restates: F-125

**F-224f** measurement: the frame carve is an integer add on the stack pointer expanded in the compiler's unverified OCaml rather than in its verified pipeline, and it is the site every frame-derived narrowing has to become exactly representable at
· Raised: M1.2a
· Disposition: standing, the site named so that the frame item and the narrowing item meet at it rather than at the layout

**F-224g** method: a delta measured against a start-from is not a property of the work, the half of it that is the start-from's own defects evaporating when the start-from moves and leaving the authoring half unmeasured
· Raised: M1.2a
· Disposition: standing, the re-price declined on that ground and the figure's standing changed in place of its midpoint

**F-128a** method: a mapping applied twice in one clause needs its arguments in the key, a lookup by the mapping's name alone giving every application the first one's arm
· Raised: M1.4′
· Disposition: closed, the selector keyed on its argument positions as well as its name; caught by holding the generated constants against the transcription's own encoder over the rows both carry

**F-128b** method: an operand's admitted range is stated in the model's execute clause and in neither the encoding, which fixes only the width, nor the printer, which says how a disassembler displays it
· Raised: M1.4′
· Disposition: closed, the reading taken from the execute clause's own `sign_extend` or `zero_extend`, which answers where the printer answers wrongly twice

**F-128c** method: a name scan bounded on one side reads `unsigned(` as a signed reading and a name as its own prefix
· Raised: M1.4′
· Disposition: closed, the scan bounded on both sides and asked only of an immediate, a register number being an index rather than a value with a sign

**F-128d** measurement: one assembly clause of the model resists generation, its `forwards ... when` body left unstructured by the emitter, so its mnemonic is a skeleton and its operand run is absent
· Raised: M1.4′
· Disposition: standing, `fence` staying the one row of this table the repository writes by hand, with the encoding it resolves to restated beside it rather than half generated

**F-128e** owed-act: nothing decides whether the encoder table carries the model's whole admitted surface or a declared scope, generation having removed the transcription cost the scoping decision was against
· Raised: M1.4′
· Disposition: open, the whole surface carried and the reversal of M0.8b's vector scoping reported rather than performed silently

**F-128f** owed-act: nothing fixes which composition the dialect's admission is taken at, the dialect being one ISA across five core classes where enablement is per-composition
· Raised: M1.4′
· Disposition: open, the union over the three shipped configurations taken with its ground stated, and the entry that would fix it not written

**F-128g** measurement: twelve forms are refused and the twelve are four kinds, eight guarded on a vector register operand the evaluator cannot bind, two printing an operand shape this assembler does not write, one refusing itself on the joint encoding constraint the enumeration over-approximates, and one simply an extension off at the shipped configurations
· Raised: M1.4′
· Disposition: standing, each refused with its own guard quoted rather than admitted on a reading nobody took, and the artifact carrying the twelve strings the run wrote

**F-128h** owed-act: the sidecar stream has no producer, so the composer mints the site ids the join keys on and no artifact says whether they are the ids the backend will carry
· Raised: M1.4′
· Disposition: open, the ids minted as the unit's name and the site's ordinal and reported rather than declared a naming convention this item invented

**F-128i** measurement: a link map's bundle and slot columns filled at the reference instantiation are not a geometry verdict, the contract declaring the candidate set and stating no default arm
· Raised: M1.4′
· Disposition: standing, the geometry a declared parameter of the run and named on the run's own line
· Restates: F-138

**F-128j** measurement: an empty dictionary makes every site a verbatim escape and the stratified hit rate zero, which is a true report about a machine no dictionary has been selected for
· Raised: M1.4′
· Disposition: standing, the selection being the freeze's own first decision and an instrument that took it would be grading its own homework

**F-128k** upstream-defect: the build directory the freeze's producers write into was not ignored, and an untracked file under the checkout is green to the checker and red to the selftest's baseline
· Raised: M1.4′
· Disposition: closed, the directory ignored in the same edit on the generated reading view's exact precedent and anchored the same way

**F-128l** method: the freeze report named all three of its producers in one clause because all three inputs were absent, which two of them landing turned into a claim about a state the run was no longer in
· Raised: M1.4′
· Disposition: closed, the clause derived from the contract's own input table over the absent streams alone, and the same reading carried to the four prose sites that stated it by hand, the report's docstring and fixture line, the analyzer's two pending symbols, and the quarantine's README

**F-128m** method: a test pinning a report's verdict verbatim depends on untracked output the moment that output has a producer
· Raised: M1.4′
· Disposition: closed, the absent state forced by the case rather than assumed, and the end-to-end join it could not make added as a case of its own

**F-128n** measurement: a host-lane generated artifact costs its generator once per checker run and the selftest runs the checker once per case, so a fraction of a second is paid about a hundred times over
· Raised: M1.4′
· Disposition: standing, the cost stated as the generator's own median against the number of runs rather than as a wall clock for the wave, which this host does not reproduce within a factor of two and [the tools' README](../../tools/README.md) declines to quote for that reason

**F-128o** method: an un-quarantine condition stated over what an instrument reports is decided by the working directory rather than by the repository, once one of the inputs it counts has a producer whose output the checkout ignores
· Raised: M1.4′
· Disposition: closed, the condition qualified by the run that produces the streams, so the same revision no longer answers it two ways, and the report saying on its own face that absence is read off an ignored build tree

**F-128p** method: a landing that reverses a scoping decision falsifies the document that states the decision, and no rule reads that document's section, so both gates stay green over a contradiction
· Raised: M1.4′
· Disposition: closed for this instance, [the corpus document](differential-corpus.md)'s §3 restated as generation and its vector-scoping paragraph rewritten to what the table now carries; no rule is added, the general case being the standing one S1 reads

**F-128q** measurement: the item arguing that a fact has one owner restated its generated artifact's own header by hand in two documents, where nothing computed it
· Raised: M1.4′
· Disposition: closed, the admitted count registered as a K-24 claim at both sites and recomputed from the artifact under `--fix`; the refusal count is left unregistered and stated in prose, its word form colliding with twenty-three unrelated sentences in K-26's alternation

**F-129** upstream-defect: the container recipe exists for the prover rather than for privilege, and no container runtime is installed on either lane
· Raised: M1.5, in prose
· Disposition: standing, the distribution carrying the compiler and running as root, so neither privilege nor toolchain argues for one

**F-130** upstream-defect: the guest idles out between commands and takes its containers with it, and the switch that disables it is global and permanent on the human's box
· Raised: M1.5, in prose
· Disposition: closed, the fix scoped into the repository as a detached, idempotent, self-expiring keepalive every model loop starts; the class stays open on WSL, S9 being a provisioner rather than a move

**F-131** upstream-defect: an intercepting proxy re-signs the release-asset host, so the exported root CA must be installed into any guest trust store that fetches one
· Raised: M1.5, in prose
· Disposition: standing, a setting on the human's box that no benchmark reaches, and one S9's provisioner does not reach either, standing up a lane rather than a box's trust store

**F-131a** measurement: the lowering route has two exits and neither carries both properties the plan asks of it, the exit that reaches encoded machine code with the proof intact landing on a target the register forbids anywhere and the exit that reaches a capability backend leaving the prover through a printer carrying no theorem
· Raised: M1.6
· Disposition: standing, the fork being what the item measures rather than something it can close
· Restates: F-000z

**F-131b** measurement: the restricted subset's blocker on this artifact is higher-order code rather than the general recursion and the inductive datatypes the earlier reading forecast from the upstream's own description, the first being at zero sites and the second being closed nullary enumerations, because the target language has neither a function value nor an indirect call
· Raised: M1.6
· Disposition: closed, measured construct by construct over the artifact, and the forecasting cell repaired to point at the figures rather than to go on asserting it

**F-131c** measurement: the artifact the plan's section 8 would hand this route is that section's own host-side differential-testing oracle and not the control plane that ships, which the same section assigns to a different compiler and a different item lowers
· Raised: M1.6
· Disposition: standing, so a lowering measured against it decides nothing about the image

**F-131d** method: a re-price that substitutes a route for a dead one carries the dead route's consumer across with it unless the substitution is read against the route list, and the plan's own list already gives this route a different consumer
· Raised: M1.6
· Disposition: closed, the route re-pointed inside the checklist at the consumer the register and the specification already name for it

**F-131e** owed-act: two register entries assume a single lowering path carrying both proof transport and an admissible target, one requiring the synthesis be counted as transport rather than an anchor and the other admitting a verified compilation step freely with no clause about where the transport stops
· Raised: M1.6
· Disposition: open, a register act, and whether the two are one gap or two is a reading this item does not take

**F-131f** owed-act: one consumer in the plan's route list is stale, the arena and extraction bullet naming the static init tree where the init-system section assigns that control plane to a synchronous-dataflow compiler and keeps the Gallina host-side, the rest of the route section already reading it the other way twice
· Raised: M1.6
· Disposition: closed, the arena bullet re-pointed at the safe-Rust base components the plan's own scope cut already names as this route's consumer, leaving the init tree on the Lustre-through-Vélus route its section states

**F-131g** upstream-defect: a switch created over the system compiler package keeps the distribution's library directory ahead of its own on the library manager's path, so a package the switch has just installed complete is resolved to the distribution's incomplete copy and the build reports it absent rather than shadowed
· Raised: M1.6
· Disposition: closed, the switch re-created over a compiler of its own, which is what the proof gate's switch already does; the class stands wherever a switch reuses the system compiler
· Restates: F-000j

**F-131h** upstream-defect: the upstream ships an inductive-datatype example that it does not lower, and half its example files carry no derivation at all, every data-structure example among them
· Raised: M1.6
· Disposition: standing, which is what makes the per-constructor price for a datatype a forecast rather than a measurement even where it is right

**F-131i** measurement: the emitted C reaches the non-capability backend from a Gallina source, and the capability printer's stubbed arms are exactly the arithmetic, the branches and the loads and stores through a capability that a derived loop needs
· Raised: M1.6
· Disposition: standing, nothing here resting on the capability output, and the chain measured end to end rather than at the compiler alone
· Restates: F-128

**F-131j** owed-act: the intermediate language the register entry, the specification and the plan all name for this route is emitted by neither of its exits, one going straight to encoded machine words and the other to C source text through a printer and a second front end
· Raised: M1.6
· Disposition: open, a register act reported and not closed, and the checkable half of the gap the entry pair above states as a silence

**F-132** method: an instrument's landed half was gated on neither milestone the plan books it behind, what it needs from a backend being a transport rather than a design
· Raised: M1.8a
· Disposition: standing, and it is the acceptance-predicate convention paying out as booked

**F-133** owed-act: the plan's ordered act and the contract's read as two different orders, one being the recipe's and the other the decisions'
· Raised: M1.8a
· Disposition: closed at M1.8b's contract amendment, the contract's §1 stating that its Order column is what a report's order is checked against and that §0's first two clauses name recipe acts rather than decisions, on which reading the two texts agree

**F-134** measurement: the encoded image cannot be decoded per site before the geometry decision is taken, so the analyzer's third input arrives on two paths
· Raised: M1.8a
· Disposition: closed, the composer delivering the image's bytes beside a per-site entry-and-escape table, the join unchanged

**F-135** measurement: two of the three declared bundle geometries are already decided at the break-even hit rate, which is the one substantive result the instrument produces today
· Raised: M1.8a
· Disposition: standing, all three being readings of the model rather than the acceptance test, and what they decide is where the sweep's attention goes

**F-136** method: a gate with two outcomes prints the same lines whether or not a predicate has a body, so each predicate is seeded a defect it must reject by name
· Raised: M1.8a
· Disposition: closed, and two predicates needed their reading widened to reject at all

**F-137** measurement: the contract's column paragraphs are not a membership a rule can read, one backtick idiom carrying three vocabularies in one sentence
· Raised: M1.8a
· Disposition: standing, a property of the document rather than a gap in K-77; the column sets are the instrument's schema and its own tests hold them

**F-138** owed-act: one decision states no default arm and gives no ground for having none, where its neighbour in the same position states both
· Raised: M1.8a
· Disposition: closed at M1.8b's contract amendment, FD-2 stating that it has no default arm and the ground for having none: three geometries of one format leave nothing to carry or drop, and the reference instantiation is the item's provisional value under R-15-014a rather than a fallback the second act could take

**F-139** method: a membership held in both directions is not a relation held in both directions, a relation walked from one side reaching only what that side names
· Raised: M1.8a
· Disposition: closed, both of K-77's relations quantified over the union of the two rosters

**F-140** method: a floor under the document does not floor the rule, a comparison deleted from a rule leaving every gate green and every mutant killed
· Raised: M1.8a
· Disposition: closed, the two relations carrying a floor over their own size and the rule taking three selftest cases rather than one

**F-141** method: a shared parse that reads a path off disk is outside the checker's corpus, and the checker's corpus is the git index
· Raised: M1.8a
· Disposition: standing, the one place a rule and the tool sharing its parse have to differ, a document deleted from the index being one this repository does not have

**F-142** owed-act: the contract says its gate makes an omission a rejection and no predicate of that gate does, the rule in question being the one it calls its most consequential
· Raised: M1.8a
· Disposition: closed at M1.8b's contract amendment, §9 carrying G-13 over the per-variant re-selection the record already held, and the instrument carrying the predicate with a seeded defect of its own

**F-142a** owed-act: no entry closes the enumeration of region kinds a composition may place, two lists naming twenty and a third entry a twenty-first while the charge's tenth term is answered by criterion rather than by name
· Raised: M1.9
· Disposition: open, the inductive being the register's own names plus the by-criterion arm and carrying no count; owed at the entry whose closure criterion is stated over the charge's terms rather than over the kinds

**F-142b** owed-act: whether the placement delta is charged per region or per task is unstated, one entry pricing second-class code placement and another charging a task's real cost, so a task whose code spans two regions is addressed by neither
· Raised: M1.9
· Disposition: open, the artifact charging per region and summing nothing

**F-142c** owed-act: whether a hard task may hold any code on the second class at all is unstated, the placement rule putting all hard-task code on the first class and saying nothing about a hard task calling a cold second-class routine
· Raised: M1.9
· Disposition: open, the artifact stating the placement rule over region kinds and stating no reachability relation

**F-142d** owed-act: which regions an origin-pool member owns is unstated, one entry booking the ceiling raise as a consequence and another fixing the pool at identical compartments with one manifest and one static memory plan, and neither enumerating a member's regions
· Raised: M1.9
· Disposition: open, the roster being a field and the ceiling stated over an arbitrary roster and an arbitrary population bound

**F-142e** owed-act: what a statically planned object's live range is measured in is unstated, one entry fixing the range at compile time and another making the side condition an interference test over it, with no entry naming the ordering it is an interval of
· Raised: M1.9
· Disposition: open, two fields carrying an interval over nat and no unit claimed

**F-142f** owed-act: the interference side condition's own quantifier refuses the mechanism it is a side condition for, slot disjointness over *disjoint* live ranges demanding separate slots of exactly the pair the collapse onto the proven simultaneous peak exists to colour together
· Raised: M1.9
· Disposition: open, the inversion machine-checked rather than argued, the literal reading refusing the shared-slot plan and admitting the overlapping-live one where the reading taken answers the other way on both

**F-142g** owed-act: every composition magnitude of the two-class plan is a field no entry fixes, the roster, the kinds, the cycle-criticality judgment, the assignment, the geometry, both class constants, the fetch counts, the charged slots and the budgets among them
· Raised: M1.9
· Disposition: open, the demo plan instantiating them with arbitrary witness values that carry no composition claim

**F-142h** measurement: every kill in the memory-plan population is the prover's, the enumerative Gallina harness computing over three other artifacts so that no mutation of this one can move a vector and the second oracle could not have contributed a kill
· Raised: M1.9
· Disposition: open, as F-189 is, the measurement falsifying nothing this item claimed and the act that would move it being the tools one F-189 names
· Restates: F-189

**F-142i** owed-act: a mutant costs a recompile of every shipped proof where only the mutated source and its dependents can move, and nothing in the tree requires this one, so most of each mutant is spent where the mutation cannot reach and the share grows with every artifact a lane lands
· Raised: M1.9
· Disposition: closed, a mutant recompiling the mutated source and the sources that require it in the shared dependency order, with the whole directory compiled once at the baseline where nothing on disk is trusted yet

**F-142j** owed-act: a whole-population Coq mutation run does not survive a fan-out, the guest distribution being torn down under it or wedged against launching it at all with three and four lanes running the same loop beside it, and the loop takes none of the keepalive lease every model loop takes while printing its report once at the end
· Raised: M1.9
· Disposition: closed by I14, both halves being tools acts: every oracle takes the keepalive lease before its first mutant, and every verdict is written to a journal beside the lane's staged trees as it is decided, the head carrying the scope and the closing line written only by a run that reached its report

**F-142k** measurement: no rule computes a proof artifact's line count, and the figure a cell carried for one had drifted off the file by a line while the file itself was unmoved
· Raised: M1.9
· Disposition: closed, the figure re-measured at this gate with every other figure that cell states

**F-316** method: the contained recomposition proof depends on the backend's instruction-case count and load-argument premises; deleting the float bank requires matching proof branches and positional hypotheses to the integer-only constructors
· Raised: M1.2b
· Disposition: closed, contained commit `5b4e1cc335476f98506f01b5b8beaf29220c61b2` repairs the proof branches and hypotheses; the focused Recomposition target passes with unchanged theorem declarations and admit census. M1.2b records a successful clean full proof/extraction/compiler sequence at the same revision. The later F-318 campaign supplies assembly-byte acceptance, which the focused proof repair alone does not establish.

**F-317** measurement: M1.2b's acceptance predicate requires that `cheririscV/` carry no diff, and one line must change: `CapAsmgen.v`'s `transl_mreg` ends its `Machregs.mreg` match with `| _ => R30`, which Coq refuses as a redundant pattern, an error and not a warning, once `mreg` has no float constructor left for the wildcard to reach. The deletion of that one line is the whole of the diff under `cheririscV/`, and `ccomp -S -dcapasm` still writes a 10,639-byte `.cap_asm` afterwards
· Raised: M1.2b
· Disposition: closed; independent source-boundary review accepts exactly this unreachable wildcard deletion against contained starting commit `92b19055def735196c31911be7d8b7a8def72eb2`. M1.2b's predicate names that sole exception, preserves the zero-diff common/ boundary, and the rebuilt compiler retains a positive `-dcapasm` smoke outcome.

**F-318** measurement: on nine programs compiled by the pin's `ccomp` and by this one from their own output directories with the preprocessor line relaxed identically, no output is byte-identical, contrary to the acceptance predicate's clause. Every output shifts its `# Compartment n` comment by exactly 6 on all nine, which is the number of builtin declarations `riscV/CBuiltins.ml` no longer makes, so the global identifier table is shorter by that many names; with those comments masked, seven of nine are identical. The other two, `d_ptr.c` over 4 lines and `base.c` over 8, differ further in which integer register the allocator picked, with identical line counts and an identical opcode multiset, `Conventions1.allocatable_registers` and `backend/IRC.ml`'s class table having lost the float class that ordered the colouring
· Raised: M1.2b
· Disposition: closed; the allocator repair is retained in the contained compiler and a fresh campaign at `a826d5f17bb09742940cb66f7c986c55ccfbf6de` passes all nine source-identified pairs under the reviewed [assembly comparison contract](../implementation/comparisons/compiler-assembly.md), which admits only decimal metadata changes on exact standalone or named-label annotations. Fresh producer receipts, source/output hashes, a clean build and the scalar-FP refusal are retained. The three missing historical sources have explicitly reviewed replacements; the lost outputs are not claimed equal.

**F-319** owed-act: the ruling puts float-typed values in integer registers under the ABI cost R-15-040 accepts, on the way to the VL=1 vector lowering R-18-014i fixes as the end state, and that half holds and is exhibited: `double id(double x){return x;}`, `double k(double x){return h(x);}` and a variadic `void w(double x){p("%f", x);}` compile at exit 0 with zero `f` registers in the output, the variadic case passing its argument with `mv x11, x10` where the pin emits `fmv.d f1, f10` then `fmv.x.d x11, f1`. The other half does not: `Asmgen`'s `transl_load` and `transl_store` refuse the `Mfloat32` and `Mfloat64` chunks and `loadind`/`storeind` refuse `Tfloat` and `Tsingle`, so `double ld(double *p){return *p;}` and a `double` live across a call are refused by name at exit 2, and any `double` that spills is refused with them. R-18-014i states the compiler's disposition of scalar-float source and R-15-040 the calling-convention cost, and neither reaches a `Mfloat32` or `Mfloat64` chunk, so no entry says what the compiler must do with a float in memory before M1.3 lands
· Raised: M1.2b
· Disposition: open; M1.3 owns the VL=1 lowering of float loads, stores and spills. M1.2b's accepted refusal and register-only handling do not supply that implementation or its target evidence.

**F-320** measurement: M1.2a measured 64 of `riscV/Asm.v`'s 169 instruction constructors as naming a float register, and the deletion removes 63 of them, not 64: the sixty-fourth is `Pld_arg`, whose destination was `ireg + freg` and is now `ireg`, so the constructor stays and only its argument narrows. By the predicate "lines matching `^  \| P` between `Inductive instruction` and the next top-level declaration", the file carries 106 constructor lines over the span 150 to 289 against the pin's 169 over 147 to 367, and the set difference of the two constructor-name lists is exactly 63 names removed with none added
· Raised: M1.2b
· Disposition: closed by the measurement; the cell's figure is right as a count of lines naming `freg` and wants one clause saying which of them survives.

**F-321** measurement: the pin typed an integer machine register `if Archi.ptr64 then Tany64 else Tany32`, and the deletion replaces the whole match with `Tany64`, because a float-typed value now lives in an integer register and `Conventions1.loc_result` returns `Tfloat`, `Tsingle` and `Tany64` in `R10`, which `loc_result_type` needs `Tany64` to admit. Three sites then compose into an unsoundness on a target nothing else refuses: `mreg_type` is `Tany64` unconditionally, `loc_arguments_rec` routes `(Tfloat | Tany64)` through `int_arg`, which emits `One (R r)`, a single integer register, and `riscV/Asmexpand.ml`'s `args_size` was widened to match. On RV32 that is four bytes for an eight-byte value, and `mreg_type`'s widening is exactly what removes the typing obligation that would have caught it, so a 32-bit tree would configure, build and mis-pass a `double` rather than refuse it
· Raised: M1.2b
· Disposition: closed by refusing the target: `configure`'s `riscv32-*|rv32-*` arm exits 2 with a message naming R-15-002a and R-15-040, the usage text drops the `rv32-linux` line, and the refusal is verified at `e640991` (`./configure rv32-linux` exit 2, `./configure rv64-linux -ignore-ocaml-version` exit 0 with `Makefile.config` byte-identical to the one the build used).

**F-322** method: `riscV/Machregs.v`'s `destroyed_by_op` loses its one clobbering arm, the `F6` scratch of the float-to-integer conversions, and becomes the constant `nil`. That is the same value on every operation the pin gave `nil`, but not the same term: a constant reduces where the pin's `match` on a variable operation did not, so `auto` began closing by conversion what `backend/Stackingproof.v` proved by hand, and three tactic lines of its `Lop` case had to go, the rewrite by `transl_destroyed_by_op` among them. The same mechanism, a proof script sensitive to a definition's shape or a constructor's arity rather than to its meaning, is what makes the recomposition proof's repair expensive
· Raised: M1.2b
· Disposition: closed for `Stackingproof.v`, where the three lines are deleted with the reason stated at the site; recorded because it is the cheap instance of the class the recomposition finding reports as the expensive one.

**F-323** method: the lane's own build script emitted the header "`.v` of `FILES` with no `.vo`" and then ran a loop over a command substitution whose stdout was discarded, so it captured nothing and the loop body was `:`; the log showed the header followed by no lines at all, which a later reader takes as "every member built". That is the fourth shape of a check that decides nothing, a count with no predicate, and it is how the figure "203 of the 204 `.v` of `FILES`" stood in the note, the checklist cell and the gate block, wrong in both numerator and denominator: `$(FILES)` has 203 members at this branch and 202 at the pin, 202 of them build in each tree, and the 203 `.vo` the script did count is a `find` over the whole tree that includes `security/Tactics.vo`, which the Makefile comments out of `SECURITY` and builds only as a dependency
· Raised: M1.2b
· Disposition: closed; the stub is replaced by a census that expands `$(FILES)` with `make --eval` and tests each member against the `.vo` basenames present, `FILES` naming bare basenames resolved through the Makefile's VPATH, and every restatement of the figure is corrected to 202 of 203.

**F-522** upstream-defect: the pin's `common/Events.v` declares an unused axiom that implies `False`, which `Print Assumptions` on the compiler's theorems cannot report and only a whole-environment summary names
· Raised: M1.2g
· Disposition: closed for the qualified contained compiler. Private commit `63819df` removes the axiom and the two sealed whole-environment audits confirm its absence. [Q39-i evidence](../implementation/completion-log.md#q39-i-qualify-the-locked-compiler-pair-and-target-consumers)

**F-523** upstream-defect: the pin's `riscV/TargetPrinter.ml` has no arm for the load that reads a stack-passed parameter, so `ccomp` fails on any function reading an argument past the eighth, and M1.2b's float deletion edited that file
· Raised: M1.2d
· Disposition: closed for the qualified contained compiler. The restored `Pld_arg` printer and the separate typed lowering pass the 270-argument replay and its distinguishing control. [Q39-i evidence](../implementation/completion-log.md#q39-i-qualify-the-locked-compiler-pair-and-target-consumers)

**F-524** upstream-defect: the pin's `backend/Regalloc.ml` requires every argument of a builtin other than an annotation or debug record in a register and fails an assertion on an external or runtime builtin with more arguments than allocatable registers, which reaches the allocator only under `-interp-asm` and in the back-translation, compiled output carrying none and `riscV/Asmexpand.ml` failing an assertion on one after allocation
· Raised: M1.2d
· Disposition: open, owed only if the contained compiler takes `-interp-asm` or the back-translation, or rebases onto a SECOMP revision carrying SECOMP#32, which then merges against M1.2b's edit of the same file

**F-449** measurement: the typed backend refuses a narrowing program whose allocation places the length register on the capability's register, "typed narrowing: length register aliases capability", 2 of the default campaign's 70 members and 4 of 30 narrowing draws
· Raised: M1.2f, in prose
· Disposition: closed; the contained emitter preserves an aliased scalar length in the reserved scratch register before writing the capability result. The complete generated campaign and its perturbed twins compile and execute, and deleting the preservation copy produces an assembled target that traps

**F-450** measurement: the typed frontend refuses assignment to any function parameter as an assignment to an undeclared temporary, the temporaries excluding the parameters
· Raised: M1.2f, in prose
· Disposition: closed; the contained frontend resolves assignment destinations against declared parameters and temporaries, preserving kinds and authority metadata. The clean rebuilt compiler passes integer, capability, call-result and primitive-result reassignment controls and their compiling semantic twins; the old compiler reproduces the original refusals

**F-451** owed-act: every typed-backend frame saves and reloads `c30` and `c1`, so M1.7's capability round-trip trace reading holds of a program with no pointer and cannot show that a data pointer went through memory
· Raised: M1.2f, in prose
· Disposition: open, M1.7's acceptance predicate requiring a store and reload outside the frame's save slots

**F-452** method: the component evidence's Wasm side was compiled in the undeclared, unlocked legacy switch `certirocq-0.9.1` under OCaml 4.14.2 rather than the declared oracle switch, and the component report binds the module digest but not its producing environment
· Raised: M1.2f, in prose
· Disposition: closed by the producer-binding arm of the component contract; the fresh ordered-vector comparison binds the legacy switch's package export, compiler/prover/runtime identities, installed libraries and staged sources; since Q38g the declared switch's lock is tracked and imports into a fresh root, and the comparison names whether its switch is the declared one

**F-453** measurement: the simulator binary's digest is revision-bound, changing with the embedded `git describe` while `model/` is byte-identical
· Raised: M1.2f, in prose
· Disposition: standing, each figure citing the model-source identity beside the digest

**F-454** owed-act: the generated campaign produces no composition-bound construct, no indirect or sealed call, other primitive, handle or global
· Raised: M1.2f, in prose
· Disposition: closed for finite functional acceptance; the repaired compiler freshly replays the existing reviewed primitive, ordinary/sealed/spilled-call, handle, nested-boundary and global populations on the current source-identified model. Universal refinement and prior general proof receipts retain their separate scope

**F-455** measurement: the contained compiler accepts a narrowing plan whose request is moved 256 bytes below its actual local with identical assembly, so only the final-byte census places a request on its local, and it is not run over campaign images
· Raised: M1.2f, in prose
· Disposition: closed; the complete campaign receives final-image, runtime-placement and installed-root receipts. Their exact assumption audit and kernel check pass; a displaced request that passes static plan checks fails runtime_binding_0 against the actual local

**F-456** owed-act: whether a hand-written CompCert-C counterpart of a Gallina component satisfies the criterion's *lowered purecap* is unruled, the comparison reading one boolean, the image's own first failing check unobserved, and no gate rerunning it when `ipc_oracle.v` or its imports change
· Raised: M1.2f, in prose
· Disposition: closed; the component comparison contract admits the reference-only authored-C route. Fresh Wasm and purecap executions compare the complete source-owned ordered check vector and first failure, with semantic, coordinate, order and malformed-output refusals and complete producer/input binding. No extraction or source-refinement proof is claimed

**F-457** owed-act: the program driver's result binds only the top translation unit's SHA-256 and not the sources it includes
· Raised: M1.2f, in prose
· Disposition: closed, compiler-diff records the exact preprocessed unit's identity, compiles and interprets those bytes, and refuses missing or changed bindings before comparing run evidence

## M2 · Fast emulator

**F-143** upstream-defect: the fork derives the capability width from the target word size and has no arm for the frozen combination, a capability being twice a register on every target it carries
· Raised: M2.1, in prose
· Disposition: closed in the fork, the width stated by the target with the old inference kept as the default and the other base refused outright

**F-144** owed-act: the bounds-setting containment property holds over a domain that nothing states, the decoded top wrapping below its own base above it
· Raised: M2.1
· Disposition: closed, taken at R-15-007a, which now states the containment domain as a requested top at or below 2^36 and owes the format's property harness that edge

## M3 · Boot chain

**F-145** measurement: the type-level geometry knob cannot say vectorless, its constraint excluding the value that would mean it, and every ladder rung is gated on the knob alone
· Raised: M3.1
· Disposition: closed, the file declaring the type's floor and K-78 holding a vectorless composition below every rung; the cost is stated rather than absorbed

**F-146** owed-act: a seeded generator evades the deterministic-replay obligation rather than discharging it, a seed in a configuration file replacing nondeterminism with determinism
· Raised: M3.1
· Disposition: open; S6 owns the [record contract](../implementation/contracts/replay-record.md), its structural host reader, and the remaining producer/adapters and replay qualification. A seeded configuration still supplies no original draw record; real capture, sealing/authentication and CT-scoped Sail replay remain unimplemented.

**F-147** method: one validator arm was dead the moment it was written, the ceiling being the type's and refused at schema conformance before the validator runs
· Raised: M3.1
· Disposition: open, the same class one artifact over; the floor is the opposite case and no type expresses it
· Restates: F-115

**F-148** measurement: the watchdog carries no ratio to the spine, and that is a requirement rather than an omission
· Raised: M3.1
· Disposition: standing, a divisor beside the two bounds being exactly the asynchronous crossing the requirement refuses to model as fixed-latency

**F-149** measurement: the two fail-closed seams compose, a latched health-test failure leaving no challenge to answer so the watchdog bites
· Raised: M3.1
· Disposition: standing, asserted as a property rather than left to be discovered, the other reading being the degraded path the requirement refuses

**F-150** measurement: the corpus member's ground differs from M0.8c's, every configuration here having the four windows so a program reaches them from the outside
· Raised: M3.1
· Disposition: standing, M0.8c's disposition still governing what the management core itself sees

**F-151** measurement: the attested tree's device windows ride the address-map requirement rather than the attestation one, a device window being none of the five things the second enumerates
· Raised: M3.1
· Disposition: closed, and the memory sequencer's node was already in that position without saying so

**F-152** measurement: what the model stops at is the debug gate, the register putting the gate in Sail and the debugger nowhere
· Raised: M3.1
· Disposition: standing, and the same line is where the item stops for every firmware-side duty

**F-153** measurement: the watchdog's window bounds do have an owner, an admission artifact that emits them with the operating-point assignment and the interconnect schedule
· Raised: M3.1, in prose
· Disposition: standing, so their absence from the frozen parameter set is a correct sorting and not a gap

**F-154** owed-act: the start-up sample budget is owed to a source stochastic model this repository does not hold and no milestone on the plan authors
· Raised: M3.1, in prose
· Disposition: open, S5 being the act that authors it

**F-155** owed-act: no item owns the deterministic-replay nondeterminism record, so the obligation stands live and unscheduled
· Raised: M3.1, in prose
· Disposition: open, S6 being the act; stated from the register's side where F-146 states it from the model's
· Restates: F-146

**F-156** owed-act: two requirements cannot both be true of the Debug Module, one closing it permanently at the transition out of test and the other making entry an authenticated exchange in a later state
· Raised: M3.1, in prose
· Disposition: closed, taken at R-09-034, which carves the Debug Module out of the permanent test-exit closure and leaves it live in development and RMA alone

**F-188a** owed-act: where the entropy verdict is extended against the boot-target latch is unordered, one entry fixing the lifecycle extension first and another the verdict before any measured stage draws, with neither placing the latch the third measures *like every other input*
· Raised: M3.2
· Disposition: open, the two orders shown at the item to reach different digests, so the silence is observable rather than harmless

**F-188b** owed-act: whether the chain measures each stage before running it or places the payload up front is unfixed, one entry fixing only the pairwise precedence and another taking the front-loaded shape for a single stage and saying nothing about the rest
· Raised: M3.2
· Disposition: open, both shapes stated and shown to reach the same digest, so what is unfixed is what ran between the extensions rather than what was measured

**F-188c** owed-act: what a successful boot does to the boot-attempt count is unstated, the counting and the automatic revert being fixed and the entropy halt carved out as a fault class consuming no attempt, with no entry saying whether a success clears the count
· Raised: M3.2
· Disposition: open, the item modelling that entry's two failure classes and no success

**F-188d** owed-act: what the reference integrity manifest covers where it differs from the quote is unstated, the entry making it the dual *covering the same vector* and stopping there
· Raised: M3.2
· Disposition: open, the appraisal stated over whatever vector the quote covers and no manifest-side enumeration invented

**F-188e** owed-act: whether the attestation vector's *this set* names four terms or five is unfixed, the criterion saying *the quote's vector*, which is not the quote, and one neighbouring entry carrying the referent over without fixing it while another constrains the lifecycle state rather than the chain
· Raised: M3.2
· Disposition: closed, R-09-025a fixing the vector's chain term as the digest over the generation register and the device register with the set gaining no field, which is the wide reading the item took as a judgment and the register now states

**F-189** measurement: neither differential instrument reaches the root-of-trust firmware artifact, the whole mutation score being the assumption gate refusing to compile, because the QuickChick harness requires two unrelated proof artifacts and nothing stages this one
· Raised: M3.2, in prose
· Disposition: open, reported and not closed, falsifying that item's own pricing of its validation half as generated; the act owed is a tools one rather than a proof one, of the shape M4.3 performed for the kernel surface

**F-186a** owed-act: which codepoint names which permission set is unfixed, the lattice being enumerated at freeze time and no artifact here carrying the enumeration
· Raised: M3.3
· Disposition: open, so the decode is a field and every one of the item's exclusion obligations is stated of an arbitrary one

**F-186b** owed-act: a normative clause states the mechanism its own criterion demotes, grounding the invariant on monotonicity and an absence in the static capability distribution where the criterion discharges it at the permission encoding and keeps the distribution check as redundant confirmation alone
· Raised: M3.3
· Disposition: open, the asymmetry machine-checked at the item rather than argued: the composed distribution passes on a machine whose encoding assigns the combination, so the two checks are not one check stated twice

**F-186c** owed-act: what *running kernel state* comprises is unstated, no entry saying whether the partition contexts one requirement restores and the schedule table another swaps are inside the phrase or beside it
· Raised: M3.3
· Disposition: open, the item stating the capability distribution alone, which is the narrowest reading the entries fix

**F-186d** owed-act: what completes a core's root set is unstated, the bound being fixed and the totality only ever *some root per core*, with no artifact distinguishing an image's text extent from its data extent at a region
· Raised: M3.3
· Disposition: open, the bound stated and the totality stated at the weakest thing the entries carry

**F-186e** owed-act: an acceptance criterion audits a resident-code inventory no artifact enumerates, not the register, the prose, the proofs, the model or the corpus
· Raised: M3.3
· Disposition: open, one entry over the shape M4.2a met at the invocation list, and closing the way that one closed
· Restates: F-157

**F-186f** owed-act: a Tier-0 proof obligation has no owner, the no-ambient-state clause being put on the firmware as ordinary proof over its statically planned state and no artifact here being that proof
· Raised: M3.3
· Disposition: open, the item shipping the obligation stated and refuted, which is a statement and not a discharge

**F-187** method: an upstream's licence election is stated in this repository's own prose rather than read at the upstream's own file, which is the inference from lineage this page forbids and has already had to correct once
· Raised: M3.4, in prose
· Disposition: closed, the reading taken at the pin in M3.4a: the election is confirmed at the upstream's own `COPYRIGHT`, which is the file that states it, and the record now carries the file, the commit and the date beside the arm

**F-205a** owed-act: the acquisition route chosen to avoid a non-commercial term neither avoids it nor delivers the two developments it was chosen for, its package declaring a dependency on the compiler and its build and install targets reaching neither of the two directories
· Raised: M3.4a
· Disposition: open, reported and not closed, the call belonging to the milestone cell that took it

**F-205b** owed-act: no entry fixes the oracle pair for an authored hash, one entry naming the standard and the vector corpus for the *model's* unit and a milestone cell wanting two oracles of independent verification lineage with nothing choosing which two
· Raised: M3.4a
· Disposition: open, the pair pinned on this item's own stated ground and named as the item's choice rather than the register's

**F-205c** owed-act: an item title named one classical signature and the frozen suite carries none, the split being hash-based at every ROM-verified object and lattice above it with every parameter set at Category 5
· Raised: M3.4a
· Disposition: open, the title retaken to what the item delivers and the scheme the plan's sentence meant left undecided

**F-205d** owed-act: which AEAD a Gallina module owes is unfixed between two documents, one having both authored and the register freezing one cipher and naming the other the frozen-out alternative
· Raised: M3.4a
· Disposition: open, the residue item naming what the register freezes and reporting the disagreement rather than resolving it

**F-205e** owed-act: an acceptance criterion audits a crypto inventory no artifact carries, wanting three evidence entries per primitive where nothing enumerates the primitives at all
· Raised: M3.4a
· Disposition: open, one entry over the shape F-157 already carries and closing the way that one closes

**F-205f** owed-act: a mandate's acceptance has nothing to audit, every field-arithmetic implementation being required to trace to a derivation while no generator run exists and no emission is tracked, so pinning the generator is not the trace
· Raised: M3.4a
· Disposition: open, residue named to M3.4c, which is the item that would run the generator

**F-205g** owed-act: a firmware machine's hash-separation field is stated at the chain's scale as `extend_separates_on_the_chain`, the seven item codes extending to seven distinct digests at each of the seven chain digests, rather than as a total separation of every distinct pair that no hash function realizes; R-05-058c's assumption is computational and this is its finite decidable instance
· Raised: M3.4a
· Disposition: open, the finite instance discharged by conversion over a concrete extension while wiring the real hash and the register's word on the finite-versus-computational scoping stay owed to M3.4 and R-05-058c

**F-205h** owed-act: one of the five step mappings is not shown invertible, so the acceptance clause calling the permutation a permutation is stated and not closed, that step being a linear map on the column-parity space whose inverse is dense
· Raised: M3.4a
· Disposition: open, the other four discharged on arbitrary inputs and the composite left as an obligation the artifact states

**F-205i** method: no rule in the checker reads a Gallina source, so nothing holds the two transcriptions of one standard together, the pair being a discipline that each artifact's own gate executes rather than a mechanism
· Raised: M3.4a
· Disposition: standing, a rule reaching into the proofs directory needing a corpus-window change that leaves the host checker green and every sandbox baseline red

**F-205j** measurement: the Gallina vector harness reaches no artifact of this item either, so the whole mutation score is the prover's and the validation half is not the generated one the label prices
· Raised: M3.4a
· Disposition: open, the note pricing the half as authored statements rather than as generated inputs
· Restates: F-189

**F-205k** upstream-defect: the vector corpus states its terms in a README because it carries no licence file at any name, and the conditions are three rather than the two this plan counted, notice retention, a change notice, and explicit acknowledgement of the source
· Raised: M3.4a
· Disposition: standing, the terms recorded at the instrument and no row added to the fetched table, which wants a tracked licence file this component has none of

**F-205l** owed-act: an item shed four of its parent cell's deliverables into a new sibling at exit rather than at entry, so its recorded actual is not an outturn against the scope the estimate was taken over, and no clause anywhere says an actual may be incomparable to its estimate while the calibration re-fits every such pair whatever it means
· Raised: M3.4a
· Disposition: open, the datum named unusable for calibration at the item's own cell, a convention for an exit-time residue split being the plan's to state at the calibration paragraph and this being its first

**F-227a** owed-act: no entry fixes the symmetric key length the frozen cipher takes, the cipher entry naming the cipher and stopping and the parameter-set entry freezing three asymmetric or hash-based schemes at a category whose own definition is stated by reference to a symmetric key search
· Raised: M3.4d
· Disposition: open, the length left a parameter with all three of the standard's own key lengths carrying a published answer

**F-227b** owed-act: no entry fixes the authentication tag's length, the standard admitting five lengths generally and two more for named applications only where the entry that makes the tag the stored checksum fixes none
· Raised: M3.4d
· Disposition: open, the length left a parameter and both of the standard's lists written as what it admits rather than as what the platform takes

**F-227c** owed-act: no entry fixes the nonce length or which of the two initial-counter constructions is taken, the standard splitting them at a ninety-six-bit nonce where the two entries reaching the nonce fix that it is per-extent and random and not how long it is
· Raised: M3.4d
· Disposition: open, both arms authored and each carrying a published answer

**F-227d** owed-act: the standard bounds one key's invocations of the authenticated encryption function and no entry carries a bound of any kind, the linear nonce grade forcing freshness rather than a count
· Raised: M3.4d
· Disposition: open, the bound carried as a record field the artifact proves nothing computes from, which states the gap rather than filling it

**F-227e** owed-act: what a per-extent AEAD authenticates besides the extent is unstated, two entries saying where the nonce and the tag live and neither saying what the associated data is, where an extent sealed with none and one sealed with its own address open differently against a layer left free to move a block
· Raised: M3.4d
· Disposition: open, the associated data left a record field

**F-227f** owed-act: one entry names two tag constructions where another freezes one of them out, the per-extent AEAD entry writing *the Poly1305/GHASH tag* and the cipher entry naming ChaCha20/Poly1305 the frozen-out alternative
· Raised: M3.4d
· Disposition: open, only the frozen construction authored and the entry left to the review gate

**F-227g** owed-act: the constant-time entry's enumeration of control-flow-heavy primitives names a cipher the frozen suite does not carry, that cipher being the one the filesystem-cipher entry freezes out, so an artifact-level obligation is stated over a primitive no artifact will exist for
· Raised: M3.4d
· Disposition: open, reported and not closed, an entry being the review gate's to move

**F-227h** owed-act: no entry fixes the oracle pair for an authored AEAD, exactly as none fixes it for an authored hash, and the milestone cell wanting two oracles of independent verification lineage decides neither
· Raised: M3.4d
· Disposition: open, the answers recomputed by one independent implementation named in the artifact's own header and pinned nowhere
· Restates: F-205b

**F-227i** method: the differential pair this artifact claims is held by no rule, one file deriving the tables the curated model transcribes while each gate decides its own side, which is the shape the rule for the hash pair already closed one primitive over
· Raised: M3.4d
· Disposition: closed at K-107, which reads the forward S-box, the round constants and the inverse MixColumns coefficients out of this artifact and out of the curated model's `types_kext.sail` and compares them as integers, so a table edited on one side alone is a finding rather than two gates each staying green on its own copy

**F-227j** owed-act: one of the four step maps is not shown a bijection, so the composite claim that the cipher is one is stated by the artifact of itself and left open, that step being multiplication by a unit in a polynomial ring whose bijectivity needs a linearity argument the artifact does not make
· Raised: M3.4d
· Disposition: open, the other three discharged over arbitrary or exhaustive inputs and the algebraic unit with a spanning-set round trip standing in for the fourth

**F-227k** method: a published literal is recomputed by a second implementation before it is written down, or the check that quotes it is a check against the transcriber's memory rather than a known answer
· Raised: M3.4d
· Disposition: standing, taken here over both standards and recorded in the artifact's header with the instrument and the date

**F-227l** measurement: three seeded weakenings survived across two forty-mutant samples, each at a site nothing above it decided, a key-expansion guard only a key length the standard does not carry can part, a length list no computation visited, and a word rotation whose result the truncating exclusive-or that consumes it silently cuts back to four bytes
· Raised: M3.4d
· Disposition: closed, one statement added for each, the guard made a parameter with its raised alternative beside it, both length lists held to the standard's own shape and to its own count, the count being what the shape alone leaves free, and the rotation stated over four arbitrary bytes, each mutant then refused

**F-434** owed-act: RomVerifier.v's header carries no field for the version its floor comparison reads and requires the offset field at 0, so its fixed-layout predicate does not hold of the boot-handoff contract's layout
· Raised: M3.5, in prose
· Disposition: open, RomVerifier.v's gaps b and c at R-09-005

**F-435** owed-act: the model has no boot-core release door and no boot-target latch door, so the harness realizes release as starting the main-die run and supplies the latch as constant 0
· Raised: M3.5, in prose
· Disposition: open for Q33's release points (R-15-198a) and for the bring-up composition, which keeps the harness realization; M3.5b's boot-control window answers the rest for the chain composition, its latch door replacing the constant latch and the emulator ending a RoT run at its release door

**F-436** owed-act: no entry fixes the measurement extension function, the item encoding or the chain digest, RotFirmware.v taking them as machine fields and the contract selecting SHAKE256 forms for bring-up
· Raised: M3.5, in prose
· Disposition: open, a register act at R-09-025a or R-09-002

**F-437** owed-act: R-09-005 names the header's hash without its function or width and fixes neither the field set nor the security version's width and storage
· Raised: M3.5, in prose
· Disposition: open, a register act at R-09-005, the contract selecting SHAKE256 at 256 bits

**F-438** measurement: the golden emulator keeps no OTP or monotonic-counter state between runs, so the anti-rollback floor is established by advancing counter 0 in the same power-on
· Raised: M3.5, in prose
· Disposition: open, emulator or platform persistence with no owner assigned, every report stating the floor as probe-established

**F-439** owed-act: the ABI names `c11` as the measured boot descriptor or devicetree, and the bring-up handoff supplies the RoT's record only
· Raised: M3.5, in prose
· Disposition: open, the devicetree producer and the attestation join (the ABI's gap j)

**F-440** owed-act: the per-unit calibration (R-09-025a, R-15-126) and the enrolled root set (R-09-036a) are device-register inputs with no item code in RotFirmware.v's inventory
· Raised: M3.5, in prose
· Disposition: open, RotFirmware.v's item set

**F-441** owed-act: the ABI's section 7 has firmware leave ordinary interrupt delivery disabled, where `mie` is a constant and R-15-066a makes the one asynchronous trap unmaskable, so the state it can mean is that no boundary event is armed
· Raised: M3.5, in prose
· Disposition: open, the ABI's wording, the contract and fixture reading it as no boundary event armed

**F-442** owed-act: M4.4's consumer record of the initialization descriptor carries no magic or version and differs from the `c12` layout the boot-handoff contract fixes
· Raised: M3.5, in prose
· Disposition: open, M4.4's kernel reading the contract's layout

**F-443** method: that the release reads every header field other than the verified message once rests on code inspection, a floor read from the input rather than the copy surviving because no case of a single-threaded harness can race
· Raised: M3.5, in prose
· Disposition: standing, the race control holding the verified message and the surviving mutant named at the cell

**F-738** owed-act: the register does not say whether a recovery-generation boot under R-09-029's latch is charged by R-09-028's boot counting, so the chain composition charges none and leaves the A/B state as read
· Raised: M3.5b, in prose
· Disposition: open, a register act at R-09-028 or R-09-029

**F-739** owed-act: RotFirmware.v's `Outcome` has no success (its gap c) and no entry names the act that clears the attempt count after a successful boot, so the chain never clears it and a device that boots successfully `boot_bound` times reverts
· Raised: M3.5b, in prose
· Disposition: open, R-09-028's owner and RotFirmware.v's outcome enumeration

**F-740** measurement: the external slow clock's host period is a per-run-kind harness parameter, the positive path's window in host time is a function of it, and the stall and early-pet observations run runtime-only at a shorter period, so no run observes a bite after a complete ROM phase
· Raised: M3.5b, in prose
· Disposition: standing, every chain receipt recording the period and run kind

**F-741** owed-act: the kernel-stage root is carried inside the measured M-mode image by the contract's selection, where R-09-036a places the roots that admit a generation in the RoT's enrolled set; no enrolled set exists in the chain composition and the RoT measures none
· Raised: M3.5b, in prose
· Disposition: open, the enrolled-set mechanism's owner (R-09-036a), beside F-440's item code

**F-742** owed-act: `vos_signature.h` carries no boot callback for ML-DSA and cannot change while the staged manifest binds it, so the chain binds `vos_mldsa87_verify_internal` over the signed prefix from outside the bound trees
· Raised: M3.5b, in prose
· Disposition: open, M7.1f's next staging may place the binding beside `vos_boot_slh256s_verify`

**F-743** method: the item-6 binding check is a recomputation anyone holding the handoff record can perform, so it decides that the response answers this request and not that the RoT produced it
· Raised: M3.5b, in prose
· Disposition: standing, stated as what the boot-handoff contract's section 9.15 does not decide; the mailbox's authority is the composition's

**F-744** owed-act: the handoff record handed to the kernel holds the generation register after item 5, and the registers after item 6 reach the main die in the mailbox response alone, which the kernel stage does not read, so no consumer of the post-item-6 registers exists in the chain composition
· Raised: M3.5b, in prose
· Disposition: open, M4.4's and M7.1's kernel consumer

**F-745** measurement: the emulator exits on the pump that asserted the die reset, so a chain run cannot observe the die at its reset vector or the ROM reading the bitten latch; the reset-vector observation is watchdog_join.cpp's
· Raised: M3.5b, in prose
· Disposition: standing, the unit test retaining the observation

**F-758** method: the main-die HTIF word is the kernel data extent's first word inside the kernel region the M-mode stage places, measures and zeroes, the emulator answers it to aligned four- and eight-byte accesses alone, and the typed route refuses both a byte-pointer cast and a call to an unadmitted helper, so the body reaches the region by doublewords and a payload whose doubleword at `kernel.data` is nonzero issues an HTIF command at placement, before the digest comparison
· Raised: M3.5b, in prose
· Disposition: standing, the stage placing, measuring and zeroing by doublewords and a corrupted-payload case flipping a byte outside the HTIF word

**F-759** owed-act: section 9 fixed no stack for the M-mode stage's compiled body, whose frame sum of 19,136 bytes exceeds the compiler harness's 16 KiB
· Raised: M3.5b, in prose
· Disposition: closed, section 9.8 states the stack the entry assembly fixes at the top of the M-mode region, outside every stage-1 payload

**F-760** measurement: the emulator writes `--test-signature` only on an HTIF success or a release, so a main-die refusal's request, M-mode capture and zeroed kernel region are never exported
· Raised: M3.5b, in prose
· Disposition: standing, section 9.11 deciding a main-die refusal by its exit code alone

**F-761** method: a trap reaching the M-mode stage's own handler reports HTIF exit 256 plus `mcause`, which is neither a fixture check nor 64 plus a refusal code
· Raised: M3.5b, in prose
· Disposition: standing, section 9.11 treating that exit as no verdict

**F-762** measurement: one main-die run executes a full ML-DSA-87 verification, which a commit trace cannot practically hold, so the kernel entry's observation rests on the kernel stage's `SUCCESS`, a value no M-mode stage path writes
· Raised: M3.5b, in prose
· Disposition: standing, section 9.12 naming that observation

**F-746** measurement: the Sail typecheck and C++ emission twice stopped with a locationless "SMT solver returned no results" while other lanes loaded the guest, and the same sources then typechecked and emitted cleanly, including a run tracing every SMT query, so the failing query was not isolated
· Raised: M3.5b, in prose
· Disposition: open, the toolchain's owner; a recurrence is diagnosed as guest load before it is diagnosed in source

**F-747** method: the release door does not consult `watchdog_bitten`, and with no external slow clock the emulator never consumes a bite, so a clock-less RoT run that bit on the pet path and then wrote the release door would end on a RELEASE line; section 9.4's unreachability of a release on a bitten watchdog holds only for runs carrying the clock
· Raised: M3.5b, in prose
· Disposition: standing, section 9.10 giving every boot run the external clock and every receipt recording its period

**F-748** owed-act: the validator holds the four RoT peripherals declared together or not at all as R-09-001's one block and leaves the boot-control window outside that rule, and no entry or contract clause says whether the window, R-09-028's boot-attempt state, belongs to that block
· Raised: M3.5b, in prose
· Disposition: open, the register (R-09-001, R-09-028) or the boot-handoff contract's section 9.4

**F-749** owed-act: corpus/platform-rot.s checks the refusal of the four RoT windows from the C class and not the boot-control window's, so that refusal is held by test_rot.sail's properties and boot_control.cpp and by no corpus member's trap evidence
· Raised: M3.5b, in prose
· Disposition: open, the corpus owner; adding the check re-measures platform-rot's trace digest

**F-750** owed-act: section 9 verified stage 1 under the root the state's lifecycle accepts and gave the ROM and runtime the same roots, but named no place the runtime reads them while section 9.3 said it read nothing from the ROM but the state record
· Raised: M3.5b, in prose
· Disposition: closed, section 9.3 admits the runtime's read of the ROM's root table and section 9.1 names `chain_rot.py` as its placement's owner

**F-751** owed-act: section 9 named no HTIF word for the RoT runs, no placement for the ROM program or the runtime-only preamble, and no injected health word for `entropy-halt`
· Raised: M3.5b, in prose
· Disposition: closed, section 9.1 names `chain_rot.py`'s composition choices as their owner

**F-752** method: section 9.6 had the runtime read the A, B and recovery headers and the boot-control doors for selection, where RotFirmware.v's selection reads no header and the doors are first read when selection begins, after the reset table
· Raised: M3.5b, in prose
· Disposition: closed, sections 9.6 and 9.11 state the selected header read at verification and the doors read when selection begins

**F-753** method: section 9.10's early-pet runtime was said to pet without reading the tick door, where the mutant is a substitution of the C pet decision and the assembly still reads the door
· Raised: M3.5b, in prose
· Disposition: closed, section 9.10 says the decision does not consult the tick count it read

**F-754** measurement: a boot run spends about 1,468 s locally outside its two SLH-DSA verifications, in stage 0's digest, the two 256 KiB copies and zeroings and the squeezes, which sections 9.10 and 9.14 did not size
· Raised: M3.5b, in prose
· Disposition: standing, the campaign's per-run timeouts and the slow clock's window holding it

**F-755** method: section 9.12 had a refusal's last-read boot-control values equal the table's, where a ROM refusal reads no boot-control door
· Raised: M3.5b, in prose
· Disposition: closed, section 9.12 names the configuration variant as a ROM refusal's boot-control source

**F-756** method: section 9.5 bounds no `state.measure_count`, and the oracle reads a count beyond the log as a malformed record while the runtime and service read it as a full log; no case reaches it
· Raised: M3.5b, in prose
· Disposition: open, section 9.5 or 9.7 fixing the reading

**F-766** method: section 9.11 compares a refusal's capture head byte for byte without saying whether a refusal writes the digest, security version or payload length it computed before refusing, or whether a ROM refusal leaves the state record wholly zero or only its magic, so the campaign admits zero or the reached value for exactly those fields and requires the state record zero
· Raised: M3.5b, in prose
· Disposition: open, a section 9.11 clause fixing which head fields a refusal writes

**F-767** method: section 9.5 did not fix the data width of items 1 to 3, and the oracle adopted the bring-up release's one-byte extensions of the lifecycle index, the entropy verdict and the latch
· Raised: M3.5b, in prose
· Disposition: closed, section 9.9 fixes one byte each

**F-768** method: section 9.11 compares a service run's response and state but names no head field beyond its verdict and phase, so the campaign compares R2's verdict, phase and released words and leaves the rest of its head uncompared
· Raised: M3.5b, in prose
· Disposition: standing, each R2 row recording what it compared

**F-769** measurement: section 9.2 said the emulator writes the `--test-signature` capture on an HTIF success or a release and on nothing else, where it also writes it at the instruction limit
· Raised: M3.5b, in prose
· Disposition: closed, section 9.2 corrected and the detached-clock control decided by its lines and retired count

**F-770** method: section 9.11's watchdog predicates were not quantified and did not say whether a refused verification reaches its pet point
· Raised: M3.5b, in prose
· Disposition: closed, section 9.11 quantifies them for a release and for a runtime refusal

**F-771** measurement: the eleven shards of one hosted chain campaign built eleven distinct simulators from one model source map, where the boot signature runs agreed within each run
· Raised: M3.5b
· Disposition: standing, the join holding the model source map shared and each shard receipt binding its own simulator and build receipt
· Restates: F-720

**F-772** measurement: the hosted main-die ML-DSA-87 runs took up to 568 s, 95% of the 600 s per verification the chain contract's section 9.14 sizes, and the releasing boot runs up to 7,224 s, 60% of their timeout
· Raised: M3.5b
· Disposition: standing, every chain receipt recording each run's seconds and timeout

**F-773** measurement: the watchdog challenge read after arming is one value in every chain boot run that arms, the composition's entropy source being seeded, so the campaign shows it nonzero and not that it varies between boots
· Raised: M3.5b
· Disposition: standing, section 9.11 deciding the challenge by a nonzero predicate

**F-156a** owed-act: the data-plane disjunction has no arm selected, one entry admitting a deterministic clear or a confirmed discharge while another commits both planes atomically at the granule and a third insists the two are two boundaries
· Raised: M3.6a
· Disposition: closed, taken at R-15-247d: the disjunction resolves to one pass over both planes, so the transition carries one dwell and one read rather than two of each

**F-156b** owed-act: the completion indication's arity against the bank staggering is unstated, one read per transition, one per phase and one per bank being three budget terms and three degrees of partiality visibility
· Raised: M3.6a
· Disposition: closed, taken at R-15-247f: the read is per phase, per transition being refuted by DischargeSequence.v's own construction and per bank costing the bank count

**F-156c** owed-act: an acceptance clause is a necessary condition rather than its criterion, a bank nothing reached satisfying *no path admits a partially sanitized bank*
· Raised: M3.6a
· Disposition: closed, taken at R-15-247d, which states the clause and the completion read's domain as two obligations, each catching what the other cannot

**F-156d** owed-act: the reset hold has no scope, a die-wide hold and the one island kept live across standby with an admitted hard task on it not both holding as written
· Raised: M3.6a
· Disposition: closed, taken at R-15-247h: the reset hold is scoped to initiators that can address the domain, which is what leaves R-15-190's admitted hard task standing

**F-156e** owed-act: where the fail-stop latch lives is unstated, two entries latching on a negative reading and neither naming the power domain the latch sits in
· Raised: M3.6a
· Disposition: closed, taken at R-15-247f: the latch sits in the always-on root-of-trust domain, the discharge being taken on the path that collapses the rail

## M4 · Kernel

**F-157** owed-act: an acceptance criterion audits an artifact that does not exist, no artifact here carrying the invocation enumeration it calls enumerated and closed
· Raised: M4.2a
· Disposition: closed, taken at R-07-031b, which enumerates the invocation list and closes it at five with an amendment criterion, in the register the review gate audits

**F-158** owed-act: three entries state incompatible things about one act, two fixing synchronous endpoints and run-to-completion with no blocking call and a third naming a wait the register defines nowhere
· Raised: M4.2a
· Disposition: closed, taken at R-07-029a: synchronous means rendezvous or refusal, which is the only reading on which all three entries agree and the only one R-11-006 admits

**F-159** owed-act: whether the intra-slot rotation swaps the pending bits is unstated, and the silence is observable rather than harmless
· Raised: M4.2a
· Disposition: closed, taken at R-07-037c: the rotation swaps the pending component, those bits being delivery state rather than residue

**F-160** owed-act: a same-label group member begins its reaction on state the rotation does not clear, and no entry says what it may assume about it
· Raised: M4.2a
· Disposition: closed, taken at R-07-037d, which states the in-domain assumption R-07-037b's own ground for omitting the zeroize was already resting on

**F-161** owed-act: an invariance criterion enumerates the admission check's inputs more narrowly than the two entries that state the check
· Raised: M4.2a
· Disposition: closed, taken at R-11-023, whose criterion now names the four quantities the invariance is proved over, with the prose carrying the narrow reading repaired

**F-162** owed-act: the switch cost is fixed at three terms and names neither the total restore nor the pending swap among them, while two other entries put both inside the budget
· Raised: M4.2a
· Disposition: closed, taken at R-15-220a: the restore and the swap are a context term beside R-15-220's three platform terms, so no entry consuming the constant moves

**F-163** owed-act: the surviving object count is five in the prose and three or four in the register, and nothing enumerates the five
· Raised: M4.2a
· Disposition: closed, taken at R-07-027a, which resolves the count as a conflation of two kinds rather than by picking a number, and settles that no reply object survives

**F-164** owed-act: the rule registry has a gap in its numbering that nothing records and no rule can see, the id occurring nowhere else in the tree
· Raised: M4.2a
· Disposition: closed, held by a struck row in the rule registry recording that the id was never allocated and is not reused, written struck so K-00 holds the live rows alone

**F-192a** owed-act: the badge width of the message transfer shape is unfixed, one entry fixing the transfer and another the bit budget, with nothing joining them
· Raised: M4.2b
· Disposition: open, the transfer stated over an arbitrary width

**F-192b** owed-act: what a typed refusal's type enumerates is unfixed, the refusal being required and its cause set named nowhere
· Raised: M4.2b
· Disposition: open

**F-192c** owed-act: which of the closed five invocations may refuse is unfixed
· Raised: M4.2b
· Disposition: open

**F-192d** owed-act: the ABI numbers themselves are fixed nowhere, the surface check being stated over membership while the artifact also exhibits a second numbering over the same five that passes the same check
· Raised: M4.2b
· Disposition: open, the choice exhibited rather than argued

**F-192e** owed-act: what a re-offer costs and how many are admitted is unfixed
· Raised: M4.2b
· Disposition: open

**F-192f** owed-act: whether a notification word is per partition, per endpoint or per ring is unfixed
· Raised: M4.2b
· Disposition: open

**F-192g** owed-act: whether an endpoint's readiness is one bit or one per offering peer is unfixed
· Raised: M4.2b
· Disposition: open

**F-192i** owed-act: what carries the compositor's request for a focus rebinding, a rung selection or a suspension, and so whether the three trap, is unfixed, the entry closing the invocation surface naming the three as kernel-enacted at a frame boundary without saying what carries the request
· Raised: M4.2b
· Disposition: open, the trap surface left a parameter with the criterion the register does fix stated over it, two values admitted and three refused, and the one result that would otherwise turn on the gap proved of every admissible value

**F-192j** owed-act: which of create, derive and revoke each surviving object class has is unfixed, one entry stating the lifecycle only negatively of the two tables while two others delete the derivation invocation and carry no create in the closed five
· Raised: M4.2b
· Disposition: open, the artifact stating the distinction the entry does draw and exhibiting a second map that discharges both obligations while disagreeing at cells no obligation reads

**F-193** measurement: the Wasm oracle cannot report a defect in the artifact's own deciders that the proof gate would not report first, twelve one-token decider mutations being twelve stillborn, so what it uniquely tests is the compiled pipeline rather than the deciders
· Raised: M4.3, in prose
· Disposition: standing, a reading of what staging a statement artifact into that loop buys, the loop's value being kernel conversion against the erasure and Wasm backend on a real artifact rather than a regression net

**F-165** owed-act: the emulator runs one hart and every shipped configuration composes one, so the multikernel's defining property is first exercisable on the RTL track
· Raised: M4.4, in prose
· Disposition: closed, taken at M4.4: single-instance bring-up, the multikernel's defining property being first exercisable on the RTL track where a second implementation stands

**F-418** owed-act: KernelInstance.v's `ReservedEnteredOnce` counts visits by tenant extent against the reserved band alone, so a run following an admitted table whose reserved tenant also holds a discretionary slot fails the frame clause
· Raised: M4.4, in prose
· Disposition: open, admission refusing a reserved tenant elsewhere in the frame or the clause counting per slot (R-07-032, R-11-020)

**F-419** owed-act: CyclicExecutive.v admits slots in any list order while `SwitchesInTableOrder` reads list order, so an admitted table whose reserved band lies later in time fails the frame clause, and the kernel C refuses 13 of 35 generated tables for that alone
· Raised: M4.4, in prose
· Disposition: open, the register deciding whether the table's own sequence is list order or time order

**F-420** owed-act: PartitionContext.v's reading 4 gives every zeroized CSR one zero word, where the model's `vmclear` writes `vtype` to its reset value with `vill` set and reports that write, so `CsrBurstTotal` refuses a real run's `vtype` record
· Raised: M4.4, in prose
· Disposition: open, PartitionContext.v's reading taking the reset value (R-07-015, R-07-014c)

**F-421** owed-act: where a restore burst begins is undefined, and over a whole boundary window trap entry writes a general register and the dispatching `mret` writes `mstatus`, so `BurstWritesExactlyOnce` cannot hold there
· Raised: M4.4, in prose
· Disposition: open; the scalar emitter declares distinct setup, register-restore and dispatch extents and checks their actual traces, while the composed kernel and general CSR/vector restore remain open

**F-422** owed-act: every Zicsr access needs access-system-registers on PCC, which a partition lacks, so the CSRs a partition can name reduce to state its other instructions write implicitly
· Raised: M4.4, in prose
· Disposition: open, a sharpening of KernelInstance.v's gap b at R-15-001b

**F-423** owed-act: no emitter owns the partition switch's context-restore sequence, C placing no value into `x1` to `x31` and ordering no total restore with the CSR writes, `vmclear`, `fence.t`, the MEPCC install and the dispatching `mret`
· Raised: M4.4, in prose
· Disposition: open; tools/vos/kernel_restore.py owns ordered merged-register loads, MEPCC, fence.t and mret for the C-class subset with an empty nameable CSR roster, while general CSR/vector/pending restoration and the real kernel binding remain open

**F-424** measurement: the contained compiler in typed mode refuses a pointer result that is null on one path and an address on another, at the allocated-CFG check and again at a comparison with a live address
· Raised: M4.4, in prose
· Disposition: open, M1.2f's contained compiler, the kernel returning a single origin meanwhile

**F-425** measurement: the contained compiler refuses a `void *` slot holding a stack object's capability once it is converted back or compared, where the source-values contract admits an object pointer through `void *`
· Raised: M4.4, in prose
· Disposition: open, M1.2f's contained compiler, the target smoke using `long *` slots meanwhile

**F-426** owed-act: no register entry bounds the reserved band's size, the partitions per instance, the CSR roster's length or the shared-window count, and fixed literals refused the reference ladder's top rung
· Raised: M4.4, in prose
· Disposition: open, the four being build-time composition constants whose defaults cover R-11-021's top rung

**F-427** owed-act: KernelInstance.v's frame clause and the kernel C take a tenant as one partition with one text extent, where R-07-037b's same-label group and R-07-037g's elastic domain make a correct run fail `FrameIsTheTables`
· Raised: M4.4, in prose
· Disposition: open, stated with Q34a's elastic-domain contract, the C refusing a tenant carried by two partitions meanwhile

**F-428** owed-act: PartitionContext.v's `Rotation` leaves the zeroized class unconstrained and does not state R-07-037g's cross-application `vmclear`
· Raised: M4.4, in prose
· Disposition: closed, discharged by Q34b (`proofs/ElasticDispatch.v`: `ElasticStep`, `cross_app_step_executes_vmclear`, `static_elision_requires_vs_xs_off`, and `mutant_vmclear_elision_is_refuted`)

**F-429** owed-act: the host model's dispatch check takes KernelInstance.v gap a's barrier-sanitizes arm, which the register leaves open, and what a refused dispatch does is unspecified
· Raised: M4.4, in prose
· Disposition: open, owed at R-08-006 or R-07-015, the target build carrying no dispatch check

## M5 · Storage and objects

**F-194a** owed-act: the entry naming the storage layers states no property of a commit, being a layer roster and a prover-provenance criterion, so the multi-block atomicity obligation is owed at the entry whose acceptance clause says no partially updated region is ever committed
· Raised: M5.1
· Disposition: open, re-anchored at that entry, which commits a checkpoint as a single transaction and still names no mechanism

**F-194b** owed-act: no entry chooses a recovery discipline, one naming the log's lineage and stating no recovery rule and another stating the enumerate-and-select rule of the root copies rather than of the log
· Raised: M5.1
· Disposition: closed by R-10-002a and its paired specification: complete authenticated prefix redo, durable checkpoint before acknowledgement/reuse, acknowledged-work preservation under ordinary reset and affected-store refusal under corruption; concrete implementation and target crash evidence remain M5.3/M5.4

**F-194c** owed-act: no entry of the storage section states a block-reuse rule, the nearest being refcounted extent sharing which states no obligation over the allocator, with the allocator left trusted for availability and one free-space pool given to the subvolumes without saying who may take from it
· Raised: M5.1
· Disposition: open, the capability-revocation entry that does state such a rule reaching no disk block

**F-194d** owed-act: no entry fixes an atomic write unit for the persistent medium, one being fixed for the main-memory array and a per-page code for NAND, while a torn write is said to cost a copy without saying at what unit a write is atomic
· Raised: M5.1
· Disposition: open

**F-194e** owed-act: no entry says an L0 record is self-verifying, that being said of a root candidate alone, and a log that cannot tell a torn record from a whole one has no recovery point
· Raised: M5.1
· Disposition: open

**F-194f** owed-act: no entry names what ends a transaction, a checkpoint being committed as a single transaction with no mechanism named for the commit itself
· Raised: M5.1
· Disposition: open

**F-194g** owed-act: the word fanout occurs in no entry, and no entry fixes a node's minimum occupancy or whether an empty index is a legal tree
· Raised: M5.1
· Disposition: open

**F-194h** owed-act: every composition magnitude of the journal and the index is a field no entry fixes
· Raised: M5.1
· Disposition: open, the demo instantiating each with a witness value that carries no claim

**F-195a** owed-act: the entry representing typed keys does not close its list of kinds, naming four things the layer represents while a neighbouring entry adds a fifth candidate without saying whether it is a kind or a component of the four
· Raised: M5.2
· Disposition: open, the count made a field of the composition and a kind a finite index below it, on the precedent where an object inventory had to be closed in the register before authoring could proceed

**F-195b** owed-act: whether a stored extent's existence is observable to a reader holding no key for its domain is unstated
· Raised: M5.2
· Disposition: open

**F-195c** owed-act: whether an extent's plaintext length is observable is unstated and no entry bounds the leak, which is the residual a design of this kind ordinarily books explicitly
· Raised: M5.2
· Disposition: open, and the largest consequence of this item's nine

**F-195d** owed-act: whether the confidentiality-domain label of a stored extent is observable is unstated
· Raised: M5.2
· Disposition: open

**F-195e** owed-act: whether the rescan-required marker occupies a slot of the declared queue bound or stands beside it is unstated
· Raised: M5.2
· Disposition: open

**F-195f** owed-act: whether a recorded right may be persisted into a key is unstated, one entry forbidding a capability there and another admitting exactly one durable record that names rights and confers none
· Raised: M5.2
· Disposition: open

**F-195g** owed-act: the entry writing ordered deltas names no order over them
· Raised: M5.2
· Disposition: open

**F-195h** owed-act: what a freshness-protected region's version is, and what unit such a region is, are unstated, one entry computing a root over the version of every declared region without fixing the representation and another not fixing a region's extent in the keyspace
· Raised: M5.2
· Disposition: open, the epoch obligations stated over an arbitrary version pair and an arbitrary declaration

**F-195i** owed-act: every composition magnitude of the two upper layers is a field no entry fixes, the kind roster and the snapshot's declared cost among them
· Raised: M5.2
· Disposition: open

**F-196** method: a name a file declares beside one it imports shadows silently and no gate reads it, so a file claiming to restate no imported theorem can restate nine of them while every count stays correct
· Raised: M5.2, in prose
· Disposition: closed at the item by renaming all nine and instantiating the four genuinely inherited theorems by conversion, so the sharing a Require is taken for is checked rather than asserted; the hazard is one any second Require will carry

**F-458** owed-act: StorageBridge.v serializes the generation into one nonce byte, so generations separated by 256 collide at the same position and kind under one key
· Raised: M5.3d, in prose
· Disposition: open, with the bounded source repaired: admitted nonce fields have an injective AES-GCM bit encoding and the key-wide reservation function refuses generation exhaustion; durable once-only reservation, crash ordering and key replacement remain owed before device-trace acceptance

**F-459** owed-act: StorageBridge.v states layout_fits but neither serialization nor decoding enforces its layout, exact medium length and byte-value bounds
· Raised: M5.3d, in prose
· Disposition: closed at the bounded specification, the public writer and decoder enforce layout, field/octet and exact-medium bounds, with malformed sealer/opener outputs refused; executable serialization and target recovery remain M5.3d's joins

**F-460** owed-act: the bridge acknowledgement theorem compares recovered and supplied counts without authenticating the checkpoint generation, journal binding or acknowledged transaction identities and contents
· Raised: M5.3d, in prose
· Disposition: open, with the bounded source repaired: recovery binds the supplied checkpoint's generation, journal and layout and proves exact ordered acknowledged transaction identity/content preservation; the independent authenticated checkpoint producer and durable recovery join remain owed

**F-461** owed-act: the persistent block-image receipt records image identities and persistence events but omits the complete input-event trace and separate architectural two-run HTIF reopen evidence
· Raised: M5.3d, in prose
· Disposition: closed at the device boundary, schema-2 receipts sequence model inputs and the architectural C-durable and P-flush campaign checks separate writer/reopen processes, complete-medium equality, image-identity continuity and exact wrong-byte/fixture-reload refusals; executable authenticated storage and its crash predicate remain M5.3d's joins

**F-389** measurement: universal symbolic authentication made the recovered witness-history theorem vacuous despite inhabited records
· Raised: M5.5
· Disposition: closed, authentication is scoped to received evidence and both safety-theorem applications construct all their premises jointly

**F-390** measurement: the recovered certificate predicate diverged from Q22b on malformed padding, repeated signers and policy validity
· Raised: M5.5
· Disposition: closed, strict admission follows the qualified model and generated decisions agree

**F-391** measurement: terminal checkpoint compatibility left destination-policy uniqueness unstated
· Raised: M5.5
· Disposition: closed, full terminal-statement uniqueness is proved for witness runs and accepted terminal quorums, with a recovered-state refusal witness

## M6 · Userland spine

**F-216** upstream-defect: the interface-definition start-from states its terms through a one-line pointer to a second file and the forge reports its licence as `NOASSERTION`, so a reading taken at the forge carries no instrument at all and one taken at the announcement misses that the pointer defers to subdirectory licences
· Raised: M6.0b
· Disposition: standing, the deferral resolving at the tree's own licence-file inventory, which carries two files and no subdirectory carve-out

**F-216a** measurement: the wire-layer exemplar's own licence file is the two-clause BSD instrument and not the three-clause one the common characterization carries, there being no name-endorsement clause in it
· Raised: M6.0b
· Disposition: standing, taken twice on two independent renderings of the same file because the contradiction with the usual characterization is the inference from lineage the maturity rule forbids

**F-216b** owed-act: no register entry pins the typed IDL profile or names its version, where the language document one artifact over is pinned by name and its bump made a review-gate event, so an amendment to the profile's constructor set or its wire-format mapping is not a register edit and the gate never reads it
· Raised: M6.0b
· Disposition: open, the profile declaring its own version and amendment rule as a declared parameter instead; F-190a's shape met a second time, on a document nothing pins rather than on enumerations a pinned document holds

**F-216c** owed-act: the fork-and-frozen start-from is unnamed in the register, only the specification's prose and the prior-art document saying what the fork is a fork of, so naming it is a maturity claim with no register owner
· Raised: M6.0b
· Disposition: open, the profile naming it as a declared parameter over the register's silence

**F-216d** owed-act: fork-and-frozen has no freeze act for this profile, no entry saying when it freezes, what its delta is, or what a post-freeze change costs beyond the general amendment rule, where the instruction-set profile has a two-act freeze with a closed delta and an instrument per row
· Raised: M6.0b
· Disposition: open, the profile declaring its own version and the amendment rule it asks for

**F-216e** owed-act: no entry closes the type-constructor set, the restriction entry restricting without enumerating what constructors exist, so the profile's table is closed by that document and by nothing the gate audits
· Raised: M6.0b
· Disposition: open, the object-inventory closure at M4.2b being the precedent for the register act that would close it

**F-216f** owed-act: whether a floating-point type is admitted is unstated, and it bears on canonicity rather than on taste, NaN payloads and signed zero giving one value several encodings where the no-slack rule forbids a second admissible encoding
· Raised: M6.0b
· Disposition: open, the profile deleting the former as a declared parameter carrying both arms and what each forfeits

**F-216g** owed-act: the string former has no admitted encoding and no statement of what its bound counts, the restriction entry requiring an explicit bound and saying nothing about bytes against code points, which encoding is admitted, or whether an ill-formed sequence is a decode failure
· Raised: M6.0b
· Disposition: open, the profile fixing the encoding as a declared parameter, over-long sequences being exactly the one-admissible-form case

**F-216h** owed-act: which result type carries the relevance grade is unstated, the closed list of graded result kinds naming IDL call outcomes as one member while a per-operation closed refinement variant is admitted beside the common status set, and nothing saying whether a refinement is graded at its own definition or inherits
· Raised: M6.0b
· Disposition: open, the profile grading every result type at its own definition as a declared parameter

**F-216i** owed-act: the relevance grade has no stated wire consequence, its placement entry putting it at the definition and its content entry making it a typing property, so a mapping that encodes it and one that does not are both admissible
· Raised: M6.0b
· Disposition: open, the profile carrying no wire field for it, a grade on the wire being a field the no-slack rule would then have to admit no slack in

**F-216j** owed-act: the flow-label lattice has an owner and no enumeration, the build-time composition entries fixing the lattice with the composed topology and forbidding either sanctioned transfer from adding a label, while no entry states the lattice's membership, its order, or its join and the security policy model that would enumerate one is unauthored
· Raised: M6.0b
· Disposition: open, the profile declaring the place the labels sit and stating its obligations over an arbitrary lattice rather than inventing one

**F-216k** owed-act: whether the IDL's own wire format is a member of the wire-format inventory is unstated, translator content formats being placed in it and each descriptor there separately conferred, while the IDL mapping is a crown-jewel row of its own
· Raised: M6.0b
· Disposition: open, adding it being a crown-jewels and a register act

**F-216l** owed-act: whether the wire-format mapping is on an identity-bearing path, and so owes a canonicity theorem, is undecided, one entry putting the interface descriptor inside the content-addressed manifest and another's enumerated site list not naming a live IDL call
· Raised: M6.0b
· Disposition: open, the profile taking the stronger reading as a declared parameter and admitting no slack anywhere

**F-216m** owed-act: the receiver-validation declaration has no vocabulary, the entry requiring the IDL to declare which received values carry the index, length, offset or selector obligation and saying nothing about whether that is a per-field marker, a per-operation clause, or a type of its own
· Raised: M6.0b
· Disposition: open, the profile taking a per-field marker plus a per-operation claim for the empty case as a declared parameter

**F-216n** owed-act: the resource former has a control-plane reading and a data-plane reading and no entry says whether that is one constructor or two, one entry mapping resources to capabilities and two others admitting only session-table indices on the data plane
· Raised: M6.0b
· Disposition: open, the profile carrying one constructor with two declared readings, the reading a property of the field

**F-216o** owed-act: nothing bounds the size of a declaration, every bound in the register being a bound on a runtime value, so the number of operations, types, fields, or worlds a declaration carries is a composition magnitude with no owner
· Raised: M6.0b
· Disposition: open, stated as a field rather than a figure, which is the idiom the landed Gallina items already use

**F-216p** owed-act: the Coq interface subset has no stated boundary, one entry's criterion requiring a Tier-1 proof to be stated against the matching skeleton and another requiring conformance among four generated artifacts, with no entry saying what a skeleton contains
· Raised: M6.0b
· Disposition: open, the profile fixing six contents and no seventh and recording the decision in its declared-parameters table rather than presenting it as a reading

**F-216q** owed-act: two coverage cells read as though the interface profile existed, one at mode `proved` over the entries that fix the profile and its object references and one at `admission-rejected` over the restriction and the standing rules, and authoring the profile makes neither proved, no proof, checker or declaration following from a specification act
· Raised: M6.0b
· Disposition: open, reported against the matrix rather than repaired, no cell being owed by this item and a mode change being a register-first act

**F-216r** owed-act: the crown-jewel row the wire-format mapping is conferred on reads `not authored` and is ready to flip at the mapping's own section
· Raised: M6.0b
· Disposition: open, the flip being a crown-jewels edit whose reading is the release gate's rather than the lane's

**F-216s** owed-act: no entry gives an interface declaration an identity that moves when the declaration moves, the admission criterion deciding a proof against *the matching skeleton* and naming nothing a match is decided on, so a declaration edited in place leaves a proof stated against the superseded skeleton still matching
· Raised: M6.0b
· Disposition: open, the profile fixing a content address over the declaration's bytes as a declared parameter and deciding matching on it

**F-216t** owed-act: the wire mapping's encoding shape has no register owner at three places, the byte order of multi-byte scalars, the width ladder every length, count and discriminant is drawn from, and what a descriptor variant shorter than its declared slot leaves in it, the no-slack rule requiring one admissible form and deciding which at none of them
· Raised: M6.0b
· Disposition: open, each taken as a declared parameter with its ground and its refutation rather than inside a sentence of the mapping

**F-216u** method: an encoding table is not reachable from a mapping's obligations unless something states where each declared value rides, a mapping stated wholly over its descriptor leaving the aggregate and variable-length rows encoding nothing any obligation places while the table still reads as complete
· Raised: M6.0b
· Disposition: closed by the joining rule the profile now carries, an operation's declared values riding either as a descriptor member or as a delegated buffer payload

**F-216v** measurement: the rule holding the plan's findings against this register read count words only to twenty, where the tool's own figure convention spells them to ninety-nine, so a note declaring more than twenty matched no block and read as recording none
· Raised: M6.0b
· Disposition: closed, the table now built from that figure convention rather than kept beside it, so the reading stops where the convention stops

**F-216w** method: the convention for an identifier inserted between two others and the permanence of identifiers collide once an out-of-order block has landed, and permanence is the one that holds, so the repair belongs at the next insertion rather than at the landed one
· Raised: M6.0b
· Disposition: standing, the section carrying the order and the number carrying only the name, stated in place so a reader is not left looking for the missing run

**F-217** owed-act: the entry fixing a ring's composition-time constants names an index width and no entry says what it counts, so the mapping that must hold a capacity against it has no unit to read
· Raised: M6.4
· Disposition: open, the declaration counting bytes because every other width in the wire-format mapping is a byte width

**F-217a** owed-act: the ring-constant list is not the set a ring declaration must fix, this declaration fixing fourteen where that entry names six; four of the other eight are named by some other entry and by none as ring constants, the maximum simultaneously accepted requests and the completion capacity, the maximum segment count, and the slot budget the joint proof is taken against, and the remaining four are named by no entry at all, a segment's maximum size, the index span, the completion slot's size, and its declared fill
· Raised: M6.4
· Disposition: open, the declaration fixing all fourteen and the register naming six

**F-217b** owed-act: nothing joins the six-state request lifecycle to the cancellation entry's deterministic answers, that entry deciding by where a target stands against its declared points and never saying which states are live to cancel
· Raised: M6.4
· Disposition: open, the mapping of the four situations onto the six states taken in the profile rather than read from the register

**F-217c** owed-act: no entry says which members of the closed common status set are refusals, where the descriptor entry's criterion has a malformed descriptor produce one of *the defined refusal completions* that set names and the set is stated as one vocabulary with no subset marked
· Raised: M6.4
· Disposition: open, a checker reading a refusal having nothing enumerated to read

**F-217d** owed-act: the per-variant accounting entry names the five quantities its joint bound is over and no relation among them, so the admission arithmetic a generated artifact decides is the profile's and the register audits none of it
· Raised: M6.4
· Disposition: open, the artifact stating each obligation as an equality against a declared margin so that a weakening moves a figure rather than consuming slack

**F-217e** measurement: the guest lane refused every launch with `Wsl/Service/E_UNEXPECTED` for the length of one item, recovering only in brief windows, so a seeded population that fits one command had to be taken as a sample across the failure
· Raised: M6.4
· Disposition: standing, the failure being the machine's rather than the tree's and the proof gate's figures taken before it on the bytes the generator's own check holds the artifact to

**F-217f** measurement: a campaign of inequalities over a table of composition constants does not constrain it, an incremented constant that still satisfies its bound being absorbed as slack; a composition that declares its margin so that every bound becomes an equality is what turns each into a figure a weakening moves
· Raised: M6.4
· Disposition: standing, taken from a first sample that survived fifteen of twenty-four and a later one that survives four of thirty-two over the artifact as it now stands, the remaining survivors being the flow-label gap, the receiver-validation gap, the unbounded count of a cancellable operation's declared cancellation points, and a derived count a checker rule reaches where a prover cannot

**F-218** measurement: a generated artifact shipped a width rung its own profile's declared-parameter table says that profile does not have, under a comment attributing the ladder to the requirement whose ceiling forbids it, and that requirement fixes no width for the kind of field the rung was reached for at all
· Raised: M6.4
· Disposition: closed, the flag set's width moved to the declaration the wire-format row already calls its owner, the second ladder deleted, and the artifact left with the one ladder the requirement states

**F-218a** method: a figure computed as the difference of two ordinal positions in a list is true of the order it was written against and stays true of every reordering of that order, so a docstring claiming it reads the order is unfalsifiable by construction and the reach a requirement claims for it is narrower than stated
· Raised: M6.4
· Disposition: closed, the two ends read by name out of the two entry sentences that name them and the distance measured between those, so a state inserted between them moves the artifact

**F-218b** owed-act: nothing holds the emitter's own statement of the wire encoding against the section that states it, the rule over the generated artifact holding it against the emitter and the declaration rather than against the mapping, so a row edited in the profile moves neither and the drift is silent in both directions
· Raised: M6.4
· Disposition: closed at I15, which supplied the binding as a rule of the tools: the ladder is recomputed from the entry's own rungs and the two encoded sizes are held against the rows that place their members, with the rows it does not reach named in the profile's holders section rather than left to be discovered

**F-218c** measurement: an exit line quoted a seeded population measured against a working copy that is not the artifact that landed, and no rule reads a population figure, so the sample fraction it reports was wrong by a fifth with every gate green
· Raised: M6.4
· Disposition: closed, re-measured against the tracked artifact at the repair and the fraction restated with it

**F-218d** method: a rule claiming to be fail-closed in three places was fail-closed in two, its third arm catching only the generator's own refusal, so an owner shaped in a way no guard names ended the whole checker run instead of reddening one rule
· Raised: M6.4
· Disposition: closed, every key the emitter reads named where the reading is refused and the rule catching what no guard reaches beside the refusal it already caught

**F-218e** owed-act: where an operation's declared values that the descriptor entry's enumeration does not admit ride is undecided, that entry enumerating what a descriptor carries and saying nothing about a value outside the enumeration or about how a delegated buffer's payload is encoded
· Raised: M6.4
· Disposition: open, the enumeration read as a placement rather than as a deletion and the reading collected as a declared parameter, the deletion reading refusing most operations outright

**F-218f** owed-act: two entries disagree about whether a descriptor carries a session generation, one enumerating exactly six members with no generation among them and the other binding every descriptor to a generation and refusing every old-generation one, which a server cannot decide without reading the descriptor's own
· Raised: M6.4
· Disposition: open, the generated record carrying the field where the enumeration entry has no row for it and the encoded size not spending it, so the field is inert until one of the two entries moves

**F-186g** owed-act: the extent of the authority a restart re-grants is stated three ways and they are not one statement, one entry fixing it at exactly the manifest's edges, another re-deriving at the manifest and the current revocation epoch, a third making user retraction a trigger beside restart, and a fourth carrying no epoch at all
· Raised: M6.1a
· Disposition: open, the difference observable on a retired edge and machine-checked at the item: the construction that faithfully rebuilds the manifest mints nothing and resurrects what a revocation retired

**F-186h** owed-act: a supervised unit has no lifecycle, the monotone lifecycle one entry states being a pool member's and the status set another states being a request's, so nothing gives a declarative unit states
· Raised: M6.1a
· Disposition: open, the item inventing none and stating its obligations over an arbitrary reaction instead

**F-186i** owed-act: what *no residue crosses the restart* quantifies over is unclear, the clause being attributed whole to a memory-allocation property that decides nothing about a grant slot while the authority half belongs to two other entries
· Raised: M6.1a
· Disposition: open, one mechanism credited with both halves

**F-186j** owed-act: the minimal recovery state is named and never stated, no entry saying what it holds or which roster it brings up, where one entry names it, a second makes boot counting a root-of-trust duty and a third sequences the ROM
· Raised: M6.1a
· Disposition: open

**F-186k** owed-act: the backoff index's scope is three different counters, one entry declaring a backoff per detector and action pair, another stating restart-with-backoff of the tree, and a third making a complete supervised subtree one victim
· Raised: M6.1a
· Disposition: open, per unit, per subtree and per window not being the same count

**F-186l** owed-act: two ladders carry one name, a default order over nine actions and a per-class permitted ordered ladder being different lists with no entry saying which one a class ladder is
· Raised: M6.1a
· Disposition: open

**F-186m** owed-act: a hysteresis band may be zero-width, both thresholds being required to be declared and nothing being said about the width between them, so a pair whose clear threshold equals its assertion threshold re-asserts the moment it clears
· Raised: M6.1a
· Disposition: open, the item taking the weaker reading because that is what the words carry; the oscillation admitted is the one the same entry's criterion is about

**F-472** owed-act: the accepted typed purecap route refuses every Clight `switch`, and Vélus prints each Obc conditional as one, so no Vélus node with a conditional reaches the target through the normalized exchange
· Raised: M6.1b-iii
· Disposition: closed for the tested exchange at M6.1b-iv, whose declared rewrite lowers the five printed `switch` shapes and passes the target legs; the contained compiler's `switch` typing is unchanged, and a shape no declared rewrite carries is priced as a separate compiler-side cell

**F-473** owed-act: the control driver's single straight-line `main` overflows `compiler-diff program`'s 32,768-byte text window, and the unchanged probe has the same form, unmeasured behind F-472
· Raised: M6.1b-iii
· Disposition: closed at M6.1b-iv, whose split drivers fit the window at 8,956 and 16,040 bytes of text and whose result records the split

**F-474** measurement: on the switch-free control program the alignment erasure suffices for the accepted typed frontend, and the normalized node's diagnostics carry no alignment error
· Raised: M6.1b-iii
· Disposition: standing, the exchange result recording both

**F-475** measurement: Vélus could not check semantic existence for the control program, while the start/restart node compiles without that warning
· Raised: M6.1b-iii
· Disposition: standing, the exchange result recording it for M6.1b-ii's theorem-coverage record under F-467

**F-476** measurement: under `-nomain`, Vélus's Clight generation ignores `-lib`, so no printed byte distinguishes `-nomain -lib` output and the normalizer decides acceptance from the main-node markers it refuses
· Raised: M6.1b-iii
· Disposition: standing, a reading of the pinned source that the exchange result binds by hash, stated in the normalizer and the route README

**F-724** measurement: the checkout's profile no longer has the bytes M6.1b-iii recorded, so the switch trial's simulator ran under the recorded bytes, which parse to the same value as the current file
· Raised: M6.1b-iv
· Disposition: standing, the switch result recording the substitution

**F-725** owed-act: THIRD-PARTY.md's Vélus and CompCert records list Sections 2, 3, 4 and 7 of each selected licence and omit Section 6's publication credit
· Raised: M6.1b-iv
· Disposition: open, the licence record states Section 6's condition

**F-726** measurement: the switch rewrite's declared shapes are a subset of what Vélus's translation site could print, refusing a switch with no case and an empty case body outside the `else-only` position
· Raised: M6.1b-iv
· Disposition: standing, M6.1b-ii's complete producer declaring or refusing any further shape it meets

**F-727** measurement: Vélus's Obc switch normalization, two-way default insertion and fusion decide which `switch` shapes reach the Clight printer
· Raised: M6.1b-iv
· Disposition: standing, measured on the switch control program

**F-728** measurement: Vélus emits no semantic-existence warning for the switch control program, unlike F-475's control program
· Raised: M6.1b-iv
· Disposition: standing

**F-729** measurement: Vélus ran on the switch trial's authoring drafts before provisioning, after a recorded licence read, while the accepted compiler and simulator first ran after provisioning
· Raised: M6.1b-iv
· Disposition: standing, the switch result recording both licence reads

**F-730** measurement: each switch control driver resets the node at its start, so the control program's state is exercised only over runs of 24 instants
· Raised: M6.1b-iv
· Disposition: standing

**F-731** measurement: the switch rewrite's soundness is an argument resting on side-effect-free Clight expressions and the site's fall-through-free layout, and the rewritten text stays outside every theorem
· Raised: M6.1b-iv
· Disposition: standing, under F-467

**F-166** owed-act: whether a statically composed image re-admits on device or measured boot covers it is unruled, and the split of the admission-checker milestone rests on it
· Raised: M6.2, in prose
· Disposition: closed, taken at M6.2: measured boot covers a statically composed image, on R-13-001c's own statement of the composer and of the device's act

**F-190a** owed-act: two enumerations the admission path depends on, the judgment forms and the checker phases, are closed in a pinned language document and nowhere in the register, so an eighth form or a seventh phase is not a register edit and the review gate never reads it
· Raised: M6.2a
· Disposition: open, the counts taken from the pinned document and cited there rather than restated as the register's

**F-190b** owed-act: the two lowest tiers state their evidence in a vocabulary the type-level obligation rows do not carry, functional refinement, non-interference, handler termination and information-flow theorems being placed outside every type system by the entry that names them
· Raised: M6.2a
· Disposition: open, the type-checker given the memory and ABI half one entry hands it and no more, and the per-tier required sets past Tier 2's left as fields

**F-190c** owed-act: no entry pairs a judgment form with the obligation facet it discharges, one block fixing the forms and another fixing the obligations with nothing joining them
· Raised: M6.2a
· Disposition: open, so the checker requires a form to be recognised and requires nothing about which one it is, and that freeness is machine-checked rather than assumed

**F-190d** owed-act: a tier-local admission check sits outside every enumeration, the Tier-2 certificate carrying a manifest-consistency check its own entry calls not one of the eleven
· Raised: M6.2a
· Disposition: open, a required check no list carries

**F-190e** owed-act: no entry says whether a roster may name one identifier twice, content addressing and deduplication both suggesting an identifier is a key and neither making a roster with two packages at one identifier malformed
· Raised: M6.2a
· Disposition: open

**F-190f** owed-act: which side of the admissible-versus-current line the composition-time act stands on is undecided, one entry making proofs generation-scoped and another separating the two without saying which versions composition compares against, with the pinned document adding a decoder version to a verdict's key that no entry names
· Raised: M6.2a
· Disposition: open, all four declared versions carried and compared componentwise so the choice is a reading rather than a mechanism

**F-190g** owed-act: two facet partitions of one obligation-row set are in force, the register's move table and the pinned document splitting it to different widths, and neither says which partition a derivation's discharge records name
· Raised: M6.2a
· Disposition: open, the three extra splits measured to take their rows' moves so no verdict turns on the choice, which is what makes the ambiguity survivable rather than absent

**F-190h** owed-act: no entry assigns a component to a tier, the three tiers being defined and every roster choosing its own
· Raised: M6.2a
· Disposition: open, so a composed generation's tier assignment is a composition magnitude rather than a reading

**F-191** measurement: a field no admission rule reads is a field a weakening moves in silence, which is the hazard the no-privileged-producer clause creates and which forty-six of one item's fifty-five seeded survivors were
· Raised: M6.2a, in prose
· Disposition: closed at the item by pinning every witness's pedigree and identity figures in a ledger rather than by narrowing the population; the hazard is the shape any artifact carrying unread fields will meet

**F-219a** owed-act: no entry closes a media template's stage set, the entry that names templates and pools naming no stage and the only list of four sitting in a parenthetical of the prose, which is not an enumeration the review gate audits
· Raised: M6.3a
· Disposition: open, the stage count and the stage kinds left as fields the composition instantiates

**F-219b** owed-act: no entry says whether a graph may carry two edges matching one intent, deterministic typed routing holding of a selector over an ambiguous graph and of one over an unambiguous graph alike
· Raised: M6.3a
· Disposition: open, both disciplines exhibited and each proved to keep every obligation the other keeps, with the difference machine-checked on a graph carrying two edges that match one intent

**F-219c** owed-act: no entry enumerates the intent variants the entry calling an intent a closed variant leaves closed, that entry excluding an executable name or command string and closing no variant set anywhere
· Raised: M6.3a
· Disposition: open, the intent count left a field and an intent a finite index below it

**F-219d** owed-act: whether the handler graph may carry a node for the shared service compartment is unstated, that compartment being one the duplication pass emits into the composed image and no package the composer's roster names, with no entry saying whether an edge may name it as an endpoint
· Raised: M6.3a
· Disposition: open, the closure obligation refusing one because the entry that fixes the graph gives the composer no node set but the installed packages whose descriptors it compiled, where the prose at that entry's anchor gives the wider set that would admit it

**F-219e** measurement: whether the hand-transcribed parser exception reaches a graph node's content format is decided rather than open, the entry that puts every format a translator or media node parses under the verified-parser discipline carrying no exception clause and the entry that permits one naming a single cellular grammar that is none of the five families the graph admits
· Raised: M6.3a
· Disposition: standing, nothing owed and the obligation stated unconditionally at the admissibility conjunct, with the same entry's five named families closed as an enumeration and no class of them exempt; the lesson beside it is that a gap is a gap only once every entry that could decide it has been read

**F-219f** owed-act: at what granularity the handler graph is re-signed is unstated, one entry rebuilding and re-signing it with the generation and calling it a configuration object carried by the generation root without fixing whether that is one signature or a second one over the graph
· Raised: M6.3a
· Disposition: open, the difference observable on the retained generation roots when a prior one is pinned, and the graph's identity left a field

**F-219g** owed-act: whether binding a composition-time template consumes a schedule slot the composition reserved is unstated, the four quantities being admitted under the scheduling section before a node may be bound while the two standing reservations name neither a node pool nor a template
· Raised: M6.3a
· Disposition: open, the four-quantity obligation stated without deciding it

**F-219h** owed-act: whether an edge's declared resource limit is compared against the caller's requested bound at selection or at binding is unstated, one entry declaring the transformation's limits and the prose making routing a selection under the caller's bound with neither putting the comparison on a side
· Raised: M6.3a
· Disposition: open, the item comparing at selection and recording that as a reading

**F-219i** owed-act: whether a typed signed configuration object carries one of the three assurance tiers is unstated, every admitted artifact carrying exactly one tier and its required evidence while a configuration object is data rather than code
· Raised: M6.3a
· Disposition: open, the item assigning none; adjacent to F-190h and not a second sighting of it, that one being which tier a component carries where this is whether a non-code artifact carries one at all

**F-219j** owed-act: every composition magnitude of the composer's emitted object is a field no entry fixes, the roster and each package's declared edges, script, manifest width, origin, admission time, admitted quantities and label among them, and so are the type, intent and world counts, the wire-format inventory, both pool capacities, the ring depth ceiling, the template's stages and end types, the declared inter-level channels, the ambiguity discipline and the graph's identity
· Raised: M6.3a
· Disposition: open, the demo instantiating each with a witness value that carries no composition claim and the pedigree ledger pinning every one; the same shape as F-195i at the two upper layers and not a second sighting of it, that one being over a keyspace and a snapshot where this is over a graph, a template and two pools

**F-219k** method: a witness built by a field setter carries one figure where a witness written out carries ten, and a seeded Gallina population is counted in figures, so the ledger a prior item's survivors require and the population that ledger creates are the same figures
· Raised: M6.3a
· Disposition: standing, the item's note carrying the arithmetic and the population figure it is derived from

**F-219l** method: a refuting construction's own comparisons need a witness on their boundary as much as the specification's do, and it is the specification's that get one by habit, so a refuter is refuted at a value far from its own cut and a weakening that moves that cut answers the same everywhere the artifact looks
· Raised: M6.3a, in prose
· Disposition: closed at the item by adding the request whose bound sits exactly on the edge the refuter reaches, the survivor that exposed it being one of the relational and connective operators' and real

**F-219m** method: a scope a completion cell cites no id for is derived, and the derivation is the one sentence a reviewer can check, so it separates the ids the entries it starts from actually spell out, the entries that cite one of those back by name, and the ones a judgment reaches by a noun an entry uses and does not define
· Raised: M6.3a
· Disposition: standing, the artifact's header stating the three steps apart and naming which is a reading and which a judgment

**F-219n** method: an entry's sentence is read for the clause it leads with as well as for the prohibitions after its colon, a grading or qualifying clause being an obligation the list after the colon does not repeat and a count taken off that list alone therefore being short by one
· Raised: M6.3a
· Disposition: open, the qualifying clause of the pool-verdict entry deferred by name to the artifacts its own acceptance clause puts it in rather than stated at the composer

**F-219o** method: an alternative construction refutes one obligation only once every obligation it does not break is stated of it, and a comment saying it keeps them is not the statement, a refuter shown only to be well formed leaving the reader unable to tell which of several defects the refutation isolated
· Raised: M6.3a
· Disposition: closed at the item by stating each composer refuter's other two obligations as theorems over an arbitrary machine, which is the discipline every other refuting family in the artifact already met

**F-219p** method: a seeded-population figure is read by no checker rule and is stated twice in a completion note, at its findings block and at its exit evidence, so a figure taken before the last statement landed survives an edit with every gate green and the two halves of one note disagreeing
· Raised: M6.3a
· Disposition: open, held only by re-measuring at the gate rather than carrying a figure forward, which the exit-evidence convention states and no `Landed:` line enforces

**F-167** owed-act: the typed interface profile the ring contract is stated in is carried by no path in the tree and authored by no milestone here
· Raised: M6.4, in prose
· Disposition: closed, taken at M6.0b, which gives the typed IDL profile an item of its own rather than leaving M6.4 to author the type layer it is stated over

**F-230a** owed-act: no entry says which agent resets the notification word or at which point, the word being required to be a binary armed state with a *defined* reset and neither the register nor the profile defining one, and the entry that bounds notifications per activation not saying whether its scope is the activation or the arming
· Raised: M6.5a
· Disposition: open, both arms exhibited and both shown to exclude the lost wakeup, with the arm the item takes decided by the declared maximum-notifications figure rather than by the entry: a reset at the drain sends two signals for one arming where a reset at the signal coalesces them to one

**F-230b** owed-act: the bounded-segment discipline is stated of zero-copy DMA throughout and reaches a service that copies only through the per-variant record every operation must carry, so what obliges a copying service to bound its segments is a record field rather than an obligation of an entry
· Raised: M6.5a
· Disposition: open, the bound stated over that field and none of the entry's capability, extent-revalidation or quiescence clauses claimed, those being the DMA service's

**F-230c** owed-act: a copy-based service has no device contract to import a device-service bound from, where the per-variant accounting entry requires exactly that import, so the largest term of a copying service's per-operation WCET has no named owner
· Raised: M6.5a
· Disposition: open, the service reproducing the declaration's own figure and claiming nothing about where it came from

**F-230d** owed-act: which of the six lifecycle states make a request identifier live is unstated, one entry requiring the identifier unique among the session's *live* requests and another rejecting reuse of a live one with nothing marking the subset
· Raised: M6.5a
· Disposition: open, Submitted and Accepted forced and Free and Reclaimed excluded on pain of no identifier ever being reusable, with Writing and Terminal left to the declaration, both arms admitted and the difference machine-checked on an identifier held by a slot being written

**F-230e** owed-act: whether the accounted latency of the declared progress bound includes the queueing delay of the requests ahead of a submission is undecided, the joint-bound entry naming five quantities and no relation among them
· Raised: M6.5a
· Disposition: open, the accounting left a declared field, both arms admitted on their own terms and the difference machine-checked at every operation as exactly the queueing term

**F-230f** owed-act: the polling cadence is one of the five terms the joint bound is over and is declared nowhere, being absent from the constants the ring-constant entry enumerates and from the fourteen the ring declaration fixes, so the term the arithmetic turns on has no owner
· Raised: M6.5a
· Disposition: open, carried as a service field and read by the admission conjunct that holds the declared latency to the declared accounting

**F-230g** owed-act: how the four payload-slot ownership phases refine into the six request-lifecycle states is unstated, the lifecycle entry's criterion saying the lifecycle refines those transitions without weakening them and giving no map, and four and six not pairing by counting
· Raised: M6.5a
· Disposition: open, both carried and neither stated as a function of the other

**F-230h** owed-act: the producer is required to signal *only when the consumer may sleep* and whether the consumer may sleep is the consumer's own recheck, while the only cell the header gives the producer is the notification word, so either the armed word is that predicate or the clause names something no header cell carries
· Raised: M6.5a
· Disposition: open, the armed word read as the predicate and the reading stated at the header rather than left for a reader to find

**F-230i** owed-act: what a copy-based service copies into has no owner, the copy-once requirement having a parser write its fixed destination buffer whole and no entry giving a server a staging buffer, a size for it, or a lifetime
· Raised: M6.5a
· Disposition: open, the staging buffer left a field with the obligation that it holds the declared payload and its own declared headroom

**F-230j** owed-act: no entry excludes a server re-reading a delegated buffer after validating it, the descriptor entry putting the validation before eligibility and saying nothing about a second read while the *never reinterpreted after* clause is stated of the DMA extent alone
· Raised: M6.5a
· Disposition: open, the defect refuted by construction rather than cited as an absence: the revalidating copier is shown to leave its validated extent, read the source twice and vary with the second image, while still refusing an overlong length

**F-230k** owed-act: every composition magnitude of a copy-based service is a field no entry fixes, the accepted ceiling and its two slacks, the batch and its slack, and per operation the segments, the staging buffer, the cleanup cost, the released-reference count, the three reproduced costs, the accounted latency, the progress slack and the progress bound, and with them the live state set, the reset owner, the counter flag, the cadence, the accounting arm, the charging rule and the identity
· Raised: M6.5a
· Disposition: open, each instantiated by a demo declaration carrying no composition claim and every one pinned in the artifact's ledger

**F-230l** method: a strict comparison between two positions in a list is weakened to a non-strict one with nothing to notice, because the two agree everywhere except where both operands are absent and a generated family of weakenings never reaches that case, so an ordering conjunct needs a witness whose two acts are both missing and not only one that reorders them
· Raised: M6.5a
· Disposition: closed at the item by adding three chains outside the generated family, one per strict ordering conjunct, each carrying a broken count that moves when the comparison does; the seeded population found the same shape twice, once per act chain, and neither reordering family reaches it

**F-230m** method: an obligation stated as arithmetic over a contract's ranks licenses every construction that arithmetic admits rather than the ones the contract's own relation names, a step read as one rank more or two ranks more admitting a skip at every state where the relation answers at one, and the two readings agreeing everywhere a construction does not sit on the difference
· Raised: M6.5a
· Disposition: closed at the item by reading the contract's two relations directly, keeping the superseded arithmetic beside them as a construction, and adding the advancer that separates them, refuted at that conjunct alone and shown to keep the other two

**F-230n** method: a header's roster of the refutations a statement artifact carries is prose no gate reads, so it drifts from the file under it, this one naming three constructions the file did not carry and omitting three it did
· Raised: M6.5a
· Disposition: closed at the item by checking the roster against the file name by name and by giving the one obligation whose named refuter did not exist a refuting construction and a keeper

## M7 · Full emulated system

**F-394** owed-act: the boot verifier's executable SLH-DSA and ML-DSA have no priced producer, M3.5 consuming them as a join and no cell realizing them
· Raised: M7.1, in prose
· Disposition: closed at the item by pricing M7.1f for the ROM stage's SLH-DSA over SHAKE256 and the upper stages' ML-DSA verification

**F-395** owed-act: M5.3d's cell owns storage's crypto without saying it lands as the separate crypto-core compartment R-10-022 requires, which the boot roster ranks before storage
· Raised: M7.1, in prose
· Disposition: closed for plan ownership. M5.3d-ii-b explicitly owns installing the separate crypto-core compartment and wiring protected calls from both storage instances. The [boot roster](../implementation/contracts/boot-roster.md) sets their order. Target installation and qualification remain open under M5.3d-ii-b.

**F-396** owed-act: the composed boot's event log is reproducible on RTL only under the roster contract's trap convention, the golden model setting `rvfi_trap` for interrupts where standard RVFI sets `rvfi_intr`
· Raised: M7.1, in prose
· Disposition: open, R2's adapter adopts a convention, and R3's comparison is claimed for synchronous traps until an interrupt runs on both executors

**F-397** owed-act: the M8a supervisor's manifest has no source while the plan's configuration generation waits on M5.4's deferred object system
· Raised: M7.1, in prose
· Disposition: closed for source and generation. M7.1d's [checked composition input](../implementation/contracts/boot-roster.md#production-composition-input-and-projections) generates the immutable supervisor manifest. M7.1b-ii still owns authentication, installation and full-roster lifecycle checks.

**F-398** owed-act: the differential corpus calls an `I` record a retired instruction and `order` a count of retires, where the emulator writes one record per traced step, a trapping step and the interrupt-taking step included
· Raised: M7.1, in prose
· Disposition: closed in the [commit-trace schema](differential-corpus.md#4-the-commit-trace-schema-version-1). The Sail callback emits one `I` per traced step, including traps and interrupts, and increments the commit-stream order for each record. The boot harness already counts those records. R2's RTL interrupt comparison remains open under F-396.

**F-788** owed-act: the standalone copy-service handoff exposes the caller's HTIF grant through the shared stack
· Raised: M7.1a-ii, in prose
· Disposition: open, M7.1a/d must isolate caller authority during installed activation. The bounded development replay closes the executable gaps and clears the prior signal register only.

**F-718** owed-act: the boot signature campaign's receipts record no per-case timeout and the join's shared keys omit it, so a join would accept interfaces run under different timeouts
· Raised: M7.1f
· Disposition: closed, each interface receipt records its case timeout and instruction limit and the join refuses a shard lacking either or differing in either

**F-719** measurement: hosted boot signature case runtimes vary by runner by up to 1.56 times over one staged manifest, the longest case reaching 55% of the 9,000 s case timeout
· Raised: M7.1f
· Disposition: standing, only run 36954830093's receipts are retained

**F-720** measurement: identical model source maps built different simulators across hosted boot signature runs, while the interfaces within each run agree
· Raised: M7.1f
· Disposition: standing, each receipt binds its simulator and build-receipt digests

**F-721** owed-act: the hosted campaign executed the ML-DSA interfaces on the RoT composition, while their consumer is the M-mode stage on the main die
· Raised: M7.1f
· Disposition: closed, M3.5b's chain campaign, run 37103959681, verified the stage-2 image with ML-DSA-87 on the main die

**F-722** owed-act: no record holds M3.5b's release-target unit to the staged manifest's verifier identities, and the hosted campaign exercises the internal SLH-DSA verifier rather than the boot callback
· Raised: M7.1f
· Disposition: closed, section 9.13's identity freeze held in run 37103959681, the chain compiling `vos_boot_slh256s_verify` and the ML-DSA binding from sources and a compiler equal to the staged manifest's

**F-723** owed-act: the boot-handoff contract's open joins still read the target signature-verifier binding as unbuilt and its run as fixture-only after M3.5b's release-target campaign bound it
· Raised: M7.1f
· Disposition: closed, the contract's section 8 now states that `release-target` binds `vos_boot_slh256s_verify` through the contained backend, and section 9.13 states the chain's identity equality

## RTL track

**F-168** measurement: the capability width identity collapses onto the register width across the imported core, one declaration the delta books across twenty-five files
· Raised: R1, in prose
· Disposition: open, taken at R1b, and it takes a store rotate into an upper half that no longer exists with it

**F-169** measurement: the bounds encoding is not a narrowing of the imported one, the frozen format having no internal-exponent flag and stealing no mantissa bits
· Raised: R1, in prose
· Disposition: closed at R1a, the whole algebra authored against the model rather than edited, five required behaviours having no imported counterpart at all

**F-169a** measurement: the curated configuration's first elaboration is not warning-free and never was, the figure the item first recorded having measured the absence of output, because the elaboration loop prints the elaborator's output only on a non-zero exit that `-Wno-fatal` keeps warnings out of
· Raised: R1, in prose
· Disposition: open, the note carrying both arms' warning counts beside the zero-error figure and the loop still printing nothing on a clean exit, so what is owed is a tools act that reports the count the note took by hand

**F-170** owed-act: whether curating the pinned tag controller is the act R-15-092 forbids is a question this plan answers nowhere, the interconnect being a net-new block that requirement wants authored and proven
· Raised: R1, in prose
· Disposition: closed, taken at R1: the fabric is curated as a functional reference now and authored under route (a) afterwards, on section 11's own sentence about that route

**F-171** owed-act: the bounds-setting containment property holds over a domain nothing states, measured here from the RTL side and agreed by both implementations
· Raised: R1a
· Disposition: closed, together with F-144 at R-15-007a; three implementations agreeing line for line is what made it the algebra's rather than any one of theirs
· Restates: F-144

**F-172** owed-act: the same domain falsifies a sentence the model states about itself, the internal exponent leaving its stated range and the encoder truncating it into the other case
· Raised: R1a
· Disposition: closed, together with F-144: the header sentence describes the stated domain, and the domain is now stated where the proof obligation is

**F-173** method: a vector population off entropy alone cannot tell one clause from its absence, the branch that decides firing only where both operands are aligned to a large power of two
· Raised: R1a
· Disposition: closed, a directed sweep reaching it and turning a surviving mutant into one killed on a few dozen lines; the generality is S13's

**F-174** measurement: the provenance record owes no row for authored logic, a binding being a list of settings or a stated ground and both readings being about a structure the build does not contain
· Raised: R1a
· Disposition: standing, a row here being the claim the record exists to refuse

**F-175** measurement: a hand-maintained count in the provenance record was wrong as written, counting over the rows above it rather than over the items its own section lists
· Raised: R1a
· Disposition: closed, repaired with the reading stated; holding it by rule would need a marker on each row naming its ground, a document change and a decision

**F-176** measurement: the checker stated a width of its own, in the module whose preamble says it states none
· Raised: R1a
· Disposition: closed, the ceiling now read out of the model through the same parse, and the rule gained a fifth site in the same act

**F-177** owed-act: the platform devices have no definition in this repository to be authored against, there being no interconnect top, no bus and no address map, and the shipped composition declaring no serial port at all
· Raised: R1c, in prose
· Disposition: closed, taken at R1c: the address map is a composition act under R-15-002b and the peripherals are route-(c) references, the top following the map

**F-177a** owed-act: the root of trust's RTL route is unassigned, one entry's acceptance naming three imported cores and another's authored list naming three blocks with the root of trust on neither, while a third puts it in the trusted base and calls it verified
· Raised: R1c, in prose
· Disposition: open, a register act naming its route; the plan had been reading it onto the imported side by default, and R1c re-homes it to the authored one on the proof argument rather than on the uniformity one

**F-214** measurement: the fourth of the four windows this item names already exists four times over, the root of trust's peripherals having been declared in every shipped composition one milestone earlier and no artifact naming a fifth
· Raised: R1c-i
· Disposition: closed, declined with the measurement stated; three windows are declared and the fourth's premise is gone

**F-215** owed-act: no register entry requires a serial port, a block device, or an SoC boot ROM to exist, so what obliges the three devices is the plan's own list while the entry this item rides obliges only that their placement be stated
· Raised: R1c-i
· Disposition: open, a register act if the three are to be obligations rather than plan items; the placement discipline is enough to write the map and is not enough to say what a door does

**F-199** measurement: two apertures every composition declares had no node in the attested devicetree at all, inside the emitter whose own comment says each node below it carries its window under the placement entry
· Raised: R1c-i
· Disposition: closed, both nodes emitted and the pairing now held by rule in both directions

**F-200** measurement: the model called the revocation interval map and its register window attested-devicetree constants and neither had ever been in that tree
· Raised: R1c-i
· Disposition: closed, the node carries the window and both interval figures, so the sentence and the artifact agree

**F-201** measurement: nothing held two declared apertures apart, the validator reading each window against the regions one at a time so that two windows at one base both passed
· Raised: R1c-i
· Disposition: closed, a whole-map check over every aperture the composition declares, its list written out one row per window with each row reading that aperture's own key and base, and K-94 holding the list against what the shipped configurations declare

**F-202** measurement: the boot ROM had no extent anywhere in the tree while the attested devicetree's address was the ROM region's own base, so an image and the tree began at the same byte and nothing refused it
· Raised: R1c-i
· Disposition: closed, the extent declared and the two held apart at composition and again when the blob is written

**F-203** method: a composition-time bound and a write-time bound over one region are different facts, and only the second knows a size
· Raised: R1c-i
· Disposition: standing, the pairing written in both places rather than in whichever one was reached first
· Restates: F-057

**F-204** owed-act: three subcommands the command table declares answerable on either lane are refused on the host, the module loading the build environment before it dispatches
· Raised: R1c-i
· Disposition: closed by I13 on a measurement rather than an act, the repair having landed at M1.4-prime where F-000p records it; what I13 adds is the case that dispatches every declared subcommand on the lane it runs on
· Restates: F-000p

**F-205** measurement: the plan's own cell for this work stated a composition four apertures out of date, a milestone having added the root of trust's windows after the cell was written
· Raised: R1c-i
· Disposition: closed, the parent bullet repaired against the composition it names

**F-206** measurement: five artifacts said an access inside one of the three new windows is silence, and the enclosing region's PMA decides an access before the RAM fall-through, so inside the boot ROM's region a store and an instruction fetch are access faults
· Raised: R1c-i
· Disposition: closed, every site repaired against the regions the composition declares, the forfeit the arm not taken is priced against being a load and not every access

**F-207** owed-act: the boot ROM's extent is declared inside a region that is not executable, which refuses the one access an SoC boot ROM exists for
· Raised: R1c-i
· Disposition: closed at R1c-ii, by declining it: the boot chain releases the application core into an image the root of trust has already placed in main memory, so nothing on this die fetches from that ROM and the region's attributes state the machine the register describes

**F-208** measurement: a finding stated what a search of the register returns for the boot ROM and stated a smaller set than it returns, a third entry's acceptance naming the same metal-mask ROM
· Raised: R1c-i
· Disposition: closed, the sentence restated as the search's own result; the conclusion is unmoved, no entry obliging an SoC boot ROM

**F-209** measurement: the repair for F-205 replaced a stale enumeration with a hand-maintained aperture count nothing computes, which is the defect F-205 names
· Raised: R1c-i
· Disposition: closed, the count deleted rather than owned and the bullet restated as an additive claim about the artifact, with the same shape at an earlier landed cell's ROM size repaired beside it
· Restates: F-205

**F-210** measurement: the validator's whole-map list is written out one row per window and two artifacts said it was built from the composition, so a window the composition gains was held to join a check nothing made it join
· Raised: R1c-i
· Disposition: closed, both prose sites restated to the code's own reading and K-94 given a third hop holding that list against what the shipped configurations declare

**F-211** owed-act: no register entry requires two MMIO apertures to be disjoint, the placement entry constraining the space and the attested tree and saying nothing about two windows sharing a byte, while the validator's refusal borrowed that entry's word to carry the claim
· Raised: R1c-i
· Disposition: open, a register act; the refusal now states the ground it has, that two devices cannot answer at one address and an attested tree naming one address twice describes a die that does not exist

**F-212** measurement: a composition comment narrated the revision that produced it where the region's own opening comment already states the present state
· Raised: R1c-i
· Disposition: closed, the durable half kept and the narration deleted in all three shipped compositions

**F-213** method: the exit-evidence sweep's model revision is a stamp taken once at cmake configure and carried in the emulator, so its dirty marker names the tree that generated the reference rather than the tree the sweep prints from
· Raised: R1c-i
· Disposition: standing, the marker read as the configure-time state it is, and a completion note quoting a revision says which build it came from; the suffix that prompted this was the missing work tree rather than that state, which I13 measured and F-231a carries

**F-229a** upstream-defect: the bring-up SoC supplies no block device, so one of the three devices the item takes from it does not exist at the pin; its nearest are a host controller a card hangs off and a card model in the vendored verification tree
· Raised: R1c-ii
· Disposition: closed by the [authored block-device route](../hardware/platform-device-contracts.md#block-device-start-from-and-backend) against the Sail and storage contract. [The standalone trace comparison](../implementation/completion-log.md#q49c-compare-device-transitions-and-independent-address-routes) exercised the implemented wrapper. R1c-ii-b retains SoC integration.

**F-229b** measurement: nothing on this die fetches from the platform boot ROM, the boot chain placing the verified image in main memory and releasing the application core into it, so the region's refusal of an instruction fetch states the machine rather than a gap in it
· Raised: R1c-ii
· Disposition: closed, the composition decision taken by declining it, which leaves the attested devicetree sharing that region non-executable too
· Restates: F-207

**F-229c** owed-act: the console arm handed to this item was indexed by no entry at all, the note that handed it naming an id that belongs to another item's provisioning finding, and the arm itself stays owed
· Raised: R1c-ii
· Disposition: open, this entry being where the gap now lives and the handing note repointed at it; half its ground is discharged, the door's shape being the imported device's own register map, and the half that stands is that no entry obliges a console and the arm is one act across a model door and an RTL device this landing carries neither of

**F-229d** owed-act: the top's core-facing half cannot be authored ahead of the datapath curation, every signal it would bind being a site the width collapse and the mode deletion move
· Raised: R1c-ii
· Disposition: open, closed by R1b landing a curated core with a port list to bind; what is authored here is the half that faces a map already frozen

**F-229e** owed-act: the elaboration this item owes is unreachable in any checkout here, and the act that would take it also moves the boundary two rows of the provenance record ground their `n/a` on
· Raised: R1c-ii
· Disposition: open, the elaboration refusing by name on an uninitialized gitlink, and the tag-cache and power-gating grounds left as they stand because a ground rewritten against a netlist nobody has enumerated is the state the record exists to prevent

**F-229f** measurement: the attested devicetree lands in the one case the decode refuses to resolve, occupying half a device region while being a blob and not a device, so an access no aperture claims is reached on every composed die
· Raised: R1c-ii
· Disposition: standing. [Sail and the ordered RTL bus](../hardware/platform-device-contracts.md#unclaimed-io-and-the-attested-device-tree) check the same DTB and padding, refuse writes and reject unclaimed IO outside the reservation. Authenticated delivery and integrated boot remain open.

**F-229g** owed-act: one declared aperture has an extent no composition states, its size being a model constant rather than a configuration key, so a generated map is total over ten of the eleven windows
· Raised: R1c-ii
· Disposition: closed by [the generated map](../../rtl/vos_soc_map_pkg.sv), whose revocation extent comes from the [modeled bitmap](../../model/model/core/revocation.sail#revocation_bitmap_bytes). K-88 checks the projection. R1c-ii retains the device binding.

**F-229h** method: a host row of the generated table is priced by its generator's own runtime times the sandbox count, and a wave figure confirms that only where the two are the same size
· Raised: R1c-ii
· Disposition: closed, the relation stated where a wall-clock pair stood; this row's generator runs two orders of magnitude below the wave's own run-to-run spread, so no wave measurement here can see it, and two figures that had stopped describing the wave went with the repair
· Restates: F-128n

**F-229i** measurement: the licence page enumerated nine of the bring-up SoC's thirteen vendored subtrees, and one it left out is where the two devices that do exist live
· Raised: R1c-ii
· Disposition: closed, the enumeration completed and the two subtrees the manifest annotates not at all read at their own file headers; no term moves, every one of the four being the instrument the row's headline already names

**F-229j** method: one list was both what the RTL lane lints and what the capability cross-check compiles, so a second authored source would have broken a loop that is not about it
· Raised: R1c-ii
· Disposition: closed, the format package named apart and the cross-check taking it alone, which is the same narrowness that loop's model-source list already states its ground for

**F-270** owed-act: no register entry states what a macro architecture specification must contain, a search of the register at 28e1897 for `macro architecture`, `deck row`, `page size` and `sense width` reaching R-15-014a, R-15-108's criterion and R-15-181a's criterion and no entry whose head line names the architecture, R-15-247m obliging the measurement only
· Raised: R4
· Disposition: open, a register act for the product's owner; the specification lands as a derived view written against R-15-247m's measurement obligation and the memory subsystem's one sentence, binding nothing meanwhile

**F-271** measurement: five of the ten pages the alternatives register's 2T0C entry cites did not serve an unauthenticated read on 2026-09-05, the two IEEE Xplore pages returning no readable body, the Science Advances and ResearchGate pages 403, and nature.com a redirect to its sign-in endpoint, and the entry's readings carry no date at the sentence where R-18-001a wants one
· Raised: R4
· Disposition: open, owed to R5, which re-takes each reading at the milestone that spends it; the view carries the five readings that served and no figure from the five that did not

**F-272** owed-act: the view takes one shape decision the five properties leave open, that a bank lies within one deck, on grounds that are each an entry (R-15-247g, R-15-247m, R-15-173) while the conclusion is nobody's, with its forfeit, no cross-deck periphery amortisation, stated beside it
· Raised: R4
· Disposition: open, folded into the register act above; a reader taking the choice as decided would be reading a derived view as normative, which its header forbids

**F-273** measurement: registering the eighth derived view moves K-24's view count, README.md:348 and docs/background/critique.md:3 asserting seven where the artifact gives eight at 28e1897, and the selftest's baseline refuses on that same finding so no mutant decides anything on the lane; in a scratch clone at 29bdfd8 with only that count repaired the selftest kills 114 of 114 mutants with 0 stillborn over all 94 rules
· Raised: R4
· Disposition: closed at the integrator's one `--fix` per merge, which rewrites both sites; the scratch-clone figure is recorded as taken and is not the item's evidence

**F-274** measurement: the first draft stated the imec roadmap page's 4.5-hour retention as taken at room temperature where the page states no temperature, attributed the words *fewer decks* to R-15-173 which names no deck, cited R-15-050 for the island-ceiling clause that is R-15-247p's Accept, and carried one of the seven view body patterns with a different initial case
· Raised: R4
· Disposition: closed at 28e1897, all four repaired, the three imec pages re-read on 2026-09-05 and none stating a temperature or a life beside its retention figure

**F-275** method: `tools/vos/checks/estimates.py:93` lists R4 first in `AFTER_M8B` and the checklist's Q6 at line 611 says the topology comparison precedes R4 and R5, both unedited at 28e1897 under the ruling that opens R4 now as a document act
· Raised: R4
· Disposition: closed at landing, the list reconciled to the sentence rather than the other way round: R4 leaves `AFTER_M8B` and the three sites that named it beside R5 as deferred work name R5 alone, Q6's own bullet having already put the architecture ahead of the comparison and the qualification evidence behind it

**F-284** measurement: the first substitution row refuses the curated arm at nine type-name declarations before the elaborator reads any member of `cap_reg_t`, so the member-reading sites the delta prices are unreached and eight of the nine sites sit on no row of the delta's §2.2 or §2.3
· Raised: R1b
· Disposition: standing, the nine sites being seam 2's to curate and the delta's to book, and the member layer reachable only once the three replaced types have no reader left

**F-285** measurement: the delta books the cause enumeration and the `mtval` layout at §2.1 and enumerates none of the twenty-three sites that consume them, four `cap_tval2_t` declarations and nineteen reads of the imported fault constants across four files, and the probe's second layer is 31 unbooked sites of 46
· Raised: R1b
· Disposition: standing, the delta document owing rows for the consumers of its §2.1 structure rows, which this lane's one-sentence edit to its §3 does not add

**F-286** measurement: `$bits(cap_reg_t)` is 68 from the adapter against 137 from the imported package at the curated configuration, the 129 the brief assumed being the imported memory form and `CTLEN`, and `build_config_pkg.sv:41` reads `PCLEN` off the register form
· Raised: R1b
· Disposition: standing, the width collapse being seam 2's and every `PCLEN` port the delta's §2.2 books following this figure

**F-287** measurement: three datapath sites read the imported single `SENTRY_CAP`, `branch_unit.sv:123` and `:232` and `cheri_unit.sv:207`, and the adapter exports the forward and backward edge pair with no alias, so none compiles until it says which edge it means
· Raised: R1b
· Disposition: standing, seam 4's, on R-15-071's ground that the branch unit distinguishes the edges

**F-288** measurement: no admitted permission set holds both store and execute, so the adapter exports `REG_ROOT_CODE_CAP` and `REG_ROOT_DATA_CAP` and no single root, and `include/ariane_pkg.sv:37` reads the single one where the delta books that file at line 34 only
· Raised: R1b
· Disposition: standing, which root each reset site takes being a composition reading seam 2 records (R-15-007l, R-15-007p)

**F-289** method: the `mtval` payload is `regnum @ code` at eleven bits where the imported `cap_tval2_t` was twenty-two, `set_cap_reg_addr` is the checked setter because the model has no unchecked one and the frozen one clears the tag above 2^36, and `cap_mem_to_cap_reg` applies the null exclusive-or on the load side the imported tree left it off
· Raised: R1b
· Disposition: closed, each stated in the adapter's header beside the Sail definition it follows, and the load-side transform measured by the probe's all-zero granule decoding to `REG_NULL_CAP`

**F-290** owed-act: the adapter's capability exception declarations and packing require a binding to their Sail owners beyond K-79's capability-format surface
· Raised: R1b
· Disposition: closed, `tools/vos/capcauses.py` generates the adapter's exception region from the Sail definitions and frozen configuration; K-104 checks regeneration and repairs stale regions, refusing unreadable owners and malformed delimiters

**F-291** method: a linked worktree populates `upstream/cva6-cheri` whole by `--reference` to the primary's module store and `upstream/opentitan` blob-filtered under a cone sparse checkout of `hw/ip/prim` and `hw/ip/prim_generic`, the 22 gitlink ids unchanged and the elaboration reading its three primitive packages and refusing nothing by name
· Raised: R1b
· Disposition: closed, recorded with sizes at the cell, and the retiring `git worktree remove` wants `--force`

**F-292** method: the 272 and 229 warnings R1 recorded are the count under the tool's `--xml-only` invocation, `--lint-only` over the same two lists reports 309 and 274, and with the first row in place the parser stops before any warning, so the count the lint gate cannot reach is zero on this row and the adapter is in `AUTHORED` besides
· Raised: R1b
· Disposition: closed, the predicate stated beside each figure at the cell, and the record's own figures reproduced

**F-293** owed-act: every file the two enumerated layers name is a Solderpad file the datapath curation must replace, the Apache-2.0 election THIRD-PARTY.md records at the CHERI-CVA6 pin permits copying one, and `rtl/README.md` §1 admits a file to `rtl/` where this repository wrote it or a generator here writes it from an artifact it owns, which is a rule over provenance rather than over permission
· Raised: R1b
· Disposition: closed, the later seams authoring their substitutes on the seam-1 row's shape and a copy-and-edit of the imported tree taking a repository of its own on the compiler milestone's precedent, so neither THIRD-PARTY.md nor `rtl/README.md` moves and the cell is not re-priced

**F-406** measurement: the imported datapath reads integer data and capability addresses with the same low slices and implicit conversions on the decoded 68-bit register
· Raised: R1b, in prose
· Disposition: closed, `b904b9f25` separates these views at the measured consumers. The [register checkpoint](../hardware/scalar-width-transform-contract.md#acceptance-evidence) accounts for the remaining disabled selections. Retirement stays open.

**F-407** owed-act: the imported decoder places the capability instructions on the RISC-V CHERI standard line's encodings rather than the model's ISAv9 map, its `SCBNDS` arm is the exact form the model excludes and `SCBNDSI` takes a scaled five-bit immediate, and neither the re-encoding nor the capability-width atomic branch is on a delta row
· Raised: R1b, in prose
· Disposition: closed, the [canonical capability decode](../hardware/scalar-width-transform-contract.md#canonical-capability-decode) replaces the imported map and bounds semantics. The delta records the decoder and atomic changes. Pending model operations remain explicit illegal cases

**F-408** owed-act: the delta's §2.2 load-unit row deletes load-mutable with the levels bits, where the model's load transitivity keeps it and adds load-global (R-15-074)
· Raised: R1b, in prose
· Disposition: closed, the [load-unit row](../hardware/rtl-reparameterization-delta.md#22-the-width-identity-outside-the-package) retains load-mutable and load-global separately from revocation

**F-409** owed-act: the delta's §2.3 books `GCHI` and `SCHI` as width rows with a new slice, where the model excludes the upper-half pair as reconstruction (R-05-136)
· Raised: R1b, in prose
· Disposition: closed, the [functional-unit inventory](../hardware/rtl-reparameterization-delta.md#23-permissions-object-type-and-mode-in-the-functional-units) records deletion of both operations and decode rows

**F-410** measurement: the width collapse made the data and fetch bounds tests modular, so an 8-byte access at 2^64-8 passed through any capability and a fetch at 2^36+0x100 passed under bounds [0,0x1000), on no delta row
· Raised: R1b, in prose
· Disposition: closed at seam 4, both tests calling `in_cap_bounds`, the delta rows for the consumers owed and no simulation exercising either case

**F-411** owed-act: the register file's reset grants of the data, seal and unseal roots to `c1` to `c3` were on no delta row, the imported file resetting all 32 registers to one value
· Raised: R1b, in prose
· Disposition: closed at seam 4 by a per-register reset file, the delta row owed, and the RVFI-DII arm taking the model's grants

**F-412** method: seam 3's member-residue search read the staged sources only and missed four member lines in `load_unit.sv`, which the elaboration found
· Raised: R1b, in prose
· Disposition: closed, the contract recording the measured layer

**F-413** owed-act: the imported CSR file reloads `mtvec` at reset to the boot address plus `0x40` through an integer-view read, where the model resets `MTCC` at address zero
· Raised: R1b, in prose
· Disposition: closed, `b904b9f25` removes the boot-address reload and retains the code root at zero in `mtvec_q` until a write

**F-414** method: `rtl devicescheck` reads `upstream/mocha`, which the lane-setup brief did not list
· Raised: R1b, in prose
· Disposition: closed, populated as a shared clone under a cone sparse checkout, and a lane brief owing `devicescheck` names it

**F-415** owed-act: `rtl elaborate` prints the elaborator's output only on failure, so the curated arm's warnings that carry the next layer's width evidence are visible only by re-running the invocation by hand
· Raised: R1b, in prose
· Disposition: closed, `rtl elaborate` retains each arm's raw diagnostic log in its native lane on success and failure

**F-416** owed-act: the integer LR/SC rows remain decodable when `RVA` is set, where R-15-024 and R-15-025 exclude `Zalrsc`
· Raised: R1b, in prose
· Disposition: closed, the [staged decoder](../hardware/scalar-width-transform-contract.md#canonical-capability-decode) rejects both operations across widths and ordering bits even with `RVA` enabled in the bench

**F-417** owed-act: the imported debug DPC write, debug trap vector and RVFI-DII `mtvec` reload could install full code authority
· Raised: R1b, in prose
· Disposition: closed for the staged scalar core, the [CSR transforms](../hardware/scalar-width-transform-contract.md#seam-4-decisions) remove the reload and substitute null for both debug roots. The staging guard rejects reintroduced grants, and the [live bench](../hardware/core-port-contract.md#machine-trap-capabilities) checks reset authority.

**F-399** owed-act: the corpus reaches the adjudicator through a retirement frame rather than the rig's RVFI-DII socket, where the cell says R2 connects the RTL to the existing rig and one protocol runs across both executors, DII replacing fetch and the v2 packet having no cause field
· Raised: R2, in prose
· Disposition: closed, R2 selects the complete retirement frame for actual-fetch corpus runs and the RVFI-DII socket for generated instruction streams, both using `trace.adjudicate`; implementation and their distinct acceptance evidence remain open

**F-400** owed-act: the corpus-green predicate has no declared member scope, 7 of 27 members holding retirements no RVFI-shaped frame line carries and further members retiring V-family words or depending on R1c-ii's top
· Raised: R2, in prose
· Disposition: open, a declared scope list with each exclusion's class, or the frame's v2 extension

**F-401** measurement: a v1 comparison sees neither trap CSR and capability-register writes nor any access after an instruction's first, the corpus view eliding 160 capability-register, 496 CSR, 365 further-read and 476 further-write records
· Raised: R2, in prose
· Disposition: open, frame v2 with continuation lines and C/S records is selected for the first accepted core attachment and priced in R2; its implementation and real-core evidence remain owed

**F-402** measurement: the BMC smoke's inputs are absent, riscv-formal unpinned and no yosys, sby or SMT solver but z3 in a guest whose toolchains are arm64 builds
· Raised: R2, in prose
· Disposition: open, the pin with its licence read, arm64 formal-toolchain provisioning and the first run's depths

**F-403** owed-act: the revocation join's instrumentation is estimated at 16 to 23 h and R2's remaining work at 14 to 21 h, both above the 12 h cell
· Raised: R2, in prose
· Disposition: open, R2 now prices the recorded remaining work plus the early frame/scalar-probe package; the harness contract retains the later device-monitor and join-checker proposal for scope and pricing before implementation, with full revocation acceptance still owed

**F-404** measurement: `testrig bridge --template random` fail-stops on consecutive trapping injected words, the model reporting a synchronous fault on a live trap path, where S11's evidence predates that behaviour
· Raised: R2, in prose
· Disposition: open, a base-revision control run and the S11 rig or model trap-path owner

**F-405** owed-act: the pinned CVA6-CHERI RVFI port cannot feed the frame as it stands, never assigning `order`, raising `valid` on few synchronous exceptions, truncating the destination's tag in its probes and reporting destination and masks on a trapping instruction
· Raised: R2, in prose
· Disposition: open, stated as obligations at the harness contract and owed by R1b's core-port contract

**F-470** upstream-defect: riscv-formal's generated `div`, `divw`, `rem` and `remw` models compute the signed result inside a conditional whose other arms are unsigned, so outside its alternative-operations mode, which the curated core does not have, they divide unsigned, and `remw` tests all 64 bits of its divisor for zero
· Raised: R2, in prose
· Disposition: open, the [replacement instruction checks](rtl-cosimulation-harness.md#replacement-instruction-checks) pass simulation and still need formal integration

**F-471** owed-act: the curated core refuses `pack`, `packh`, `packw`, `brev8`, `xperm4` and `xperm8`, which the profile keeps under `Zbkb` and `Zbkx` (R-15-042), because the imported decoder gates them on `ZKN` with the scalar AES and SHA-2 rounds R-15-041 excludes, and it decodes `clmulr` under `RVB`, which R-15-048a excludes
· Raised: R2, in prose
· Disposition: closed by R1b's [staged decoder and execution checks](rtl-cosimulation-harness.md#replacement-instruction-checks), which separate the retained operations from `ZKN` and reject `clmulr`

## Build-loop instruments

**F-178** measurement: the shared memo cache one instrument proposed already existed for the typecheck loop, one file every checkout wrote, live across four concurrent lanes
· Raised: I2
· Disposition: closed by I7, which derives one cache per lane

**F-179** measurement: the shared compiler cache does not reach across build trees, the command line being hashed with the source so two lanes share no entry
· Raised: I4
· Disposition: standing, the setting that would make lanes share deliberately not pulled, the object carrying the first lane's directory in its debug information

**F-180** method: an undeclared per-agent workaround reaches neither the log nor the shared cache, where a derivation reaches all three
· Raised: I7
· Disposition: closed, the lane derived from the checkout rather than declared, so it is unique by construction

**F-180a** method: splitting shared state per lane closes the sharing and leaves owed the copy that makes a new lane warm, and a seeder warms only the paths that call it, two of which called none
· Raised: I7
· Disposition: closed, every command that can stand a tree up seeding it before it configures one, and both memo caches seeding through one function whose donor is allowed to be its own target

**F-181** upstream-defect: this tree carries workflow files and their being inert is what keeps them green, two of their own lines naming a target and an option the curation has since removed
· Raised: I8
· Disposition: standing, making one live being the permanent vendored divergence I4 and I8 both refuse; S14 was to be the disposition and declined on a measurement

**F-182** measurement: the mutation sandbox's index carried no gitlink at all, standing each submodule up as a directory holding a stand-in
· Raised: I11
· Disposition: closed, the template putting the repository's own gitlinks back into its index on every build

**F-183** measurement: one entry point read the process's own arguments rather than a list handed to it, so it typechecked green under a cast and would have raised the moment a dispatcher called it
· Raised: I12
· Disposition: closed, that command taking argv like every other and keeping the marker it writes around the dispatch rather than inside the shared helper

**F-184** method: a mutation case anchored on a construct a refactor deletes reports itself unseeded rather than passing, and a case written to match loosely would have seeded something else and killed a mutant about nothing
· Raised: I12
· Disposition: closed, the case re-seeded at the one site of that construct the move leaves standing

**F-185** measurement: the documents cite tool paths 180 times and the register names only one of those paths, in six places, so exactly one tool path is a claim a review gate audits and the rest are pointers
· Raised: I12
· Disposition: standing, and it is what decided which entry point keeps its path across the move

**F-186** measurement: a census over the tracked Python finds no public function named outside its own module and no module outside the test package that nothing imports, so the tool surface is the number of cross-artifact facts somebody decided to hold rather than unused code
· Raised: I12
· Disposition: standing, which is what puts the lever on S15's generation rather than on a search for dead code

**F-225a** method: the set of authored sources that lints standalone and the set that stands in the imported build are not one list, a source written for the imported datapath compiling against the imported packages and so failing a lint that compiles it alone
· Raised: I16
· Disposition: closed, the two declared apart with the difference stated at both, a substituted source meeting the elaboration's own compile where an error refuses the arm and no lint gate at all

**F-225b** method: a declared substitution that reaches no line of the imported manifest and a file list one source short are indistinguishable in the composed result and opposite in meaning, and the arm elaborates either way
· Raised: I16
· Disposition: closed, the declaration refused per substitution and per imported source rather than applied best-effort, in all three ways it can mean nothing, the sharpest case being a line the unreached filter already dropped

**F-225c** owed-act: the provenance record's elaborated-result column means what the parameters removed, and at the first declared substitution a removal can be what an authored source replaced instead
· Raised: I16
· Disposition: open, the instrument reporting the two apart so the column stays true of the rows carrying it, and a sentence in the record's §5 naming the partition owed at the first row that displaces a module kind rather than at the first row declared

**F-225d** measurement: the diff's attribution is by direct declaration, so a module a replaced file instantiated that a third imported file declares reads as removed by a parameter
· Raised: I16
· Disposition: standing, the answer being a substitution row naming that file too rather than a third elaboration, which is what a curator prices when writing one

**F-225e** measurement: a package declares no module kind, so a substitution whose authored side is a package is invisible to the introduction and inert members of the diff, and where its imported side is a package too it is visible to no member at all, which is what R1b's own first row measures as
· Raised: I16
· Disposition: standing, the partition first deciding something at a row whose imported side declares modules, and it is why the inert check reads module declarations rather than substitution rows

**F-225f** owed-act: the end-to-end elaboration evidence for both mechanisms cannot be taken in any checkout of this repository today, the gitlink the elaboration refuses by name on being one nothing open had reached and reaching it being a clone rather than a command
· Raised: I16
· Disposition: open, R1b taking that evidence at its own gate, with both mechanisms resting until then on the tools' own tests against a synthetic manifest and on a composition run over the real one

**F-231a** measurement: an always-on revision marker is the missing work tree and not a configure-time snapshot, and only running the same describe under three environments tells the two accounts apart, both of them predicting the suffix that was seen
· Raised: I13
· Disposition: closed, the pair answering the commit alone where the directory by itself appends the marker, on the host over a throwaway checkout and in the guest over this lane, where the empty environment finds no repository at all

**F-231b** method: a finding that restates a closed one stays open for as long as nobody re-measures it, and costs a reader the belief that the defect is live
· Raised: I13
· Disposition: closed, the restatement re-measured and the entry it restates named on it

**F-231c** method: `--help` decides nothing about which lane a command answers on, argparse exiting during parsing before the module reaches its environment, so the obvious probe reports green about exactly the defect it is aimed at
· Raised: I13
· Disposition: closed, the case carrying an argument table that reaches every declared subcommand's handler

**F-231d** method: a case that sets a process-global override sets it for every module the test runner is running in the pool beside it, so a fixture pointing one tool at a throwaway tree decides six other modules' answers about the real one
· Raised: I13
· Disposition: closed, the composition split from the reading so one case needs no override, and the reading's own case moved into a child process

**F-231e** owed-act: the set of subcommands answering on either lane is prose in three places and a table in one, and two of the three had drifted below what the table declares
· Raised: I13
· Disposition: open, the third being I12's completion note, which records what that act put there and is left as the record it is; every subcommand the table declares is held against the tools' README and the entry point no longer enumerates, while a page naming what the table does not declare is held by nothing

**F-231f** measurement: a host-lane reading that promises to skip the toolchain preparations skipped them only on the lane that cannot take them, the guard having been written as the platform refusal's arm rather than as the reading's own
· Raised: I13
· Disposition: closed on a guest-only case, that being the only lane where the arm can be reached at all: one guard over the three preparations, and inside WSL the reading leaves `PATH` and the stack soft limit where it found them and adds no opam variable, where the full load beside it moves all three

**F-231g** method: a case standing at the owner of a composition decides nothing about the caller the defect lived at, so a repair can be green under a suite that would pass with the edited line put back
· Raised: I13
· Disposition: closed, the caller driven in a child of its own with the run stubbed, so the case fails when that line is restored

**F-232a** measurement: a disposition read open over an act the tree already carried, nothing holding a register disposition against the code it describes, so the entry went on asking for work that was done with every gate green
· Raised: I14
· Disposition: closed, the entry re-dispositioned against what the loop does now; the class is standing and is the one a re-reading catches, a disposition being a judgment no rule computes

**F-232b** measurement: a seeded run's stated scope counted the mutants it picked and not the verdicts it reached, and the one oracle that writes into the checkout stops the moment it cannot verify its own restore, so a stopped run would close on a line stating a run larger than the verdicts printed under it
· Raised: I14
· Disposition: closed, the scope narrowed to the verdicts at the point the report is made, which leaves the two oracles that always finish reporting exactly what they reported before

**F-232c** owed-act: eight relative links inside the tools' own docstrings resolve to nothing, seven of them naming an executable the one-entry-point move retired, and no rule reads a link written in Python prose
· Raised: I14
· Disposition: closed, the eight under `tools/` repointed at the module the command now dispatches at the item that found them, and the same retired tool struck from the three shipped proof headers at S21, where ten sibling headers already spelled the gate as `run.py proofs`

**F-232d** measurement: a baseline that would not stand up discarded the prover's own account of why, the emitter's findings being appended to a list nobody read, so the one moment in the loop where a reader has nothing else to go on cost a second whole run to locate
· Raised: I14
· Disposition: closed, the emitter's text carried out of the baseline and printed as the refusal's reason

**F-233a** measurement: the lane's fact table named its second owner by a bare file name where the index carries a path, so a row of the machine's own description pointed at nothing a reader or a tool could open
· Raised: I15
· Disposition: closed, the row rewritten to the path, and it is the finding the rule made on the run that landed it

**F-233b** method: an entry states its width ladder twice, once of a length or count field and once of a discriminant, and the second is the one the emitter implements, so a rule reading the first occurrence leaves the second free to move
· Raised: I15
· Disposition: closed, both statements read and required to agree, with the criterion's own restatement of the ceiling held against the top rung beside them

**F-233c** measurement: the encoder table's gap against the surface the model spells fell from 593 mnemonics to 14 when the table became generated, and every one of the 14 is named by the artifact itself, ten by the guard that refused them, two by a printed shape the assembler does not write, and two by the one unread clause the residue reaches
· Raised: I15
· Disposition: closed, and it is the ground of a decline rather than a defect: the accounting and the artifact are one act, so a rule over the residue would hold a run's output against the same run's account of itself
· Restates: F-000x

**F-233d** method: a landing falsified a section written to report what nothing holds, the binding it supplied having been recorded there as owed and not written
· Raised: I15
· Disposition: closed, the section repaired to name which rows the new rule reaches and which stay unheld, a claim that no rule holds a whole section being wider than any rule that replaces it

**F-233e** owed-act: the elaborator's other version is restated in two places and owned by no constant, the imported core's own flow pinning the same tool at a different version through a build system nothing here runs
· Raised: I15
· Disposition: open, reported and not closed; the version-pin rule does not reach it and would be inventing an owner for another project's flow if it did

**F-233f** method: a rule declaring itself fail-closed at each of its readings was fail-closed at one of three, the two readings a row is under no obligation to satisfy being unrefusable per row and floored nowhere, so either could narrow to nothing while every path still resolved and the rule went on reporting a figure it no longer took
· Raised: I15
· Disposition: closed, a floor for each of the two put inside the rule rather than into the floors group, on the ground that a group reporting after that group has no count to hand it
· Restates: F-218d

**F-233g** method: a rule's declared residue gave a ground that did not describe the tree, the two files a window leaves out being said to compose the figure from the constant where each also spells it as a literal, inside a parser's own sample of the tool's greeting
· Raised: I15
· Disposition: closed, the ground restated at both sites to the one that holds: a banner sample is fixed by the shape a dotted version takes in a greeting and stays true the day the pin moves, so neither file is a site on either count

**F-340** owed-act: R-09-005a's permutation figure is stated as a count of permutation calls, and the census the parameter set determines bounds them from below and never from above, so a lower bound of 764 calls neither establishes the entry's figure nor refutes it and the `Example` that computes it says calls in its own name
· Raised: M3.4c-i
· Disposition: open, reported and not closed; whether the entry's figure is a lower bound, an exact count or a different quantity is a register act

**F-341** owed-act: the comment at `tools/vos/cli/proofs.py`:435-437 puts rocqchk last on the ground that a witness the artifacts do not carry is worth reporting in seconds rather than after a re-check of the whole tree, but `scan_witnesses` runs inside the compile loop at 407-410 and its verdict is reported only at 428, after every file has compiled, so the seconds it promises are unavailable on any tree whose compile is not itself seconds
· Raised: M3.4c-i
· Disposition: open, reported and not repaired; the ordering it defends is right and the ground it gives is false, so the repair is to hoist the witness scan out of the compile loop, which is a change to the gate's structure and wants its own item rather than a lane landing

**F-342** method: `THIRD-PARTY.md`'s Fiat-Crypto build section stated two claims false against the tree it measured, that `rewriter` carries no licence text, where `COPYRIGHT` names three arms with `LICENSE-MIT`, `LICENSE-APACHE` and `LICENSE-BSD-1` beside it so only a search for a file named exactly `LICENSE` finds nothing, and a zero of built objects over `bedrock2/src`, a path the recursive checkout does not carry at all, the declined tree being `rupicola/bedrock2/bedrock2/src` with 151 `.v` files and no `.vo` beside `rupicola/src` with 66 and none
· Raised: M3.4c-i
· Disposition: closed at landing, the discoverability clause deleted rather than narrowed a third time and the zero restated as a declined compilation over a path that exists rather than a count with no predicate

**F-343** method: a thirty-two-bit value spelled as a single `nat` literal is a unary numeral the evaluator materializes before it shifts, so a shift probe written that way took the guest VM down twice before the cause was found
· Raised: M3.4c-i
· Disposition: closed at landing, the probe written a byte at a time and decided by conversion

**F-344** method: the proof gate now reports 5,180 constants over 21 files where it reported 4,656 over 18, which puts its runtime past the 120-second default an agent session applies to a foreground command, and a killed run prints neither a `FAIL:` line nor a rocq diagnostic so it presents as a proof defect; the diagnostic has three arms and rests on an enumeration taken over every spelling of a non-zero exit, six `return 1` sites at 383, 418, 423, 426, 433 and 448 with no `sys.exit` and no `raise SystemExit` in the module, so a `FAIL:` line is a verdict from the gate, a traceback is a defect in the tool, and neither with no diagnostic is upstream of the command entirely
· Raised: M3.4c-i
· Disposition: standing, recorded because the invariant outlives the figure that occasioned it; the timeout is the invoking session's and not the repository's, so the guard is an explicit timeout or a detached run rather than a change to the gate

**F-349** method: the proof map inferred unusability or admissibility from source metadata without a locked-prover build and assumption closure, and a referenced Islaris lineage had no local acquisition owner
· Raised: Q22g
· Disposition: closed at review, unsupported conclusions removed; qualification remains the explicit work of the numbered foundation decisions and U-22 owns the missing lineage acquisition

**F-350** method: the priced Bluetooth pairing slice did not enumerate the rest of the mandatory Bluetooth row, and the unowned wire-format mapping could disappear between inventory rows
· Raised: Q22g
· Disposition: closed at review, the map keeps the Bluetooth procedures outside pairing as unpriced work and U-12 explicitly includes the wire-format mapping; no protocol row is retired by the pairing slice

**F-351** owed-act: the full certifying compiler, CHERI-TAL soundness and masked-datapath authoring route are mandatory obligations without implementation cells in the priced proof map
· Raised: Q22g
· Disposition: open, the map's mandatory-work table names the required plan or register acts; accepting the map neither commissions these implementations nor assigns them a zero cost

**F-352** method: a statement-only marker concealed U-19's proof obligation and an unqualified direct logic route could bypass the register's mandatory Katamaran route
· Raised: Q22g
· Disposition: closed at review, U-19 carries both statement and proof scope; U-22 requires a register amendment before an alternative replaces the required route

**F-385** owed-act: the hardening opening's signature instrumentation and final-binary detection obligations have no implementing checklist cell
· Raised: Post-M10, in prose
· Disposition: open, allocate the emitter and binary-validation work and its estimate before implementation; U-19's construction model supplies neither

**F-386** owed-act: the hardening opening has no admitted authoring route or priced construction cell for the dedicated crypto circuit and ineffective-fault countermeasure
· Raised: Post-M10, in prose
· Disposition: open, take the crypto-route register act and price circuit/countermeasure construction separately from the combined reduction

**F-387** owed-act: the hardening opening's imported-core FEV campaigns have no per-core execution ownership and estimate
· Raised: Post-M10, in prose
· Disposition: open, allocate each campaign and its exact tool and evidence boundary; R2/R3 differential work does not price the deferred complete FEV campaign

**F-388** owed-act: the hardening opening's leakage characterization protocol has no commissioned laboratory/provider or priced rehearsal and silicon campaigns
· Raised: Post-M10, in prose
· Disposition: open, assign and price the FPGA rehearsal and first-silicon campaign before commissioning, with separate scope, trace limits and stopping rules
