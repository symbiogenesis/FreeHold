# Bounded CIC checker qualification

M6.2b-i takes its reasoned-rejection arm. MetaRocq revision `7d4f2fddb0e6b1ef03050999bce281237e2828f6` supplies a dependent checker interface, but this tree has no implementation of its guard predicate, no proof of the normalization premises needed at that interface, and no bounded byte reader or CompCert-C refinement of it. Those are prerequisites to admitting this checker, not assumptions this qualification adds. M6.2b-ii remains blocked.

## Acceptance predicate and selected input

A positive qualification requires an immutable tool and dependency tuple; an incorporation-time license reading; native types and transitive assumptions for the actual checker constants; proofs of every premise below under the existing R-05-163 declarations; accepted and refused serialized terms exercising the required subset and its budgets; and the refinement endpoint below. A rejection qualifies the source disposition when it identifies a concrete unsatisfied premise, the affected constants, the complete interface obligations and the owner boundary. A source import graph or an installed package alone cannot satisfy the positive arm. This record does not claim positive serialization tests or a native assumption audit of the checker.

The selected source is the [immutable MetaRocq tree](https://github.com/MetaRocq/metarocq/tree/7d4f2fddb0e6b1ef03050999bce281237e2828f6), fetched through the official GitHub commit API and archive endpoint. The archive SHA-256 is `cf58d4358bc72b697d26b1ccaf4ab1fc0669f238c0f7788a1057ad8b2a194926`. Its own [LICENSE](https://github.com/MetaRocq/metarocq/blob/7d4f2fddb0e6b1ef03050999bce281237e2828f6/LICENSE) is MIT, with the named Malecha, Anand, Sozeau, Boulier, Tabareau, Cohen, Annenkov, Forster and Winterhalter copyright notices. The source is an external qualification input; no upstream checker source, binary or extracted component is incorporated in this repository.

This revision's `rocq-metarocq-utils.opam` requires Rocq `>=9.2~` and `<9.3~`, Stdlib `>=9.1~`, excluding `9.1.dev`, and `<10`, Equations `>=1.3.2`, ExtLib `>=0.12`, and stdlib-shims. Common, PCUIC and SafeChecker require their sibling package at exactly the same version. The selected immutable compatibility inputs are:

| Member | Frozen source identity and reading |
| --- | --- |
| MetaRocq Utils, Common, PCUIC, SafeChecker | All four come from `7d4f2fddb0e6b1ef03050999bce281237e2828f6`; the plugin and its Template translation route are outside this selected source interface. |
| Rocq 9.2.0 | Official release archive SHA-256 `a45280ab4fbaac7540b136a6b073b4a6db15739ec1e149bded43fa6f4fc25f20`, with the existing OCaml 5.4.1 proof environment. Its installed package tuple is retained in the switch export. |
| Stdlib 9.2.0 | `8dd155bc10529814202f8f4c643e5ae6c2c88fa6`, the existing F-01 input. Its release archive and package metadata are preserved with the receipts. |
| Equations 1.3.2+9.2 | `80195d4db7de6544dddde9d03f583b42497cc846`, its own LGPL-2.1 LICENSE read. The separate [dependent-definition trial](proof-tooling-qualification.md#q19b-dependent-computation-equations-and-equality-principles) exercises it on Rocq 9.2. |
| ExtLib 0.13.1 | `75e2075b5ddf77f7a969ad22f534c24c9201078d`; its own LICENSE is BSD-2-Clause, copyright 2013 Gregory Malecha. Official release archive SHA-512 `888c6c8834cf1cb6232ad35e0af55d54543a7cacd3c943b305748f70e6e72261a9372368b6540e66aa93c1702d816f4382b16707b2971eb9aa13d29ad5e0895c`. Selected but not installed for this negative source disposition. |
| stdlib-shims 0.3.0 | `fb6815e5d745f07fd567c11671149de6ef2e74c8`; release archive SHA-256 `babf72d3917b86f707885f0c5528e36c63fccb698f4b46cf2bab5c7ccdd6d84a`. Its own LICENSE contains LGPL-2.1 and the OCaml linking exception. External build input only. |

The source advertises compatibility with these versions; that is not a compiled-checker verdict. The older inventory revision's Rocq `<9.2` restriction does not describe this selected tree. The recovery evidence includes the exact package metadata, selected-source license receipts and the separate switch export containing installed build tools. ExtLib and MetaRocq are not called installed by that export. A retained checker would still need a successful complete build, its resulting frozen export, and a native checker audit.

The bounded native compatibility probe compiled the selected tree's actual `common/theories/config.v` using locked Rocq 9.2.0 in 0.84 s. A separate query evaluated `default_checker_flags` to `Build_checker_flags true true false true`; `Print Assumptions` found both that constant and `strictest_checker_flags_strictest` closed under the global context, in 0.29 s. This proves compatibility of those actual constants only. It does not compile or audit `PCUICSafeChecker`, and does not discharge either guard axiom or a normalization family.

## What is checked, and what is not

`AdmissionPath.v` provides composition-time records and decisions: `Versions`, `Step`, `Cert`, `Package`, `Machine`, `Reading`, `check_cert` and its admission properties. In particular, `Cert` contains four version codes, a binding identifier and a list of discharge records. It contains neither a serialized CIC derivation nor a parser for one. Its content-addressed identifiers are abstract natural numbers. Refining those records to bytes, digest algorithms and real derivations is still required.

The [typed assembly language](../languages/typed-assembly-language.md#7-the-frozen-theory) fixes rank-1 predicative polymorphism, syntactic type equality, no universes and no extensible inductives. Its three checker moves are bounded dataflow and structural decisions. A PCUIC conversion checker does not implement that TAL algorithm. The on-device CIC path serves the additional proof obligations; it must preserve R-05-026's final-image and committed-source binding, R-06-015a's generation budgets, and R-06-014's separate bootstrap evidence. Neither MetaRocq type checking nor this document proves a CHERI binary refinement.

## Actual source interfaces and every explicit premise

The entry constants are `MetaRocq.SafeChecker.PCUICSafeChecker.check_wf_env`, `check_wf_ext`, `check_type_wf_env`, `check_type_wf_env_bool`, `check_wf_env_bool_spec` and `typecheck_program`. They are definitions in the selected source, not invented local theorem names. `typecheck_program` returns a dependent result carrying an inferred type, an abstract environment related to the supplied environment, its well-formedness and a PCUIC inference judgment. The Boolean wrapper's success theorem concludes a squashed PCUIC typing judgment. It does not conclude a C execution, a wire decoding or a target-image property. Their [source signatures](https://github.com/MetaRocq/metarocq/blob/7d4f2fddb0e6b1ef03050999bce281237e2828f6/safechecker/theories/PCUICSafeChecker.v) make the following obligations explicit.

| Premise | Exact subject and required discharge |
| --- | --- |
| Checker flags | `cf : checker_flags`. Freeze `default_checker_flags`: `check_univs=true`, `prop_sub_type=true`, `indices_matter=false`, `lets_in_constructor_types=true`. The `type_in_type` and extraction configurations are different judgments and cannot silently replace it. |
| Normalizing flags | `nor : normalizing_flags`, whose field is `nor_check_univs : check_univs`. Enabling universe checking is necessary; it does not prove normalization. |
| Local normalization | `NormalizationIn Σ` means every well-typed `t` in every local context `Γ` is accessible for `cored Σ Γ`. The well-typedness and the same environment are part of the premise. An arbitrary fuel numeral does not construct this accessibility proof. |
| Global normalization | `Normalization` supplies `NormalizationIn Σ` for every `wf_ext Σ`. It is a class interface, not a proved instance for arbitrary PCUIC supplied by this qualification. |
| Environment-prefix normalization | `check_wf_env`, `check_wf_ext` and `typecheck_program` quantify over each declaration `g`, skipped declaration-prefix length, abstract environment `X` related to that suffix with the original universes and retroknowledge, and each `X'` satisfying `check_wf_env_ext_prop` for `universes_decl_of_decl g`. For every related well-formed extension `Σ0`, a `NormalizationIn Σ0` is required. Proving normalization only of the final environment does not fill this argument. |
| Final-environment normalization | `typecheck_program` has a **second**, distinct `normalization_in'`: for each abstract extension related to `(p.1, φ)`, and each related well-formed `Σ`, provide `NormalizationIn Σ`. The prefix premise does not erase this argument. |
| Local context and input typing | `check_type_wf_env` additionally requires `wfΓ` for every environment represented by `X_ext`. Conversion helpers require both compared terms well-typed. Top-level inference uses the empty context and checks the environment before the term; calling an internal helper with arbitrary inputs skips those obligations. |
| Abstract environment | `X_impl : abstract_env_impl` packages two representation types, operations, relations and every correctness field of `abstract_env_prop`, enumerated below. A fast map or foreign guard callback is not an inhabitant without those fields. |
| Global and universe validity | Initialization requires `on_global_univs`; declaration extension requires `on_global_decls`; universe extension requires `on_udecl`. Fresh names, valid declared levels, consistent constraints, instantiated universes, inductive well-formedness and correctly registered primitive constants are checked or premises of the operations. Existing environment data cannot be relabeled well-formed. |
| Guard semantics and preservation | `PCUICTyping.guard_checking : GuardChecker` is an **axiom** supplying the semantic predicate. `PCUICGuardCondition.guard_checking_correct : GuardCheckerCorrect` is another **axiom**, supplying the preservation laws below. An executable Boolean guard must additionally implement the same predicate. None is an admitted local assumption. |

The [normalization interfaces](https://github.com/MetaRocq/metarocq/blob/7d4f2fddb0e6b1ef03050999bce281237e2828f6/pcuic/theories/PCUICSN.v) state accessibility of reduction, including the relation used under name annotations. A total fuelled implementation could avoid assuming total normalization for its own termination, but proving soundness of that new partial algorithm and transporting its result is separate implementation and proof work; this qualification supplies neither such an algorithm nor such a theorem.

The complete [abstract environment proposition](https://github.com/MetaRocq/metarocq/blob/7d4f2fddb0e6b1ef03050999bce281237e2828f6/safechecker/theories/PCUICWfEnv.v) includes: existence, well-formedness and uniqueness of each represented global environment and extension; correct initialization; correct declaration insertion; the universe-extension equivalence; correct declaration popping preserving universes and retroknowledge; lookup iff membership; universe-level comparison correctness; declared-level membership equivalence; constraint consistency equivalence under declared-level and graph-conversion preconditions; guard equivalence; and primitive-constant lookup equality. The fields are `abstract_env_ext_exists`, `abstract_env_ext_wf`, `abstract_env_ext_irr`, `abstract_env_exists`, `abstract_env_wf`, `abstract_env_irr`, `abstract_env_init_correct`, `abstract_env_add_decl_correct`, `abstract_env_add_udecl_rel`, `abstract_pop_decls_correct`, `abstract_env_lookup_correct`, `abstract_env_leqb_level_n_correct`, `abstract_env_level_mem_correct`, `abstract_env_is_consistent_correct`, `abstract_env_guard_correct`, and `abstract_primitive_constant_correct`. Every field must be discharged for the chosen representation; an empty environment does not justify later insertion operations.

`GuardCheckerCorrect` requires preservation under one-step reduction, equality up to names, global environment extension, cumulative local-context conversion, universe instantiation with a consistent instance, typed substitution and renaming under the stated renaming relation. These are the seven fields `guard_red1`, `guard_eq_term`, `guard_extends`, `guard_context_cumulativity`, `guard_subst_instance`, `guard_inst` and `guard_rename`. Their [source axiom](https://github.com/MetaRocq/metarocq/blob/7d4f2fddb0e6b1ef03050999bce281237e2828f6/pcuic/theories/PCUICGuardCondition.v) is a concrete missing premise, independently sufficient to refuse the selected positive qualification.

Source inspection also finds `MRUtils.todo`, module-signature parameters in the common environment interfaces, and imports of proof irrelevance, functional extensionality, primitive integers and floats. `Set Equations With UIP` occurs in `PCUICTyping.v`. An import is not proof-term dependence, a module signature can be instantiated, and a decidable-index equality principle is not global UIP. Therefore none of these is either silently admitted or asserted to be a transitive assumption without `Print Assumptions` of the actual instantiated constants. The ignored source-closure receipt is an explicitly incomplete overapproximation of imports, useful for locating review subjects only. The native checker assumption audit remains unsatisfied, so this source cannot receive a positive verdict based on the two guard axioms alone being the visible ones.

## Bounded foundation execution route

M6.2b-0 investigates the proved bounded partial-checker arm first. The [literature starting points](proof-reuse/languages.md#bounded-cic-starting-points) supply methods for separating conversion soundness from normalization, executable partial functions and guard specification. This is a local execution strategy, not an upstream theorem about PCUIC. The bounded M6.2b-0a checkpoint can start when its source, profile and real-export inputs are available, independently of M8a. Completion in M6.2b-0b and native refinement in M6.2b-ii retain their after-M8a placement and require their accepted predecessors. The selected checker remains refused until the complete acceptance predicate is satisfied; the estimate is unchanged.

### Corpus and source qualification

Start by exporting the required real proofs and their transitive environment closure, including opaque proof bodies, declaration types, inductive blocks, universe declarations and transparent definitions needed for conversion. Generate a feature and dependency report from those exports, with source/exporter identities, replay instructions and a freshness check against its owning inputs, rather than maintaining a handwritten count of surface `Fixpoint` declarations. Identify mutual and nested recursion, dependent elimination, primitives, universe features and computations on which retained proofs depend. Missing exports are an explicit prerequisite, not evidence of an empty supported corpus.

Use that report to freeze the supported profile and select difficult positive examples with corresponding refuting terms. Preserve the required propositions and their final-image/source commitments. A producer may simplify or translate a proof only if the accepted result still establishes the required committed proposition and all necessary correspondence is checked. Dropping opaque bodies, making computational definitions opaque, trusting precomputed normal forms or removing required recursion cannot establish containment. A profile that excludes a required term must name it and the missing feature in the replan.

For each source component actually selected, freeze an immutable revision or versioned archive, read its own license and dependency terms, record the incorporation disposition in [THIRD-PARTY.md](../../THIRD-PARTY.md) if incorporation is proposed, and build the complete compatible tuple. Keep the CPP and FSCD editions of `logrel-coq`, their PartialFun dependency and the earlier guard repository distinct from current branches and the 2026 guard specification. Audit actual entry constants and helper theorems before constructing a large dependency on them. Paper-level claims and library import graphs do not satisfy that audit.

### Profile and metatheory decision

Choose the profile against both the exported corpus and already mechanized metatheory before widening the checker. The first comparison is the CPP/FSCD `logrel-coq` calculus, whose dependent functions, pairs, natural numbers, identity types and one universe have an executable checking development; it is a candidate for reuse, not a CIC containment result. Compare it with the required PCUIC subset and an eliminator-only encoding of the required recursion. Reject a candidate that cannot preserve a required proposition or whose translation, environment construction or computation correspondence remains unproved. Existing proof coverage is a selection criterion, never permission to discard the corpus that motivated the checker.

M6.2b-0's decision record names the object theory and judgment, universe levels and cumulativity, impredicative sorts, equality and eta rules, inductive/elimination forms, recursion and guard rules, admitted primitives, and the metatheory in which each required structural or normalization theorem is checked. For each property, name the instantiated theorem and audited assumptions, or mark the missing proof explicitly. Separate acceptance soundness, bounded termination, total normalization, logical consistency and corpus usability; none is evidence for all the others. A claim of support with an unspecified universe or guard policy fails the decision.

The selected MetaRocq interface has the missing premises enumerated above; this is the actionable obstruction, without a claim that no stronger theorem can ever be published. [Conversion certification](proof-reuse/languages.md#conversion-certification-without-normalization) distinguishes sound acceptance from normalization. A proof that the bounded checker accepts only derivable judgments does not prove consistency of its own ambient logic. R-06-014 separately grounds the checker binary in bootstrap evidence and supplies neither logical consistency nor normalization. A stronger metatheory used to establish consistency must be named; it is not silently discharged by reproducible builds or DDC.

An eliminator-only object calculus can avoid a general syntactic guard in that calculus. It still owes its eliminator metatheory, corpus translation and the refinement endpoint. Retaining PCUIC fixpoints, even when a producer spells them through well-founded combinators, retains the applicable guard predicate and preservation obligations. The seven fields cease to be obligations only if a checked change of judgment and representation removes their use; this is a reviewed alternative to the selected route, not a completed proof of its fields.

Set-theoretic models are not ruled out wholesale by Reynolds' obstruction to a particular interpretation of polymorphism. Lee and Werner's [proof-irrelevant model of CC with predicative induction and judgmental equality](https://lmcs.episciences.org/920) is a concrete counterexample to that blanket claim: it uses ZF with countably many inaccessible cardinals. Its calculus and assumptions are not automatically those of this profile, so it supplies neither an undeclared local axiom nor a qualification of full Rocq.

The September 2026
[con-leche consistency proof](proof-reuse/languages.md#con-leche-a-model-existence-proof-for-an-executable-lean-checker)
is a further comparison for M6.2b-0a: its accepted-environment model theorem
and byte-stream refusal corollary expose different boundaries, and both
retain an explicit set-theory premise. Use that separation when reviewing
the checkpoint's instantiated hypotheses and parser correspondence. It
supplies no CIC containment, local metatheory or bounded implementation
evidence and does not change the selected profile below.

#### The published profile and metatheory decision

This subsection is M6.2b-0's decision checkpoint. It fixes the object theory, judgment and profile the bounded checker is to decide; states the universe, equality, inductive, recursion and primitive policy against the corpus as measured rather than as described; names the metatheory each required theorem would be checked in, with the instantiated theorem or an explicit missing proof; compares the three candidate calculi against that measurement; and separates the five statements a checker route can establish. It satisfies none of the acceptance predicates above and gives M6.2b-0 no completion credit by itself. M6.2b-ii stays closed. It incorporates, pins, vendors and fetches nothing and reads no upstream licence, so [THIRD-PARTY.md](../../THIRD-PARTY.md) is unchanged by it and the cited sources keep the dispositions [the literature entries](proof-reuse/languages.md#bounded-cic-starting-points) record, including their unread licence texts.

**The measurement this decides against.** [run.py cic-corpus](../../tools/vos/cli/cic_corpus.py) generates the feature and dependency report the [corpus and source qualification](#corpus-and-source-qualification) step asks for, from Rocq over the objects the proof gate compiled in a lane, and writes it to the ignored `out/` directory with its source, exporter and prover identities, its replay instructions and a freshness verdict. Every figure below is that report's, taken over the 45 proof sources this checkout carries at `7dbe165793a6323ebd58a00f7807a9e6bc5001e3`, under the Rocq 9.2.0 pin, with the report's freshness verdict `current`. That verdict binds the passed proof receipt, the source digests and the lane's staging, and it does not bind object identity: the lane's `KernelInstance.vo` differed from the recorded run's object with 44 of 45 matching, a difference the exporter attributes to the `lia` certificate cache and carries as a fact rather than a verdict. The figures are readings of the compiled corpus and carry no acceptance verdict.

The dependency reader must refuse a report that names a declaration relying on unchecked sort eliminations, including when the diagnostic follows valid dependency entries. Preserve the locked prover's ordinary and wrapped output. [Rocq PR 22294](https://github.com/rocq-prover/rocq/pull/22294) adds the diagnostic to the shared dependency printer.

| Reading | Figure | The predicate that produced it |
| --- | --- | --- |
| Symbols | 11,689 over 45 modules: 10,652 constants, 718 constructors, 319 inductives | what `Search _ inside <module>` enumerates with both search filters disabled, which is the proof gate's own inventory query |
| Declared assumptions | 0 | no symbol's `Print All Dependencies` names an axiom or a section variable, the query walking `Qed` bodies |
| Opacity | 3,463 opaque, 7,189 transparent, 1,037 carrying no opacity | `About`'s opacity sentence; an inductive or a constructor carries none |
| Universes | 46 template polymorphic, 11,643 monomorphic, 0 quantified polymorphic | `About`'s universe sentence, read as its three distinct answers |
| Term reading | printed for all 11,689 | one query's captured output is bounded, and the 852 symbols of `MemoryPlan.v` and `WorkflowProfiles.v` exceed the exporter's 64 MiB default, so those two modules were read by separate runs at `--max-bytes 4294967296` and the term figures below are the three runs summed |
| Recursion | 468 declarations carry a `fix` binder, 5 carry two or more, 0 carry the `for` selector of a mutual block, 0 carry a `cofix` binder | token readings over the printed declarations; the exporter states the direction each over-approximates in |
| Elimination | 4,582 declarations carry a `match`, 1,569 carry a `match` head with an `as` or an `in` clause before its `return` | the same declarations |
| Primitives | 0 | no printed declaration and no closure member names the int63, float64, array or string families |
| Closure | 10,580 of 11,689 symbols reach at least one transparent constant, 1,109 reach none; 2,164 distinct constants outside the shipped modules are reached | `Print All Dependencies`, whose four headings split the transitive closure |
| Source vernaculars | 442 `Fixpoint`, 192 `Record`, 127 `Inductive`, 1 `Module`, and none of `Section`, `CoFixpoint`, `CoInductive`, `Axiom`, `Parameter`, `Primitive`, `Polymorphic` or `Cumulative` | the vernacular each sentence of the 45 sources opens with, which says what an author wrote and not what a proof uses |

**Object theory and judgment.** The selected object theory is PCUIC and the selected judgment is `Σ ;;; Γ |- t : T` at the flags M6.2b-i froze: `check_univs=true`, `prop_sub_type=true`, `indices_matter=false`, `lets_in_constructor_types=true`. The acceptance statement is the schematic `B_check` below, read at that judgment and at no weaker one. No smaller calculus is selected, for the reason the comparison names.

**Universe levels and cumulativity.** The profile admits the predicative `Type` hierarchy with algebraic levels and the constraint graph, the cumulativity `prop_sub_type=true` carries, and template universe polymorphism. Template polymorphism is a measured requirement rather than a convenience: 46 symbols carry it, `AdmissionPath.Build_Generation` among them, so a profile admitting only monomorphic universes refuses a constructor this corpus already compiles, while one admitting only quantified polymorphism implements a rule no symbol here uses. Cumulative inductive types are outside the profile: no symbol is polymorphic in the quantified sense and no source declares `Cumulative` or `Polymorphic`. Admitting either later is a profile change carrying its own metatheory, not a widening this decision preapproves.

**Impredicative sorts.** `Prop` is impredicative and `Set` is predicative, which is the pinned prover's default and the configuration this corpus compiles under. The apex statement needs the first and not incidentally: `ApexTheorem.T` quantifies `forall C : v.(Compartment) -> Prop` over a record `v : Vocabulary` whose `graph_permits` field has type `(Compartment -> Prop) -> Prop`, so the proposition is a second-order quantification inside `Prop` over a field's type. `prop_sub_type` is a separate rule from impredicativity and is retained at its frozen value, a change to it being a change of judgment.

**Equality and eta rules.** Judgmental equality is PCUIC conversion with cumulativity: beta, delta over transparent constants, iota, zeta, and eta for functions. Eta for records is outside the profile, no source declaring primitive projections, and admitting one reopens the conversion rules. Function eta is retained and is not removed by the encoding choice below, an eliminator-only calculus removing `fix` nodes and leaving eta where it was. Definitional proof irrelevance is outside the profile, no source declaring `SProp`. Propositional equality is the ordinary inductive identity type: no source spells `Equations` or a UIP setting, and the corpus's own uses of equality reach `eq_ind`, `eq_ind_r` and `eq_sym` in the closure rather than an axiom.

**Inductive and elimination forms.** The profile admits inductive families with parameters and indices, record types with projections, and dependent elimination with an annotated return predicate. The two readings agree on the size of that surface without being derived from each other: Rocq enumerates 319 inductive types with 718 constructors inside the 45 modules, and the sources open 192 sentences with `Record` and 127 with `Inductive`. Dependent elimination is not a corner of this corpus: 1,569 of the 4,582 printed declarations carrying a `match` carry an annotated head, so a profile with non-dependent case analysis alone checks none of those 1,569. Two readings are owed here and are not claimed: the report does not separate mutual inductive blocks from single ones, and it does not separate nested from parameterized occurrences inside a block. Both are positivity and elimination questions the guard work below depends on.

**Recursion and guard rules.** The guard has to cover single, possibly nested, structural fixpoints over those families. Across the printed declarations of all 11,689 symbols, 468 carry a `fix` binder, 5 carry two or more, and none carries the selector Rocq prints for a mutual block. Coinduction is outside the profile: no printed declaration carries a `cofix` binder and no source spells `CoFixpoint` or `CoInductive`, so the profile refuses corecursion by name, and that refusal is a case the checker owes a decision on rather than an assumption it may make. Every exclusion in this paragraph is a reading of printed text and not a kernel judgment, and the exporter states which way each token reading errs; a mutual block or a corecursive definition entering the corpus later is a profile change that this measurement is rerun against.

**Admitted primitives.** None, and this is the decision. No symbol's closure names an axiom or a section variable, and no printed declaration or closure member names the primitive int63, float64, array or string families. R-05-163's declared set stays empty and this decision adds nothing to it, which is what the checklist cell requires of M6.2b-0. The consequence for the checker is that the profile needs no axiom-admission mechanism and no primitive reduction rules for this corpus, and that admitting either later reopens the profile.

**Whether conversion is required.** The report's only conversion statement is negative: 1,109 of 11,689 symbols reach no transparent constant in the closure Rocq 9.2.0 prints. That closure walks bodies and not types, so the figure also counts symbols whose type alone reaches a transparent constant, which checking them can unfold, and is an upper bound on the symbols that cannot require delta reduction rather than their count (F-499). The locked Rocq 9.3.0 walks types as well. The remaining 10,580 reach at least one, which is necessary and not sufficient, a transparent dependency being usable at its name alone. Deciding the positive case means rechecking the corpus with those constants sealed and comparing the outcome, which is an owed experiment and not a figure this record may quote. The [conditional conversion-evidence experiment](#conditional-conversion-evidence-experiment-and-handoff) is gated on the result, so it stays unopened.

**The metatheory each required theorem is checked in.** Every row's local status is the same and is stated per row rather than summarized away: nothing below is instantiated, compiled or assumption-audited in this checkout.

| Property | The metatheory it would be checked in | Instantiated theorem and audited assumptions |
| --- | --- | --- |
| Confluence of PCUIC reduction | PCUIC, inside the selected MetaRocq tree | Missing proof here. No constant of that tree is compiled, instantiated or audited in this checkout, and this record instantiates none. |
| Subject reduction and validity | PCUIC, same tree | Missing proof here, on the same ground. |
| Type-constructor injectivity | PCUIC for the selected route; proved for MLTT in the FSCD development | Missing proof here. The published result is over its own calculus, and neither its transport to PCUIC nor its assumptions are established in this tree. |
| Positive soundness of conversion checking | the calculus the bounded checker is written over | Missing proof. The [independent trial](#independent-judgment-on-the-serialized-proofs) executes conversion on a restricted fragment. |
| Negative soundness of conversion checking | the same calculus | Missing proof, and the bounded route does not claim it: exhaustion refuses without establishing that the term is ill-typed. |
| Termination under the declared limits | the checker's own Gallina development, over a cumulative work account | Missing proof. R-06-015a's budget is a delivery parameter and supplies no termination argument. |
| Guard semantics and its seven preservation laws | PCUIC | Missing proof, and upstream the two subjects are axioms, `PCUICTyping.guard_checking` and `PCUICGuardCondition.guard_checking_correct`. |
| Weak or strong normalization of the profile | no mechanized metatheory is selected for it | Missing proof. MetaRocq states normalization as the `NormalizationIn` premise rather than proving it, and Coq in Coq proves strong normalization for CC without CIC inductives, which the measured 319 inductives put outside its reach. |
| Logical consistency of the logic the checker is proved in | a named metatheory stronger than that logic, which this record does not select | Missing proof. Lee and Werner's model is a concrete model of a different calculus in ZF with countably many inaccessibles, and R-06-014's reproducible build, DDC and RoT evidence grounds a binary rather than a logic. |
| Corpus usability under the declared budgets | measurement against the real corpus, not proof | Missing measurement. The nearest figure is that `MemoryPlan.v` and `WorkflowProfiles.v` print more than 64 MiB of declarations each under `Set Printing All`, which bears on the wire contract's envelope sizing and not on checking cost. |

**The three candidates against the measured corpus.**

| Candidate | What it already covers | What the measurement needs and it lacks | Verdict |
| --- | --- | --- | --- |
| The CPP and FSCD `logrel-coq` calculus | a mechanized MLTT with dependent functions and pairs, natural numbers, identity types and one universe, an executable fuelled checker, and the separation of positive soundness from termination | impredicative `Prop`, the cumulativity the frozen flags carry, 319 inductive types with 718 constructors by the kernel reading and 192 `Record` sentences by the source reading, template polymorphism on 46 symbols, and the 2,164 distinct constants the closure reaches outside the shipped modules | **Rejected by name: it cannot preserve `ApexTheorem.T`.** That proposition quantifies over `v.(Compartment) -> Prop` for a record `v : Vocabulary` whose `graph_permits` field is `(Compartment -> Prop) -> Prop`, so it is a second-order quantification inside an impredicative `Prop` over a field's type, and a predicative one-universe calculus receives it only through a translation that changes what is proved. Retained as the method reference it already is. |
| The required PCUIC subset | everything the measurement finds, at the frozen flags and the judgment M6.2b-i inventoried | the guard predicate and its seven preservation laws, both normalization families or a proved bounded replacement, and the native assumption audit of the instantiated entry constants | **Selected.** Its obstruction is the one M6.2b-i already names, and it is an unmet obligation rather than an expressiveness gap: no required proposition needs restating to reach it. |
| An eliminator-only encoding of the required recursion | it removes the syntactic guard from the object theory, there being no `fix` node for a guard predicate to range over | the recursion to be translated is not confined to the 45 shipped sources, the closure reaching 2,164 distinct constants outside them, and each translated proof owes a correspondence theorem against the proposition it was admitted for | **Rejected as the near-term route and retained as the reviewed alternative.** It preserves the required propositions only if that translation is proved to, and nothing here proves it. This prices it as eliminator metatheory plus a corpus-wide translation and its correspondence, against seven preservation laws over recursion the measurement finds simple enough to specify. It is not a claim that the encoding cannot be made to work. |

**Whether eliminators remove the guard interface or encode recursion inside it.** Both sentences are true of different things and the decision needs them apart. An eliminator-only calculus removes the interface: with no `fix` node, `GuardChecker` and the seven `GuardCheckerCorrect` fields have nothing to range over and stop being premises of its typing judgment, because the recursion is encoded inside the eliminator's own iota rule and its termination argument is discharged once per inductive block by positivity rather than once per definition by a syntactic test. It does not remove the obligation: the corpus is fixed, so each recursive definition has to be re-expressed as an eliminator application and each re-expression proved to establish the same proposition. The seven fields are therefore replaced by an eliminator metatheory and a translation correspondence, not deleted. Retaining PCUIC fixpoints keeps the fields, and spelling a fixpoint through a well-founded combinator is not a re-expression: it is still a `fix` node to the kernel.

**Five statements, separated.** None of them is evidence for another, and today's answer to each is its own.

| Statement | What would establish it | What is established today |
| --- | --- | --- |
| Acceptance soundness | a closed proof, over every input the algorithm accepts and not over a fixture set, that acceptance implies the PCUIC judgment at the frozen flags | The independent judgment has no such proof. |
| Bounded termination | a proof of termination under the declared step and working-set budgets, with refusal on exhaustion and monotonicity in each budget, over a cumulative work account rather than a recursion-depth fuel | Nothing. The budgets exist as R-06-015a's delivery parameter and prove no termination. |
| Total normalization | a proof that every well-typed term of the profile normalizes | Nothing, and the selected route does not attempt it. |
| Logical consistency | a model or a normalization argument in a named metatheory stronger than the checker's own logic | Nothing. Bootstrap evidence under R-06-014 grounds the checker's binary and is not an argument about the logic. |
| Corpus usability | a demonstration that the required corpus members check within the declared limits | Nothing. The measurement above sizes the corpus and does not check it. |

**What remains before broad implementation.** The [independent trial](#independent-judgment-on-the-serialized-proofs)
checks the sealed-constant comparison and serialized neighbors on one closure.
Qualification still needs the mutual and nested inductive reading, containment
of the exported terms, the serializer bridge and the native transitive
assumption audit of the instantiated soundness theorem.

### Partial-checker proof obligations

The candidate reference checker has explicit success and refusal outcomes, with exhaustion distinguishable from a demonstrated type error during qualification. Both refuse admission. Exhaustion establishes only that checking did not succeed within the declared limits; it does not establish that the term is ill-typed. The intended soundness shape is schematic, not a declaration of an implemented constant:

```text
B_check(limits, profile, environment, term, expected_type) = Accept
  implies profile containment, a valid environment,
          and environment ;;; [] |- term : expected_type
```

The judgment is the selected PCUIC judgment with the frozen flags, universes and proved guard instance. Prove acceptance soundness for every input the algorithm accepts, not only for the fixture corpus. Prove every structural premise used by the conversion argument, such as injectivity and reduction preservation, in that same profile without undeclared assumptions. Preserve validity while constructing each environment prefix and its extensions as well as at the final term. If the new algorithm avoids the total checker's two normalization arguments, its replacement theorems must establish these obligations directly; neither a timeout wrapper nor fuel passed to a helper supplies the existing `NormalizationIn` arguments.

Prove termination under the declared limits, refusal on exhaustion, and monotonicity: increasing either resource budget with the input and profile fixed cannot turn acceptance into refusal. A fuel argument that bounds recursion depth alone is insufficient for the total checking-step budget. Use a cumulative work account across recursive branches or an explicit transition machine; charge traversals, substitutions, comparisons and environment operations, and bound intermediate term growth. The Gallina cost model must expose operations whose concrete costs M6.2b-ii can refine, including parsing and arena allocation under the wire contract. Demonstrating that required corpus members fit their declared limits supplies finite usability evidence; it is not completeness for all well-typed CIC terms.

### Guard scope and the first checked example

Choose the least expressive guard profile that covers the required exports, using the guard literature's feature decomposition. Define its semantic predicate separately from the executable test and prove their required correspondence, including the abstract environment's guard field. Discharge all seven preservation laws listed above, with their actual preconditions. In particular, a conservative syntax test is not automatically preserved by substitution or reduction. Neither fuel nor a guard that accepts everything fills this obligation. If simplifying to eliminators changes the calculus or representation, prove its correspondence before treating it as the selected PCUIC route.

Before broad implementation, close one difficult real recursive proof with dependent elimination and retained conversion, its environment construction, and corresponding refuting terms under the candidate checker. Add malformed references, inconsistent universes, unguarded recursion and at/below/above budget cases; select guard regression cases from the retained features and the literature's documented failures. Require native transitive assumptions of the actual instantiated soundness constant, plus explicit evidence that the positive example inhabits its hypotheses. Differential comparison with the native Rocq checker can locate disagreements, but cannot replace the theorem. An AST-only experiment does not satisfy the serialized fixtures below; record that remaining bridge explicitly. This checkpoint controls whether to widen the implementation and does not complete M6.2b-0.

M6.2b-0a separately prices this decision inside the foundation's existing budget.
It first establishes the reusable reference byte interface: canonical bounded
decoding, ordered committed-environment construction, and cumulative work and
working-set accounting for the checkpoint's supported profile. Prove correspondence
from the source-exported term, expected proposition and ordered environment through
the actual serializer to their decoded forms; source-export identities alone do
not establish that bridge.
Freeze the encoding, decoder, serializer, profile and cost-model source identities
with the fixtures. M6.2b-0b extends and qualifies those same artifacts across the
required corpus, and M6.2b-ii refines their accepted interface into C. A temporary
reader with a separate encoding or cost model would not supply this handoff.
Its accepted evidence contains actual serialized positive and refuting inputs,
including the real recursive/dependent case and a paired conversion experiment.
Accept the original exported proof and environment at sufficient resource bounds;
seal selected computational constants needed by that proof, then refuse the same
proof specifically because the required conversion is unavailable. Restore the
original environment and recover acceptance. Each variant has its own coherent
environment commitment; a stale identity, malformed encoding or exhausted budget
does not supply the sealed control's rejection. Bind each input and its ordered environment to the source export,
profile, candidate checker and instantiated soundness entry. Record the native
transitive assumption closure of that entry, its concrete hypothesis witness,
and the first intended rejection for each malformed or ill-typed neighbor. The
resource cases distinguish type rejection from work/arena exhaustion, with
acceptance at a sufficient bound and refusal below the required bound; both
outcomes preserve the committed proposition and environment. Unknown or failed
premises are a refused checkpoint, not permission to drop the difficult case.

Publish a continue or refuse/replan verdict before M6.2b-0b opens. Continue
requires the complete checkpoint evidence and a reviewed remaining scope within
that child's estimate. Refusal names the missing theorem, serialized bridge,
corpus feature or resource obstruction and its owner; widening needs a new scope
decision. M6.2b-0b still owes all foundation laws and complete required-corpus
qualification. A checkpoint pass supplies neither that qualification nor
M6.2b-ii's native implementation, so the latter remains gated until both
foundation children are accepted.

### Conditional conversion-evidence experiment and handoff

If measured conversion work dominates the corpus, compare bounded execution with producer-supplied reduction or conversion evidence on the same terms. This is a local design experiment, not a result supplied by the cited papers. An untrusted producer may propose steps; the admitted checker must validate each rule, substitution, universe condition and environment reference and prove the resulting conversion judgment. Charge evidence bytes, replay work and intermediate storage. Tampered or truncated evidence refuses. Do not accept an asserted normal form or an external verdict. Retain this route only if it improves measured total cost and its canonical encoding and soundness bridge fit the reviewed scope; otherwise keep the direct bounded route. Any new wire form requires a reviewed update to the wire contract before implementation.

The handoff is the frozen executable reference checker, proved profile and guard laws, closed replacement proof or both normalization families, native assumption receipts, real accepted/refused corpus fixtures and the qualified canonical decoding, serializer/environment correspondence and cumulative-resource interface. Qualification is renewed on those actual inputs. M6.2b-ii supplies their GC-free C representation and refinement, including concrete bounded work-stack and bump-arena costs, memory safety, zeroization and CompCert-C execution. It consumes the foundation's byte contract rather than defining a second reader contract. A source port, library extraction facility or successful fixture alone supplies none of these proofs. If the first example or full corpus exposes missing premises or an unaffordable bridge, record the exact obstruction and revised scope/price; M6.2b-ii stays closed.

### Research boundary for certificate and checker cost

The survey's [NP versus coNP](../background/open-math-conjectures.md#np-versus-conp-and-short-propositional-proofs)
and [p-optimal proof-system](../background/open-math-conjectures.md#a-p-optimal-propositional-proof-system)
entries inform the unfinished M6.2b-0/M6.2b-ii certificate comparison. They supply
no normalization, guard law, serialization theorem or local polynomial bound.
The restricted 2026 propositional lower bounds do not establish a lower bound
for this checker or its real exported corpus. The [arithmetic hierarchy result](../background/open-math-conjectures.md#vp-versus-vnp-and-the-arithmetic-hierarchy)
concerns the size of circuits computing polynomial families. To transfer a
superpolynomial circuit lower bound to certificate length, exhibit a family
of true statements of size polynomial in the same parameter, each with an
accepted certificate. Show that **any** such certificate yields a circuit
for the hard polynomial over the same field, of size polynomial in the
parameter and certificate length. Then polynomially short certificates
would contradict the circuit bound. Encoding circuits as certificates alone
leaves open the possibility of shorter proofs by other means.
Finding a proof, its encoded length, translating it, and checking it remain separate costs.

The [Birch and Swinnerton-Dyer export](../background/open-math-conjectures.md#birch-and-swinnerton-dyer-rank-conjecture)
contains separately checked claims in one environment. FreeHold tests two
ways a proof could be credited to the wrong claim. The [native wire differential](#native-wire-differential)
checks the proofs of `nat_leb_refl` and `nat_leb_trans`, then exchanges the
proofs while holding the expected types fixed. The [module admission model](../hardware/immutable-module-admission.md#required-distinguishing-cases)
instead exchanges receipts after checking, with identical evidence payloads.
The first tests typing. The second tests the host's use of the verdict.

For the bounded checker's [serialized fixtures](#bounded-wire-and-arena-contract),
repeat the proof exchange on nonconvertible propositions in the same committed
environment. Both original pairs must pass. Give each crossed pair a well-formed
envelope, valid commitments and sufficient resources so that refusal isolates
the type mismatch. Qualification of the bounded checker remains open. The
size of the Lean export gives no bound on its arena.

The [number-field proof](../background/open-math-conjectures.md#birch-and-swinnerton-dyer-formula-over-number-fields)
separates agreement among admissible choices from showing that a particular
object qualifies. Apply that distinction to [serializer correspondence](#guard-scope-and-the-first-checked-example).
Two readers could reproduce the same bytes even if the writer mistakenly
sealed a transparent definition. In the [recursive fixture](#isolated-prefix-replay),
trace the availability of `Nat.leb` from the source through both committed
prefixes. Its body is present in both. Only the original makes it available
for conversion. A check of the body alone would miss the difference.

The survey's September proof-complexity-generator conversion starts from an
assumed hardness property; its restricted applications retain their stated
assumptions. It supplies no unconditional certificate-size or arena lower bound
for this PCUIC profile. The p-optimality oracle results concern relativizing
arguments, not an independence theorem for the admitted logic. Neither result
changes M6.2b-0's missing premises or prices the local checker: a proposed format
still needs the corpus comparison and sound reconstruction below.

If an alternative certificate system is proposed, first freeze its judgment and
prove translation/replay soundness into the same committed proposition and
environment. Compare total evidence bytes, conversion work and peak arena use
on the retained positive/refuting corpus, including malformed translations and
budget exhaustion. This is an optional route within the conversion-evidence
experiment, not a claim that a universal efficient translation exists. A smaller
certificate which assumes a conversion result has not met that experiment.
Likewise [P versus PSPACE](../background/open-math-conjectures.md#p-versus-pspace)
or a time-to-space simulation supplies no concrete resource proof for PCUIC.

[Pyrosome's verified e-graphs](proof-reuse/languages.md#pyrosome-verified-e-graphs-reflective-equality-saturation-for-modular-compiler-proofs)
supply a concrete Rocq-native data point on the trade-off between reflective
verified procedures and producer-supplied proof witnesses: proving an egglog-style
saturation procedure sound inside Rocq removes per-run certificate generation for
build-time compiler proofs, at the cost of shifting search time and memory into
kernel reduction (~800 s and 6.4 GB peak RAM recorded on `PolyCompilers`, using
`vm_cast_no_check`). In FreeHold, heavy reflective saturation belongs off-device
at build time, whereas the on-device M6.2b-0 checker retains bounded PCUIC
conversion or compact, canonically encoded producer witnesses verified within the
bump-arena and cumulative step budgets ([resident working-set limits](../performance/toolchain-residency.md#research-leads-for-bounded-resident-passes)),
and [`TAL-003`](../languages/typed-assembly-language.md#1-what-the-language-is)
excludes all search, unification and open-term reduction from the separate
`CHERI-TAL` checker.

The partial-checker soundness and cumulative-work obligations above remain the
entry conditions for the implementation refinement.

## Bounded wire and arena contract

The proposed checker input is one immutable envelope containing: format and checker-profile versions; the artifact, source-closure, Sail, specification and theorem-environment commitments; the generation's closed step and working-set numerals; the closed expected proposition; and one serialized term with its ordered global declarations and universe data. Every commitment is checked before a verdict is bound to the candidate image. A claim supplied by the candidate is not itself evidence that the expected proposition is the required tier theorem.

The candidate wire language is a canonical, length-delimited encoding of the selected PCUIC constructors: bound indices, sorts and universe instances, products, lambdas, let bindings, application, references to declared constants and inductives, constructors, cases, projections and structurally guarded fixpoints. Names use a declared byte encoding; constructor tags, declaration order, binder annotations, relevance, universe constraints and all argument-list lengths have one accepted representation. Integers use minimal unsigned encodings except explicitly signed universe offsets. References designate already available declarations or the enclosing mutual block, never host pointers. Unknown tags, unresolved variables/evars, undeclared primitives, opaque proofs absent from the committed environment, noncanonical encodings, duplicate names, trailing bytes and invalid indices refuse. Coinduction, primitive floats, arrays and strings are outside this proposed first subset. This is a contract for a future reader, not a claim that current emitted proofs all fit it; closing that containment obligation requires the real exported proof corpus.

The generation declares maximum envelope bytes, term nodes, nesting, global declarations, names, universe levels/constraints, indices and numerals, plus total checking steps and arena bytes. Check lengths and arithmetic before allocation or traversal, including multiplication and alignment overflow. Parsing, environment construction, type checking and conversion all consume the declared budgets. Exhaustion returns refusal with the artifact unadmitted. Reducing either budget cannot enlarge acceptance. A bound is a delivery parameter, not a replacement for a typing or normalization premise.

Use one bounded bump arena for one complete term check, with an explicit bounded work stack. No general allocator, collector, retained pointer or partial derivation escapes. On success, failure, malformed input or exhaustion, copy only the fixed verdict and its input commitments into the output record, then wipe the entire arena before reuse. The capability boundary is read-only candidate/certificate/profile and write-only verdict, with no access to content-store or transactor authority. Initialization, allocation, wipe and failure paths require concrete memory and zeroization proofs. This contract neither changes TAL's separate canonical one-pass reader nor borrows its linear complexity bound for CIC conversion.

Positive fixtures must serialize a closed identity/application, a dependent product and its application, a valid inductive elimination, and a guarded recursive proof from the required real corpus. Negative fixtures must cover an ill-typed application, invalid binder/reference, inconsistent universes, an unguarded fixpoint, unknown/duplicate/trailing encoding, wrong commitment, and each budget boundary at, below and above the required cost. The native differential below exercises these shapes on a selected proof. The bounded PCUIC candidate must independently check them.

### Native wire differential

Run `python tools/run.py cic-corpus wire` to reproduce the
[native replay](../../tools/vos/cic_wire.py#replay) in a private guest directory.
It compiles [ProofSupport](../../proofs/ProofSupport.v#nat_leb_trans) and
uses the [constructor API](../../tools/cic-wire/fh_cic_wire.ml) to export
`nat_leb_trans` from the compiled object, including its opaque proof body.
The command leaves the proof workspace and receipt untouched. It prints
the SHA-256 build identity over the switch name and hashes of the proof,
plugin, independent checker, credit client and driver sources, Rocq and OCaml
compiler executables, standalone checker executable and compiled proof object.
It also prints BLAKE2b-256 identities for the original and sealed envelopes
and their environments, the [larger proof export](#independent-serialization-and-opaque-dependencies)
and the complete set of named control inputs.
Regenerate in the pinned switch to inspect the current bytes and charges.

The `FreeHold-CIC-native/2` diagnostic envelope frames the build identity,
environment commitment, ordered declarations with projected universe
constraints, proposition and proof. Strings use length-prefixed bytes.
Lengths, tags and indices use minimal unsigned base-128 integers. The
postfix reader uses an explicit operand stack. Each native reader compares
decoded declarations, proposition and proof with the compiled source and
checks exact re-encoding. The independent reader receives only the bytes
and expected identities.

The proof contains dependent elimination and reaches structural recursion.
The control changes only the availability of `Nat.leb` for conversion.
After checking its body, the native prefix withholds the definition.
The unchanged proof must fail typing under this separately committed
environment and pass again after the original bytes are decoded.
The replay also applies a dependent identity, swaps two independently
checked proofs, and requires distinct refusals for a bad application,
non-decreasing recursive call, inconsistent universes, altered commitments
and malformed frames, operands, references and declarations.

#### Isolated prefix replay

The [driver](../../tools/vos/cic_wire.py#_isolated) starts a second Rocq
process with `-noinit` and loads only the plugin. It passes the original,
sealed and addition proof digests separately from the files. Replay checks
that every decoded global is absent from the process environment, rebuilds
each prefix from an empty kernel environment and returns the identities to
the driver. Only the availability of `Corelib.Init.Nat.leb` may differ
between the first two inputs. For both
the native default `indices_matter=true` and the selected profile's
`indices_matter=false`, the process requires the original and restored
proofs and the addition proof to pass and the sealed proof to fail at
conversion. A successful command reports `isolated=passed`. The files stay in the private trial
directory until cleanup.

The format admits unaliased file-qualified names, global universe levels
identified by library and ordinal, and a separate template scope for each
family. It covers finite single inductives with explicit parameters and
syntactic arities. A template binds level variables to global defaults.
Template qualities, local constraints, records, mutual blocks, section
variables and quantified universe polymorphism are outside this trial.
Earlier declarations are visible in a new entry. While reading a constructor
type, the enclosing family is visible as a type only.

The reader derives the number of indices and constructor arguments and
binders from products and local definitions. Each postfix operand tracks
the minimum number of surrounding binders it needs. The reader subtracts
the binders introduced for each child before taking the maximum. This
distinguishes a case predicate from its discriminant and gives each branch
its own scope. The shared reader compares each subtree's closure decision
with Rocq before considering reuse. Generated controls exercise each child
at its scope limit and one index beyond it, using the actual case shapes.

The native oracle checks every definition before adding it to the prefix.
For each inductive it recovers the shared parameter context, converts
self-references to the local family binder and invokes the kernel's
inductive checker. Only the checked packet can enter the prefix. Its
types, template defaults and case dimensions must match the decoded data.
Controls with fresh commitments cover duplicate names and levels,
premature references, an unbound template level and changed constructor
parameters. Changing the successor type to `(nat -> nat) -> nat` must reach
the kernel's strict positivity refusal.

#### Cumulative work on the recursive proof

The trial selects every binary application of `Nat.leb` from the compiled
proposition and its proof. It closes each occurrence with small natural
numbers in place of free de Bruijn indices. These are independent local
instances. No claim about satisfaction of the surrounding hypotheses follows
from substituting the numbers. Native Rocq checks each instance and computes
its Boolean result. A separate evaluator traverses the two decoded terms
in order, looks up the actual transparent definition in the decoded prefix
and reduces the corresponding calls. It handles functions, local bindings,
the structurally recursive comparison and its natural-number cases.
The two result sequences must agree, include both Booleans and detect a
changed answer. Sealing the definition must refuse at lookup.

One ledger prepays parsing, prefix storage and repeated conversion. It
charges bytes, nodes, children, declaration and level lookups, each scan,
function entry, argument and local environment traversal. It reserves
storage for closures, bound values and intermediate results before creating
them. Arena charges include a clearing allowance for each occupied word.
Dropping temporary header storage restores space without refunding work.
The model bounds the postfix operand stack and the depth of the conversion
traversal against the same stack limit.

Each reader reports `decode` for the full input, `pass` for one traversal and
`work` for decoding once and traversing twice. `sealed` counts work through the
sealed refusal. The driver checks that the second pass consumes the same
amount as the first. The plugin exercises exact demand, one above it and
one below each independent limit on decoding, successful and refused
conversion and repeated conversion. Two passes that each fit alone must
fail in the second pass when their shared allowance is one tick short.

To check the accounting proof, supply the unmodified
[reviewed HoldFast resource laws](../../THIRD-PARTY.md#used-by-the-build-not-conveyed).
Use a guest path on Windows.

```console
python tools/run.py cic-corpus wire --credit-laws PATH
```

The [driver](../../tools/vos/cic_wire.py#_check_credits) checks the source
digest before compilation. For each reader it instantiates the
[credit client](../../tools/cic-wire/Trial.v#paid_trial) with the measured
decode, pass and total numerals. `credit_split` composes the two passes and
then the decoder with those passes. `credit_soundness` bounds their sum and
rules out a derivation one unit short. Each instance requires an empty
native assumption report and kernel rechecking. Only this arm reports the
external law and generated client digests. The theorem takes the phase
charges as inputs. Proving that every operation is covered by those
charges remains a separate obligation.

#### Independent judgment on the serialized proofs

The same command builds a [standalone OCaml checker](../../tools/cic-wire/bounded.ml)
with the standard library alone. The [driver](../../tools/vos/cic_wire.py#_independent)
passes the build, control set and each full envelope commitment
separately from the files. The checker compares the sorted names and digests
of its fixtures with the exporter's commitment. All three native readers
must agree on that commitment. No inferred types, reduction traces or
imported declarations cross into the independent process.

The postfix decoder checks frames, integer minimality, reference order and
scope, including the separate motive and branch binders. The checker
compares the complete arities and constructor types of the natural number,
Boolean, equality, truth and falsity families against their schemas. It
checks each definition before making it visible. Even a sealed definition
must have a well-typed body. Conversion unfolds available definitions and
reduces applications, local definitions, cases and structural recursion.
The guard tracks the first natural argument and its predecessors by binder
level. A predecessor of the other argument fails just as a reconstructed
successor does.

The trial checks [transitivity](../../proofs/ProofSupport.v#nat_leb_trans)
and [reflexivity](../../proofs/ProofSupport.v#nat_leb_refl) in the same
prefix. Exchanging their proofs must fail the final type comparison.
Sealing `Nat.leb` must fail conversion within the unchanged proof.
Restoring the original bytes must reproduce success and the original
charges. A separate spoiled sealed body must fail declaration typing.
The other controls cover closed and dependent identity applications,
an ill-typed argument, premature and malformed references, an altered
constructor parameter, a negative recursive occurrence, inconsistent
levels, noncanonical integers, frame and operand errors, and changed
commitments.

`judgment_parse` charges decoding and validation of the environment and
decoding of the proposition and proof. `judgment_serialize` charges
reconstruction and comparison of the bytes. `judgment_prefix` adds those
two charges. `judgment_pass` charges one check of
the proposition and proof. `judgment_work` includes the prefix and two
passes under one ledger. `judgment_arena` counts abstract bytes including
intermediate terms and `judgment_stack` counts peak operand slots or
judgment depth. `judgment_sealed` charges the sealed run through refusal.
Each fixture must reproduce its result at and above measured demand.
Reducing any used limit by one must fail on that resource. Two runs
sharing a ledger must refuse when one work unit short in the second run.
The `opaque_` fields report the corresponding successful charges for the
addition proof and its own prefix. The optional credit client instantiates
`paid_trial` separately for each independent prefix and its two passes.
It checks the native assumptions and kernel verdicts of those instances.

**M6.2b-0a remains open.** This fragment restricts global universes to
levels strictly above `Set` with non-strict comparisons among those levels.
It fixes the family schemas and supports equality's template through its
type argument. It omits general
universe graphs, arbitrary inductives, function eta and nested recursion.
Both the native oracle and the standalone checker reconstruct the bytes.
The abstract ledger excludes OCaml runtime overhead and concrete wiping.
M6.2b-0a-ii still needs replay under the locked switch, serializer and
environment correspondence to PCUIC, proven cost coverage and the
instantiated soundness theorem with assumption and witness evidence.
No installed artifact or generation receives a verdict. The
[offline consumer](../implementation/contracts/production-admission.md#offline-cic-consumer)
still needs those proofs and bindings before it can apply this account.

#### Independent serialization and opaque dependencies

The [standalone checker](../../tools/cic-wire/bounded.ml) serializes its
decoded declarations, proposition and proof under the same cumulative
limits. The writer fills a single bounded output buffer backwards. It emits
each postfix header before the children in reverse order and computes each
length from the space used. It recovers n-ary applications from the left
edges of the binary application tree. Only the expected build identity,
buffer size and decoded values enter this writer. It recovers binder names,
case styles, constructor references, template defaults, opacity and sealing
and computes a fresh commitment over the reconstructed environment.
The checker requires byte equality before the final judgment, including
on the sealed input. Changing a decoded binder name or seal bit must fail
the comparison. Exhaustion during reconstruction also refuses the proof.

Global levels use descending ordinal order, breaking ties by the library
path read from its final component back to the first. `Set` comes last.
Constraints use ascending relation, left and right level order. Reversing
either order must fail even with a fresh environment commitment. Before
forming the transitive closure of the non-strict comparisons the checker
prepays the full cubic loop and reserves the square matrix. Withholding
these comparisons makes the addition proof fail conversion. The native
kernel and the standalone checker must agree on that refusal.

Recompute the exact declaration order of each full export from its
proposition and proof. Follow all dependencies in first-use order, visiting
each declaration's types and bodies before recording its slot. Include
opaque bodies, family arities and constructors. Account for every global
level. Exchange two independent families and rebuild the references and
commitments. The kernel must still accept the proof, while the order check
must refuse it. The secondary probes that intentionally use a shared
prefix can omit dependencies from their own terms.

Use the [native exporter](../../tools/cic-wire/fh_cic_wire.ml) to select
[addition monotonicity](../../proofs/ProofSupport.v#nat_leb_add_mono)
with its own ordered closure. Check the actual opaque dependencies before
using their types. Require both readers to refuse a changed opaque proof
body at declaration checking and recover on the unchanged export.
Run these controls with `cic-corpus wire`. They check the selected bytes
and costs. The general serializer theorem, PCUIC correspondence and the
instantiated soundness judgment remain with M6.2b-0a-ii.

### Byte-backed term comparison

Q48g's native comparison uses one header grammar over the identical
diagnostic envelope and ordered dependencies. The command above replays the
original, sealed, restored, malformed and budget cases under each of these
representations.

- `stored` keeps the decoded header and references to the children.
- `indexed` keeps the checked header byte range and child references.
  Every access reparses the header inside its original frame and checks
  exact consumption and arity. An out-of-frame offset or changed child
  count refuses.
- `shared` adds a bounded table cleared between term frames. A backward
  reference can select only an earlier complete closed subtree of the same
  frame. A bucket match needs disjoint, identical bytes and native term
  equality. An open term keeps its own entry even on matching bytes.
  Repeated occurrences still pay for traversal and conversion. The
  conversion pass must cost exactly as much as the unshared indexed pass.
  Controls cover self-reference, overlap, differing bytes and a seeded
  table hit for an open index whose binder could differ.

`wire` measures the entire envelope. Each reader's `arena` includes that
input, the prefix, the node representation, child references, any sharing
table, temporary headers and accumulated conversion allocations. `stack`
records peak slots. `bytes` adds the two peak allowances using the trial's
fixed slot size. These are abstract representation charges. Each reader
also builds native terms for validation. OCaml heap use, native
type inference, universe graph operations, kernel reduction and actual
memory wiping are outside this measurement.

On the [recursive fixture](../../proofs/ProofSupport.v#nat_leb_trans) the
stored reader used the least work. Indexing reduced the modeled working
set, and closed-node sharing reduced it further at additional decode cost.
Retain the current format. Choosing a resident representation still needs
the checkpoint's complete committed environment, qualified judgment,
serializer correspondence and concrete storage costs.

Only the internal index reuses nodes. An encoding with wire references would
need a canonical sharing policy proved in the serializer and decoder, a
check of the binding and typing environment at each use, and charged
expansion even for unmaterialized occurrences. Compare complete envelope
and resource costs before selecting any wire change.

## Refinement endpoint and owner disposition

M6.2b-ii must provide a closed theorem over a named CompCert-C program `C_check`, a frozen bounded abstract checker `B_check`, a canonical decode relation and a concrete representation relation. For every input byte string, declared limits, committed environment/proposition and admissible initial memory satisfying that relation, every C execution terminates within the accounted resource bound, accesses only the permitted regions, returns the same acceptance/refusal decision as `B_check`, preserves all framed memory, and leaves the arena wiped. C acceptance implies successful canonical decoding to the same committed proposition and environment, a valid PCUIC judgment under the admitted assumptions, and the certificate-to-final-image/source binding required by admission. Malformation or either budget exhaustion cannot admit. The theorem must relate the actual result bytes and failure record, not an abstract `bool` detached from the program. CompCert compilation, assembly, linking, image construction, target refinement and bootstrap/DDC/RoT evidence remain their existing owners' joins.

| Missing prerequisite | Owner and price boundary |
| --- | --- |
| Guard semantics, a correct executable guard, and its seven preservation laws | M6.2b-0, **Establish the bounded CIC foundation**, has separately priced checkpoint and completion children M6.2b-0a and M6.2b-0b in the [checklist](../../PLAN.md). The completion lane consumes the accepted checkpoint. Those cells own the unchanged combined planning range, independently of M6.2b-i's source disposition and M6.2b-ii's conditional native connection. |
| Both normalization families, or a proved replacement partial checker | Included in the same foundation children, over a fixed subset containing the real required proofs, with no enlargement of R-05-163. Their estimate is uncertain implementation planning, not a promise to prove general CIC normalization within it. Corpus or foundation requirements beyond the selected route require a reviewed replan or an explicit refusal. |
| Fully instantiated checker/dependency audit and actual exported-term subset containment | Qualification must be renewed on the changed source and its real constants after the preceding foundation is supplied. The current negative disposition does not preapprove another checker or subset. |
| Canonical bounded decoding, committed-environment construction, actual serializer correspondence and cumulative-resource interface | M6.2b-0a establishes these for its serialized checkpoint; M6.2b-0b completes their proofs and required-corpus qualification using the same versioned source artifacts. An interface or subset change renews affected fixtures and evidence; a missing bridge or wider corpus requires the foundation's reviewed replan. |
| GC-free C representation, concrete work-stack/bump-arena costs, memory safety, wiping and execution refinement | M6.2b-ii's existing conditional engineering boundary consumes the fully qualified reference byte/resource interface and checked premises. A missing serializer theorem returns to the foundation owner; any resulting change to the native refinement scope reopens this price, as its checklist cell requires. |
| CHERI memory, primitive, lowering and target-image foundations | Reuse Q2c's reviewed ownership and existing compiler/admission joins. Its [foundation map](../hardware/cheri-foundation-map.md) already records unpriced missing concrete laws; this qualification does not claim to supply them. |

No guard, normalization, extraction, frontend or foreign-runtime assumption is added to the register. Peregrine remains the inventory's unqualified lead: its inherited MetaRocq components and running extraction route do not supply this local byte-reader or CompCert-C theorem. The rejected source disposition completes the authorable qualification result while the named positive implementation prerequisites remain open.

M6.2b-0a starts from the immutable tuple, this premise inventory and the actual exported proof corpus. M6.2b-0b consumes its accepted checkpoint and reference byte/resource interface and completes the supported profile, executable guard and all preservation laws, the two normalization families or a proved bounded partial replacement, serializer/environment/resource correspondence, and native assumptions for every instantiated entry constant. Full acceptance requires concrete positive/refuting terms across the required corpus, checked computation where retained definitions depend on it, and no undeclared assumptions. A route that cannot meet these obligations must return a precise refusal and revised scope/price; it does not release M6.2b-ii. Both children remain open; neither the source's negative qualification nor a checkpoint decision completes the foundation.
