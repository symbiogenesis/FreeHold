# Protocol, attestation and transparency proof sources

This research inventory maps external proof artifacts to the current [requirements register](../../requirements-register.md), [crown jewels](../crown-jewels.md) and [implementation plan](../../../PLAN.md). Entries identify the inspected editions. External proof replay and the bridge to each platform requirement remain separate obligations.

The strongest immediate starting points in the platform's language are Cerisier's local-attestation contract and Cryptis's resource-aware authentication proofs. The radio artifacts supply unusually concrete symbolic specifications, attack witnesses and patched variants. They still require the formal-to-formal transcription and Lustre refinement prescribed by R-12-043b through R-12-043f. Q22b and Q22c retain ownership of selecting the actual witness and attestation-session constructions. No source below is an exact drop-in for the project's current types and assumptions.

## Research handoff for future communication proofs

Q23d's schedule admission, Q23g's endpoint and Q23h's rate qualification are the prospective consumers of the [log-rank](../../background/open-math-conjectures.md#log-rank-conjecture) and [Li-Li](../../background/open-math-conjectures.md#li-li-undirected-multiple-unicast-conjecture) survey entries. This is non-normative guidance for a future matching workload or topology; neither conjecture is an assumption in the existing ensemble statements, and neither result changes the [link contract](../../hardware/ensemble-link-contract.md).

For log-rank, first identify an exact Boolean predicate on separately held inputs and its real communication-matrix rank. For a chosen rank, evaluate Cogentic's explicit bound or recover the constants in Song and Zhang's cube-root bound or Luo's December subpolynomial `exp(O(sqrt(log r * log log r)))` bound before comparing any of them with the cost of sending a permitted public representation. A useful future proof connects a concrete deterministic protocol's transcript to that predicate and bounds its worst-case rounds, local work and bits. Then charge fixed-schedule padding, authentication and the permitted transcript observations. Positive and negative predicate instances plus two private inputs with the same permitted public observation can distinguish functional correctness from leakage. Tensor payload compression and many-party communication receive no bound from the two-party conjecture alone.

The Li-Li counterexample rules out using the best fractional routing rate as a universal upper bound on coding. For a future topology, identify the independent sessions and shared undirected capacities. Check whether the graph falls in a no-gain class, such as at most five terminal locations. Otherwise compare a proposed code's causal decoding and per-edge transmissions against a routing upper bound for that same graph. Charge integral slots, pipeline fill and drain, local work and buffers. Neither directed capacities nor correlated traffic inherit the surveyed comparison. The current point-to-point link admits no new forwarding or coding behavior through this result. Any proposal still needs session integrity and noninterference proofs.

The unfinished computational session proofs also consume the [crypto research handoff](crypto.md#research-handoff-for-unfinished-security-proofs): preserve the exact MLWE, signature, classical-DH and hash games and prove the selected combiner relation. The August quantum key-agreement barrier only applies with perfect completeness, classical communication, independent initial states and a Boolean random oracle; its efficient query bound allows unbounded computation. Check those premises before using it to rule out a construction. A new hardness result or an OWF-based secret-key construction does not close symbolic-to-computational soundness, attestation binding or the target implementation join.

## Signal session security at the binary

Chaudhuri et al. connect one AArch64 Signal CLI to a symbolic trace model and a classical computational game. The [9 December release](https://github.com/google-deepmind/code-verification/blob/72cffaefbd014bdc9dea1765251eb851cf02914a/README.md) executes the unpatched ELF with no instruction overrides or external hooks. Rust panic paths run through musl abort to `SIGABRT`. The model provides 1 GiB of memory and an 8 MiB stack and gives no out-of-memory exception. It trusts symbol resolution for six sampler entry points.

The [theorem map](https://github.com/google-deepmind/code-verification/blob/72cffaefbd014bdc9dea1765251eb851cf02914a/docs/PAPER_MAP.md) retains a termination exception for divergent `SampleNTT` seeds and an explicit term without a Lean probability bound in the computational result. Theorem 2 uses Round-3 Kyber-1024 assumptions. Its second clause additionally assumes soundness of the handshake HKDF random-oracle model. This review inspected the release notes and theorem map. [Technical paper](https://deepmind.google/documents/36/Formal_Verification_of_Signal_4.pdf)

For M6.9b and M6.9c, the reusable idea is to connect the **same executable** to its public protocol events and its concrete security game. A FreeHold application needs the [selected attested TLS exchange](../../implementation/attested-tls-protocol.md#outstanding-joins), the CHERI-RV64 image, its memory and termination contract, and a bound for each primitive or exceptional event in that game. The [local ML-KEM reference](../../../proofs/MlKem.v#matrix_complete) checks completion under finite fuel. The [sampler contract](../pq-reference-contract.md) requires accounting for observable exhaustion even on seeds for which an unbounded sampler would eventually return.

## Cerisier: local attestation and capability authority

- **Authorship and standing:** June Rousseau, Denis Carnier, Thomas Van Strydonck, Steven Keuchel, Dominique Devriese and Lars Birkedal, [Cerisier: A Program Logic for Attestation in a Capability Machine](https://arxiv.org/abs/2604.13638), PLDI 2026. The artifact supplies a paper-to-mechanization map.
- **Artifact:** existing gitlink `upstream/cerisier`, revision `57ed584ae17eed308ae0fa554cf0dde9843112c1`; [`theories/logrel/fundamental.v`](https://github.com/logsem/cerisier/blob/57ed584ae17eed308ae0fa554cf0dde9843112c1/theories/logrel/fundamental.v), theorem `cerisier_universal_contract`. [`opam`](https://github.com/logsem/cerisier/blob/57ed584ae17eed308ae0fa554cf0dde9843112c1/opam) pins Coq 8.18.0, Iris 4.1.0 and stdpp 1.9.0; the upstream focused replay is `make fundamental`.
- **License:** [`LICENSE`](https://github.com/logsem/cerisier/blob/57ed584ae17eed308ae0fa554cf0dde9843112c1/LICENSE) grants BSD-3-Clause terms outside `extra/`; retain notices and disclaimer, with no endorsement implied. [THIRD-PARTY.md](../../../THIRD-PARTY.md) separately resolves the documentation-theme carve-out.
- **Fit and gap:** foundation for `CJ-CERISE`, the R-05-160 attestation/capability seam and Q22c. This is a local CHERI-TrEE enclave model, not the selected RV64 Sail semantics or a remote TLS session. Image binding, initialization refinement, appraisal policy, freshness and authenticated session-key ownership remain to be modeled and connected under R-12-015c. **Disposition: preferred same-language foundation, already pinned; no import needed.**

## Cryptis: symbolic authentication inside Iris

- **Authorship and standing:** Arthur Azevedo de Amorim, Amal Ahmed and Marco Gaboardi, [Cryptis: Cryptographic Reasoning in Separation Logic](https://popl26.sigplan.org/details/POPL-2026-popl-research-papers/90/Cryptis-Cryptographic-Reasoning-in-Separation-Logic), POPL 2026.
- **Artifact:** revision `74982c92967a18793ad850be6b13a6cad5e4f818`; [`examples/nsl_auth.v`](https://github.com/arthuraa/cryptis/blob/74982c92967a18793ad850be6b13a6cad5e4f818/examples/nsl_auth.v), `wp_init`, `wp_resp`, `wp_game` and `nsl_secure`. The [README](https://github.com/arthuraa/cryptis/blob/74982c92967a18793ad850be6b13a6cad5e4f818/README.md) gives Rocq 9.1.1, Iris/HeapLang 4.5.0 and MathComp ssreflect 2.5.0, with `make` as replay.
- **License:** [`LICENSE`](https://github.com/arthuraa/cryptis/blob/74982c92967a18793ad850be6b13a6cad5e4f818/LICENSE), MIT, copyright 2021 Arthur Azevedo de Amorim; copyright and permission notice must accompany substantial copies.
- **Fit and gap:** useful to Q22c, R-12-015a and R-12-015c for connecting authentication to ownership of resources. NSL, DH/ISO, secure connections, RPC and authenticated store examples show compositional reasoning in the symbolic model. HeapLang is not this platform's executable semantics; ideal cryptography and compromise conditions must be retained, and computational soundness is not supplied. The README explicitly labels its TLS 1.3 and OPAQUE cases partial. **Disposition: preferred proof pattern, with a Rocq/Iris version bridge and target model still owed.**

## Copland: layered attestation orchestration and manifests

- **Authorship and standing:** John D. Ramsdell and Paul D. Rowe, [Copland Attestation Terms: Semantics and Coq Proofs](https://ku-sldg.github.io/copland/resources/coplandcoq/index.html); Adam Petz and Perry Alexander, [An Infrastructure for Faithful Execution of Remote Attestation Protocols](https://arxiv.org/abs/2012.10511). These are related proof developments rather than a single unchanged artifact.
- **Artifact:** [`ku-sldg/copland-avm`](https://github.com/ku-sldg/copland-avm/tree/6c9ee8ed9a972c7d0a6c901648b7a9b312e0e26b), revision `6c9ee8ed9a972c7d0a6c901648b7a9b312e0e26b`; `src/ManCompSoundness.v` contains `manifest_generator_compiler_soundness_distributed_multiterm`. The current README names a Coq fork on `cakeml-extraction`, without a complete immutable toolchain pin. Its historical `CvmSemantics.v` description is not an extant file at this revision and must not be used as an exact current locator.
- **License:** [`src/license.txt`](https://github.com/ku-sldg/copland-avm/blob/6c9ee8ed9a972c7d0a6c901648b7a9b312e0e26b/src/license.txt) carries MITRE's 2018 three-clause redistribution permission and government-contract notice. Applicability to subsequently added files requires per-file review; this is not blanket clearance inferred from ancestry.
- **Fit and gap:** Q22c, `CJ-ATTEST`, R-12-014 and R-12-015c can reuse the event/evidence semantics and orchestration refinement approach. The current development explicitly abstracts some identifiers and cryptographic parameters; manifest support is not a computational session-binding theorem. **Disposition: substantive same-language research source; resolve assumptions, source lineage and toolchain before reuse.**

## VRASED and PURE: attestation atomicity and lifecycle, with known limitations

- **Authorship and standing:** Ivan De Oliveira Nunes, Karim Eldefrawy, Norrathep Rattanavipanon, Michael Steiner and Gene Tsudik, [VRASED](https://www.usenix.org/conference/usenixsecurity19/presentation/de-oliveira-nunes), USENIX Security 2019. Nunes, Eldefrawy, Rattanavipanon and Tsudik's [PURE](https://sprout.ics.uci.edu/projects/attestation/papers/pure.pdf), ICCAD 2019, extends that architecture to update, reset and erasure.
- **Artifact:** VRASED revision `62ceb1f60b0859f9017c6a9fec07a5022226da33`; [`verification_specs/soundness_and_security_proofs`](https://github.com/sprout-uci/vrased/tree/62ceb1f60b0859f9017c6a9fec07a5022226da33/verification_specs/soundness_and_security_proofs) includes `proof_theorem1.ltl`, `proof_theorem2_1.ltl` and `proof_theorem2_2.ltl`, using Spot 2.0. Hardware subproperties use NuSMV. PURE's `pure` branch is `e454fe70b9e42e31e8fdc8ba07c5ecbc115f4add`, with `verification_specs/pure_PoR_proofs` as its reset-proof entry point.
- **License:** both branches' own [`LICENSE`](https://github.com/sprout-uci/vrased/blob/e454fe70b9e42e31e8fdc8ba07c5ecbc115f4add/LICENSE) contains GPLv3; constituent HACL and OpenMSP430 materials require their own review. No source is conveyed here.
- **Fit and gap:** R-09-003, R-09-008, R-09-019 and the M3 RoT work benefit from the decomposition into atomicity, key access and erasure obligations. This MSP430 design is not the platform's RoT. More seriously, Bognar, Van Bulck and Piessens's [Mind the Gap artifact](https://github.com/martonbognar/vrased-gap) demonstrates implementation/model mismatches, omitted attacker capabilities and missing core assumptions while the original proof strategy passes. The authors caution that derivatives may share those gaps. **Disposition: useful specification and negative-review evidence, not an accepted security foundation.**

## StrandsRocq: repaired protocol guarantees with inhabited premises

**Reading dated 2026-10-10.** Matteo Busi, Riccardo Focardi, Joshua Guttman
and Flaminia Luccio; the
[`sep-2026-release`](https://github.com/strandsrocq/strandsrocq/releases/tag/sep-2026-release)
of 2026-09-24 identifies
[`dfb039f33585654e61049537257535c74c44ae9a`](https://github.com/strandsrocq/strandsrocq/tree/dfb039f33585654e61049537257535c74c44ae9a).
The new result is the
[September 24 correction](https://github.com/strandsrocq/strandsrocq/commit/a6d93b8e417ebd37f3cb6b66b857807132a61ade)
of NS/NSL/SimpleAuth origination premises and KMP closure, with re-proved
guarantees, honest executions and attack witnesses. The operational-semantics
development predates this window; a new release does not make all its
theorems new.

For example,
[`injective_agreement`](https://github.com/strandsrocq/strandsrocq/blob/dfb039f33585654e61049537257535c74c44ae9a/Original/Examples/nsl/NSL_auth_responder.v)
uses a valid NSL bundle, an uncompromised initiator key, distinct nonces and
bundle-relative unique origination of the responder nonce.
[`NSL_sanity.v`](https://github.com/strandsrocq/strandsrocq/blob/dfb039f33585654e61049537257535c74c44ae9a/Original/Examples/nsl/NSL_sanity.v)
applies the guarantees to a constructed honest bundle and supplies a
nonce-collapse counterexample. The witnesses matter: a universally
unsatisfiable freshness premise could previously make a security claim
vacuous.

**Disposition.** Rocq method/adaptation candidate for M6.9c's inhabited
session-policy and rejected-substitution review. Its symbolic NSL model
supplies no TLS exporter, attestation binding, computational security or
implementation theorem. The pinned
[README](https://github.com/strandsrocq/strandsrocq/blob/dfb039f33585654e61049537257535c74c44ae9a/README.md)
specifies Rocq 9.1.0 and dune 3.21 or later; the
[LICENSE](https://github.com/strandsrocq/strandsrocq/blob/dfb039f33585654e61049537257535c74c44ae9a/LICENSE)
is MIT. Compatibility with the locked local prover, complete dependencies
and transitive assumptions remain unqualified. No source is incorporated or
replayed, and no local obligation or estimate is reduced.

## miTLS: computational record-layer security

- **Authorship and standing:** Karthikeyan Bhargavan, Antoine Delignat-Lavaud, Cédric Fournet, Markulf Kohlweiss, Jianyang Pan, Jonathan Protzenko, Aseem Rastogi, Nikhil Swamy, Santiago Zanella-Béguelin and Jean Karim Zinzindohoué, [Implementing and Proving the TLS 1.3 Record Layer](https://antoine.delignat-lavaud.fr/doc/oakland17.pdf), IEEE S&P 2017.
- **Artifact:** [`project-everest/mitls-fstar`](https://github.com/project-everest/mitls-fstar/tree/9a75fa8c46e50897b1f43002885d25a34dfa929a), revision `9a75fa8c46e50897b1f43002885d25a34dfa929a`; `src/tls/MiTLS.AEAD.Pkg.fsti` specifies the AEAD invariant and `encrypt`, alongside `MiTLS.Record.fst` and `.fsti`. The README describes F* 0.9 lineage and `src/tls`'s `make all-ver`; a historical paper-matching toolchain/artifact correspondence is not established by this source inspection.
- **License:** [`LICENSE`](https://github.com/project-everest/mitls-fstar/blob/9a75fa8c46e50897b1f43002885d25a34dfa929a/LICENSE), Apache-2.0, copyright 2015 INRIA and Microsoft Corporation.
- **Fit and gap:** R-12-031, R-12-032 and R-05-078. The paper gives computational reductions from record-layer guarantees to cipher assumptions and concrete usage bounds. It does not turn the current hybrid PQ handshake, credential service or CHERI compilation path into verified code. F*/Z3 is outside the platform proof kernel, and draft-era TLS coverage must be reconciled with the selected wire profile. **Disposition: strong computational and implementation exemplar; substantial port and profile review.**

## Bertie: implementation-derived symbolic TLS analysis

- **Authorship and standing:** the [project README](https://github.com/cryspen/bertie/blob/a1f27d62f419511e0212da84270b078805e60bae/README.md) credits initial authorship to Karthikeyan Bhargavan at Inria and subsequent Cryspen stewardship. The primary [hax protocol-verification account](https://cryspen.com/post/hax-pv/) documents extraction from Rust. A publication's complete author list is not established here, so no paper acceptance is inferred.
- **Artifact:** revision `a1f27d62f419511e0212da84270b078805e60bae`; [`proofs/proverif/extraction/analysis.pv`](https://github.com/cryspen/bertie/blob/a1f27d62f419511e0212da84270b078805e60bae/proofs/proverif/extraction/analysis.pv), `ClientFinishedHandshake`/`ServerFinishedHandshake` correspondence queries and compromised-certificate-key cases. [`PROOFS.md`](https://github.com/cryspen/bertie/blob/a1f27d62f419511e0212da84270b078805e60bae/PROOFS.md) gives ProVerif 2.05, F* 2025.03.25 and `hax-driver.py typecheck-proverif`.
- **License:** [`LICENSE`](https://github.com/cryspen/bertie/blob/a1f27d62f419511e0212da84270b078805e60bae/LICENSE), Apache-2.0; retain applicable notices and mark adaptations.
- **Fit and gap:** directly matches the lineage named by R-12-032. Queries intentionally expected to fail witness handshake reachability and lack of authentication after signing-key compromise. Generated symbolic analysis and F* panic-freedom are distinct claims. Handwritten abstractions, extraction fidelity, the selected hybrid group and crypto-core integration remain obligations. **Disposition: preferred implementation-aligned TLS candidate, not a locally replayed platform theorem.**

## Bertie's SSProve key schedule: an explicitly partial candidate

- **Artifact and authorship:** same Bertie authorship, revision and Apache-2.0 license as above. [`proofs/ssprove/handwritten/CoreTheorem.v`](https://github.com/cryspen/bertie/blob/a1f27d62f419511e0212da84270b078805e60bae/proofs/ssprove/handwritten/CoreTheorem.v) contains `core_theorem`; `BertieResult.v` attempts the extracted-implementation connection. `PROOFS.md` names Rocq/Coq 8.18.0 and SSProve, with extraction patches and `coq_makefile`/`make`.
- **Inspection result:** `CoreTheorem.v` has active `Admitted` obligations; `BertieResult.v` admits implementation correspondence facts including `Bertie_PrntN_correct`. [`fextraction/Fixes.v`](https://github.com/cryspen/bertie/blob/a1f27d62f419511e0212da84270b078805e60bae/proofs/ssprove/fextraction/Fixes.v) admits `Instance into_any {A B} : Into A B`. These declarations must be included in a transitive assumption audit before any result is credited.
- **Fit and gap:** R-06-003 and R-12-032 benefit from the package decomposition, but language compatibility alone is insufficient. The source does not qualify as a closed computational key-schedule proof under R-05-163 through R-05-166. This finding concerns the inspected revision, not every past or future Bertie artifact. **Disposition: partial research lead; no proof import.**

## Verdict: policy-parametric X.509 validation, the R-12-032a start-from

- **Authorship and standing:** Zhengyao Lin, Michael McLoughlin, Pratap Singh, Rory Brennan-Jones, Paul Hitchcox, Joshua Gancher and Bryan Parno, [Towards Practical, End-to-End Formally Verified X.509 Certificate Validators with Verdict](https://www.andrew.cmu.edu/user/bparno/papers/verdict-x509.pdf), USENIX Security 2025. The paper's top-level statement is that a validation query holds exactly when a cycle-free path from the leaf to a trusted root exists whose every step satisfies the policy's issuing relation and a signature check, and which the policy's own path judgment accepts; parsing, path building and policy evaluation are verified against it in Verus, and the policy itself is trusted. Its Chrome, Firefox and OpenSSL policy models are proved to conform to a subset of RFC requirements and shown to agree with each baseline's own behaviour on more than ten million Certificate Transparency certificates, an agreement measure between implementations and not a proof about the baselines.
- **Artifact:** `secure-foundations/verdict` revision `9bc18bc5a287c1608dcb74a6eee7b9ca94a62b67`. The [README](https://github.com/secure-foundations/verdict/blob/9bc18bc5a287c1608dcb74a6eee7b9ca94a62b67/README.md) names `verdict` as the verified library carrying the policy-independent validation procedure and the policy implementations under `verdict/src/policy`, `verdict-parser` as the verified X.509 and ASN.1 parsers and serializers, and `verdict-bin` as an unverified front end. Verus and a libcrux fork are submodules under `deps/`, and [Vest](parsers.md#vest-verus-combinators-and-a-format-dsl-oracle-only-here) is a workspace member at `deps/vest` on which `verdict-parser` depends. The paper's own trusted base is the end-to-end specification including the user's policy, Verus, rustc and the glue calling external cryptographic libraries; the README states that the default AWS-LC provider leaves some primitives unverified on some platforms and that a `verified-crypto` feature selects verified libcrux and AWS-LC primitives. Safe Rust under `#![forbid(unsafe_code)]` outside that glue.
- **License:** three instruments at the pin, [LICENSE-APACHE](https://github.com/secure-foundations/verdict/blob/9bc18bc5a287c1608dcb74a6eee7b9ca94a62b67/LICENSE-APACHE) (Apache-2.0, with a 2025 Secure Foundations Lab notice in its appendix), [LICENSE-MIT](https://github.com/secure-foundations/verdict/blob/9bc18bc5a287c1608dcb74a6eee7b9ca94a62b67/LICENSE-MIT) (copyright 2025 Secure Foundations Lab) and [LICENSE-ISC](https://github.com/secure-foundations/verdict/blob/9bc18bc5a287c1608dcb74a6eee7b9ca94a62b67/LICENSE-ISC) (copyright 2025 Secure Foundations Lab). No statement of how the three combine was found in the README at this revision; the `verdict` crate manifest states `Apache-2.0` alone and the `verdict-parser` manifest states no licence field, so the terms are read per crate at incorporation rather than assumed to be one triple grant over the tree, and the libcrux fork and AWS-LC carry their own.
- **Fit and gap:** the start-from R-12-032a names for the validator compartment, and the curation source [crown-jewel row 30](../crown-jewels.md) names for the policy. As a contained binary its Verus proofs are bonus under R-05-010. Its parser is Vest-built, so under R-05-044's reasoning it is not the shipped descriptor route: the chain descriptor is Narcissus under R-05-042, and Verdict's parser is an oracle on the R-05-045 pattern beside ASN1*. Its threat model assumes an honest root store, which the admitted-image trust-anchor set supplies. Still owed: the crypto binding moves to the [§5](../../requirements-register.md#5-languages--verification) verified core (R-12-032), and the signature algorithms that core supplies, the post-quantum ones included, are outside its evaluated policies; the policy DSL and its proof-producing compiler are Verus artifacts whose output this platform does not re-check; and the platform's policy is authored as its own crown-jewel row rather than taken as one of the three published models. **Disposition: preferred start-from for the validator and oracle for the DER descriptor; no proof import.**

## 5G AKA: authentication, agreement and privacy variants

- **Authorship and standing:** David Basin, Jannik Dreier, Lucca Hirschi, Saša Radomirović, Ralf Sasse and Vincent Stettler, [A Formal Analysis of 5G Authentication](https://people.inf.ethz.ch/rsasse/pub/5G-CCS18.pdf), CCS 2018.
- **Artifact:** Tamarin repository revision `0f62d217ab84abc9c1d3c396034d3b67762c3411`, [`examples/ccs18-5G`](https://github.com/tamarin-prover/tamarin-prover/tree/0f62d217ab84abc9c1d3c396034d3b67762c3411/examples/ccs18-5G). `5G-AKA-bindingChannel/5G_AKA.spthy` includes `injectiveagreement_ue_seaf_kseaf_keyConf_noKeyRev_noChanRev`; separate nonbinding-channel and untraceability models retain attacks. README replay uses Tamarin 1.4.0 plus supplied oracles; current source includes later tactics, so historical-version replay requires the paper-era revision.
- **License:** the repository's [`LICENSE`](https://github.com/tamarin-prover/tamarin-prover/blob/0f62d217ab84abc9c1d3c396034d3b67762c3411/LICENSE) is GPLv3. Do not infer a separate permissive license for example models.
- **Fit and gap:** R-12-041 and R-12-043e, the NAS reference-model work. The models target TS 33.501 v15.0.0 and distinguish channel-binding, key-confirmation and compromise assumptions. A failed property is not a proven guarantee; passive privacy does not establish active unlinkability. This is neither all NAS nor a Lustre implementation proof. The [radio source selection](#radio-source-selection) fixes the channel-binding variant as reference only.

## 5G handover: the RRC security slice

- **Authorship and standing:** Aleksi Peltonen, Ralf Sasse and David Basin, [A Comprehensive Formal Analysis of 5G Handover](https://people.inf.ethz.ch/basin/pubs/wisec21.pdf), WiSec 2021.
- **Artifact:** same Tamarin revision as above, [`examples/wisec21-5G-handover/intra-5G/xn/5G_handover.spthy`](https://github.com/tamarin-prover/tamarin-prover/blob/0f62d217ab84abc9c1d3c396034d3b67762c3411/examples/wisec21-5G-handover/intra-5G/xn/5G_handover.spthy), including `injectiveagreement_ue_tran_k_gnb`, `secret_k_gnb` and multi-handover executability lemmas. The sibling N2 model covers another intra-5G handover path. README reports Tamarin 1.5.1, revision `57056945acf0d3aa91784a4cf93e37270cc97dc6`, plus oracles; replay must account for later source changes.
- **License:** Tamarin repository GPLv3 license, as above.
- **Fit and gap:** R-12-043b through R-12-043f and the RRC crown-jewel model. The artifact also models 4G interworking that R-12-041 excludes. Agreement and secrecy depend on the encoded key hierarchy and compromise cases. This does not cover every RRC state, timer or procedure. The [radio source selection](#radio-source-selection) fixes the intra-5G N2 and Xn variants as reference only.

## WPA2: four-way handshake, counters and key reinstallation

- **Authorship and standing:** Cas Cremers, Benjamin Kiesl and Niklas Medinger, [A Formal Analysis of IEEE 802.11's WPA2](https://www.usenix.org/conference/usenixsecurity20/presentation/cremers), USENIX Security 2020.
- **Artifact:** [authors' model and proof archive](https://people.cispa.io/cas.cremers/tools/tamarin/WPA2/index.html). Exact entry points are `model/wpa2_four_way_handshake.m4`, `model/encryption_layer.m4i`, and `automatic_proofs/authenticator_ptk_is_secret.spthy`. The latter proves the named lemma for the patched model; separate files preserve unpatched KRACK traces. Upstream specifies Tamarin 1.4.1 and GNU M4, with manual and automatic proof directories.
- **License:** the [archive reading](../../../THIRD-PARTY.md#radio-symbolic-models) found no grant for the selected model. The bundled UT Tamarin helper has its own MIT terms.
- **Fit and gap:** R-12-043e's MLME lineage, particularly counter monotonicity and key installation. The model covers interactions among four-way/group-key handshakes, WNM sleep and encryption. It is WPA2 evidence, not a WPA3 SAE proof or complete MLME implementation refinement. The [radio source selection](#radio-source-selection) fixes the patched variant as reference only.

## WPA3 SAE: paired communication and device models

- **Authorship and standing:** Roberto Metere, Mario Lilli, Luca Arnaboldi and Elvinia Riccobene, [What a Mesh: Formal Security Analysis of WPA3 SAE Wireless Authentication](https://arxiv.org/abs/2603.23352), 2026 preprint. Peer-review acceptance is not established here.
- **Artifact:** [Zenodo record 14168708](https://doi.org/10.5281/zenodo.14168708), `WPA3-SAE_ProVerif_Asmeta.zip`; `WPA3-SAE/ProVerif/patch/SAE-authagree.pv` states injective event correspondence, and `SAE-secrecy-k.pv` addresses key secrecy. Device models include `Asmeta/IEEE-802.11-2020/Verification/SAE_20_PP_Verification.asm` and `SAE_20_PI_Verification.asm`. README specifies ProVerif 2.05, ASMETA and NuSMV; the latter versions are not pinned there.
- **License:** archive metadata explicitly gives CC-BY-4.0, with an anonymous depositor; the public paper supplies named authorship. Attribution and change notices remain required; artifact-internal third-party documents need separate review.
- **Fit and gap:** R-12-043b/c/e, the SAE part of MLME. The archive includes queries marked false, and the paper distinguishes proofs from unresolved automatic analyses. The [radio source selection](#radio-source-selection) records the patched communication queries and the original-edition device models as separate reference inputs. Their joint replay and correspondence remain open.

## Bluetooth: passkey entry and numeric comparison

- **Authorship and standing:** Mohit Kumar Jangid, Yue Zhang and Zhiqiang Lin, [Extrapolating Formal Analysis to Uncover Attacks in Bluetooth Passkey Entry Pairing](https://mohitwrangler.github.io/media/BTFormal.pdf), NDSS 2023.
- **Artifact:** revision `af6cb0be306aad98a201705942f81cd80b6075f6`, [`patched/patched.spthy`](https://github.com/OSUSecLab/bluetooth-pairing-formal-verification/blob/af6cb0be306aad98a201705942f81cd80b6075f6/patched/patched.spthy), including `auth_key_A`, `auth_key_B`, `confidentiality_key_A` and `confidentiality_key_B`. `vulnerable/a1.spthy` through `a5.spthy` retain attack cases. README specifies Tamarin 1.6.1 and `patched/gen_proof.py` for replay.
- **License:** [`LICENSE`](https://github.com/OSUSecLab/bluetooth-pairing-formal-verification/blob/af6cb0be306aad98a201705942f81cd80b6075f6/LICENSE), MIT, copyright 2022 Computer Security Laboratory at OSU; retain its notice.
- **Fit and gap:** R-12-043e's Bluetooth pairing model. The [radio source selection](#radio-source-selection) admits the patched PE/NC model for U-18's bounded transcription under its MIT terms. The human participation, passcode and patch assumptions must match the modeled pairing mode. The remaining pairing cases and L2CAP/GATT procedures and timers stay with the reference-model work.

## Radio source selection

The 30 November 2026 review selected the files below for the four [reference-model rows](../crown-jewels.md#the-inventory). The [artifact-specific licensing record](../../../THIRD-PARTY.md#radio-symbolic-models) owns permitted use and any redistribution conditions.

| Row | Selected files and variant | Transcription disposition |
| --- | --- | --- |
| 19 · NR RRC | [`intra-5G/xn/5G_handover.spthy`](https://github.com/tamarin-prover/tamarin-prover/blob/0f62d217ab84abc9c1d3c396034d3b67762c3411/examples/wisec21-5G-handover/intra-5G/xn/5G_handover.spthy) and [`intra-5G/n2/5G_handover.spthy`](https://github.com/tamarin-prover/tamarin-prover/blob/0f62d217ab84abc9c1d3c396034d3b67762c3411/examples/wisec21-5G-handover/intra-5G/n2/5G_handover.spthy), at Tamarin `0f62d217ab84abc9c1d3c396034d3b67762c3411`. Intra-5G only. | Reference only under the GPLv3 reading. |
| 20 · 5G NAS | [`5G-AKA-bindingChannel/5G_AKA.spthy`](https://github.com/tamarin-prover/tamarin-prover/blob/0f62d217ab84abc9c1d3c396034d3b67762c3411/examples/ccs18-5G/5G-AKA-bindingChannel/5G_AKA.spthy), at the same Tamarin revision. The selected case includes key confirmation under the model's stated channel and key compromise conditions. | Reference only under the GPLv3 reading. |
| 21 · 802.11 MLME, WPA2 | The [authors' release archive](https://people.cispa.io/cas.cremers/tools/tamarin/WPA2/index.html) at the SHA-256 below, `model/wpa2_four_way_handshake_patched.spthy` with its M4 source, included encryption layer and corresponding patched proof files. | Reference only. Model source grant remains unestablished. |
| 21 · 802.11 MLME, WPA3 SAE | [Zenodo version 14168708](https://doi.org/10.5281/zenodo.14168708) at the SHA-256 below. The communication inputs are `WPA3-SAE/ProVerif/patch/SAE-authagree.pv` and `SAE-secrecy-k.pv` in the same directory. The device inputs are `SAE_20_PP_Verification.asm` and `SAE_20_PI_Verification.asm` under `WPA3-SAE/Asmeta/IEEE-802.11-2020/Verification/`. Keep the published device edition and the patched communication edition explicit. | Reference only for this intake. Confirm source attribution and review any third-party material before selecting a transcription. |
| 22 · Bluetooth pairing | [`patched/patched.spthy`](https://github.com/OSUSecLab/bluetooth-pairing-formal-verification/blob/af6cb0be306aad98a201705942f81cd80b6075f6/patched/patched.spthy) at `af6cb0be306aad98a201705942f81cd80b6075f6`. Patched Passkey Entry and Numeric Comparison. | Admissible for U-18's subset with the MIT notice retained. |

U-18 still owes the tracked source, the pairing state machine, its rule-to-transition comparison, the authentication and key-secrecy targets, and the list of remaining procedures and timers. Rows 19–21 still require admissible transcription sources under [R-12-043e](../../spec.md#r-12-043e), followed by correspondence, independent review and sequencer refinement. Proof replay remains with the reference-model work.

## Transparency protocols: Merkle proofs and observable certificates

- **Authorship and standing:** Vincent Cheval, José Moreira and Mark Ryan, [Automatic Verification of Transparency Protocols](https://www.cs.ox.ac.uk/people/vincent.cheval/publis/CMR-EuroSnP23.pdf), EuroS&P 2023.
- **Artifact:** the paper's [source archive](https://www.dropbox.com/sh/gbn5dy0amz1106f/AACbcILzg8o1Bhf5D3nMFa2Wa?dl=1) contains `models/certificate_transparency.pv`, `models/interface.pvl`, and `models/MerkleTree/merkle_proof_1-4-5-6.pv` plus companion proofs. `verify_pp` and `verify_pe` expose inclusion and extension predicates. The bundled prover is `proverifEuroSnP23`, an extended ProVerif source distribution rather than an established current-release replay.
- **License:** `proverifEuroSnP23/LICENSE` contains GPLv2. No separate model license is identified in the archive's model directory; solver licensing does not automatically resolve the models' rights.
- **Fit and gap:** Q22b, `CJ-WITNESS`, R-13-023a/b/c. A significant exemplar because concrete Merkle representations discharge assumptions used by the symbolic protocol analysis. Its simplified certificate model assumes the website successfully accesses and verifies the log; it does not supply this project's quorum-intersection, persistent recovery or witness-key-transition theorem. **Disposition: strong method and model exemplar, with licensing and witness-policy extension outstanding.**

## Logres: machine-checked Byzantine log replication

- **Authorship and standing:** Joel Wanner, Laurent Chuat and Adrian Perrig, [A Formally Verified Protocol for Log Replication with Byzantine Fault Tolerance](https://arxiv.org/abs/2009.10664), SRDS 2020.
- **Artifact:** the paper's [Isabelle source archive](https://www.dropbox.com/s/w679b3xem11gjx4/proofs.tar.gz?dl=1) contains `proofs/theories/ProofConsensus.thy`, whose `consensus` lemma states `P_validity` and `P_agreement`, alongside `ProofCoordination.thy`, `Protocol.thy` and `SigHOModel.thy`. README specifies Isabelle2019 and `make` for checked typesetting. `Protocol.thy` explicitly axiomatizes finiteness of the abstract node type.
- **License:** no license file is present in the inspected archive listing or source headers. The paper's availability is not source reuse permission. Request or locate an explicit grant before incorporating proof text.
- **Fit and gap:** Q22b and R-13-023c benefit from finite-set quorum reasoning, agreement and authenticated-history structure. Logres's round-based BFT replication assumptions differ from asynchronous checkpoint cosigning; fault bounds, synchrony and signature assumptions cannot be silently transferred. It does not establish changing witness policies or crash-persistent recovery. **Disposition: strong independently checkable proof exemplar in another prover, with licensing and model port required.**

## Evidence boundaries and retrieval identities

The archive identities below support reproducible source inspection. They are hashes of retrieved archives, not proof success evidence or artifacts shipped by FreeHold.

| Archive | SHA-256 |
| --- | --- |
| WPA2 authors' model and proof archive | `3cd2bb0902065c1b179148242c2345af86c58bdf3af2a77d6b6a75c103ee2c75` |
| WPA3-SAE Zenodo archive | `3124bad46be37a4b7105efbb91ebe3f719b09f6d128b1daf0e8df5b1389651bb` |
| Transparency paper's combined source archive | `db3093643e6a25efb0219be4958d891b71eb59b096e0388d7c3371b1aed97bd7` |
| Logres proof archive | `6af79d620127f3fc5d6f702513fa8671f922762639a9ab179ba17d328b94b7eb` |

The search also identifies the ESORICS 2023 Bluetooth pairing-confusion analysis as relevant [award-winning work](https://esorics2023.org/program/awards/), but does not resolve an exact independently inspected source/license package for it. Trillian's verifiable data structures and Merkle inclusion receipts are not by themselves machine-checked witness-policy proofs. No source qualified here closes the entire `CJ-ATTEST` or `CJ-WITNESS` model, the measured-boot-to-session seam, all radio control planes, or current hybrid-PQ TLS composition. Those are explicit gaps in the inventory, not evidence that no suitable proof exists anywhere.
