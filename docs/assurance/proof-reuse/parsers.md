# Proof reuse: parsing, formats, media and WebAssembly

This inventory qualifies published proof developments against this project's actual obligations. Entries identify inspected editions and distinguish source inspection, upstream claims and local qualification. No external parser, interpreter or proof term is incorporated by this document, and no candidate below is rebuilt in the project's Rocq switch.

## Local consumers and the qualification boundary

[The register](../../requirements-register.md) requires Narcissus descriptors and copy-once parsing at R-05-042 through R-05-051, a separate admissible-byte injectivity theorem at R-05-051a through R-05-051c, and schema-derived UPER parsing at R-05-048, R-05-049 and R-18-029. R-05-044 excludes shipped F*/Z3-generated parsers; R-05-045 permits EverParse as an untrusted oracle. A permissive licence does not override either rule. Decoder correctness against a descriptor does not establish the descriptor's fidelity to a published standard, and `decode (encode value) = value` does not establish that two accepted encodings cannot denote the same value.

[HandlerGraph.v](../../../proofs/HandlerGraph.v) states the composition obligations over R-12-013a and R-12-024b through R-12-024f, including the admitted-format condition. It does not parse content or settle the open ambiguous-handler selection policy. [CopyRingService.v](../../../proofs/CopyRingService.v) proves abstract ring lifecycle invariants, including `publish_keeps_the_invariant`, `take_keeps_the_invariant` and `the_invariant_survives_every_interleaving`. Parser libraries do not replace those concurrency proofs or supply their missing byte-memory realization. The relevant plan consumers are [Q2b/Q2c, M6.3, M6.5 and M7.1](../../../PLAN.md); [the IDL profile](../../languages/idl-profile.md) supplies the wire mapping's local interface. `CJ-FORMAT` and `CJ-IDL` remain unauthored specifications where [the crown-jewel inventory](../crown-jewels.md) says so.

R-14-013a through R-14-013d require interpreter refinement and robust guest confinement over the complete pinned Core 3.0 language, including concrete numeric/SIMD semantics; missing mechanization blocks the full-engine gate. These are separate from Wasm type preservation, a Wasm binary parser, and the host-side CertiRocq oracle. The [TAL specification](../../languages/typed-assembly-language.md) remains the native admission boundary. A Wasm theorem does not prove CHERI-TAL soundness, host-function correctness, CHERI memory confinement, fixed capacity or WCET.

## Candidate records

### Narcissus: primary same-language starting point

**Authorship and vetting.** Benjamin Delaware, Sorawit Suriyakarn, Clément Pit-Claudel, Qianchuan Ye and Adam Chlipala, [*Narcissus: Correct-by-Construction Derivation of Decoders and Encoders from Binary Formats*, ICFP 2019](https://doi.org/10.1145/3341686). Its evaluated network-stack integration is stronger evidence than an unreviewed parser example.

**Artifact.** `mit-plv/fiat` revision `77f43f5d5408b3543f8dd01d4d43f4c4c70f1213`. [Common/Specs.v](https://github.com/mit-plv/fiat/blob/77f43f5d5408b3543f8dd01d4d43f4c4c70f1213/src/Narcissus/Common/Specs.v) defines `CorrectDecoder`, `CorrectEncoder`, `CorrectDecoder_id` and their relationships. `src/Narcissus/Examples/NetworkStack/` contains Ethernet, ARP, IPv4, UDP and TCP developments; `Examples/DNS/` and `Examples/ICMP_Packet.v` extend the exemplar set. The [README](https://github.com/mit-plv/fiat/blob/77f43f5d5408b3543f8dd01d4d43f4c4c70f1213/README.md) says the library is mostly unmaintained and only the `fiat-core`, `parsers`, and `parsers-examples` targets are maintained for Coq CI. Those target names alone do not establish current Narcissus/Rocq 9.3 compatibility.

**Terms and disposition.** The locked-prover trial refused the selected source for U-14. Keep [the Fiat pin](../../../upstream/fiat) as a reference for R-05-042, R-05-043 and CJ-FORMAT. A compatible source and its checked assumptions are prerequisites to re-evaluating this route. The selected descriptor, whole-input canonicity and copy-once bounded imperative refinement have their own acceptance.

#### Narcissus locked-prover trial

On 2026-12-24 the selected Fiat [root license](https://github.com/mit-plv/fiat/blob/77f43f5d5408b3543f8dd01d4d43f4c4c70f1213/LICENSE) was read at the indexed commit. It states MIT terms, names Massachusetts Institute of Technology as the 2014 copyright holder, and credits Benjamin Delaware, Clément Pit-Claudel, Jason Gross and Adam Chlipala.

The nested build helper gitlink selects [coq-scripts' separate MIT license](https://github.com/JasonGross/coq-scripts/blob/8cf5f49d140ec46e35c828d787299dca17ea3c7c/LICENSE), copyright Jason Gross, 2014. The two notices require preservation in copies or substantial portions. The trial fetched their exact sources into private scratch space. The [license register](../../../THIRD-PARTY.md#pinned-as-submodules) records the reference-only parent gitlink.

The scratch build used [the proof lock](../../../tools/opam/proof-gate.lock)'s Rocq 9.3.0, Stdlib 9.2.0 and OCaml 5.4.1 with GNU Make 4.4.1 on aarch64 WSL. The prover executable SHA-256 was `e514e102881b5501b5d4d665e191ac1d0a8429e1a30094a719e73dfb1b545e90`. The installed switch also contained stdpp 1.13.0, which the trial did not import. Build commands read that switch and wrote generated files only to scratch. The trial selected the [ARP network decoder](https://github.com/mit-plv/fiat/blob/77f43f5d5408b3543f8dd01d4d43f4c4c70f1213/src/Narcissus/Examples/NetworkStack/ARPPacket.v#L110), whose [aligned correctness type](https://github.com/mit-plv/fiat/blob/77f43f5d5408b3543f8dd01d4d43f4c4c70f1213/src/Narcissus/BinLib/AlignedDecodeMonad.v#L775) packages a `CorrectDecoder` proof.

Initialize the helper at its gitlink and set `fiat_toolbin` to the private tool directory path with a trailing slash. Its scripts forward `coqc`, `coqtop`, `coq_makefile` and `coqdep` to the locked executable's `c`, `top`, `makefile` and `dep` subcommands. The scripts for `rocq` and `ocamllibdep` invoke the corresponding installed executables by absolute path. Put the locked switch's `bin` on `PATH` for OCaml tools. Run both commands in each clean copy.

```sh
timeout 30s make COQBIN="$fiat_toolbin" compatibility
timeout 180s make -j2 COQBIN="$fiat_toolbin" src/Narcissus/Examples/NetworkStack/ARPPacket.vo
```

Compatibility generation exited 0 in both clean copies. The ARP builds ran for 14.75 s and 12.22 s. Both exited 2 at `Bedrock/Word.v:36` because Rocq could not resolve `mult_comm`. Dependency scanning also reported missing generated files `HintDbExtra.v` and `TransparentAbstract.v`. Rocq warned that the `Coq84` compatibility module was absent. A separate Stdlib query accepted `Nat.mul_comm` and refused `mult_comm`. Tracked source bytes stayed unchanged.

Rocq `top -q -batch -R src Fiat -R Bedrock Bedrock -l <query>` exited 1 on the first line of the assumption query below because `ARPPacket.vo` was absent. The trial has no assumption verdict for the decoder. U-14 still needs a compatible target and its exact closure.

```coq
Require Import Fiat.Narcissus.Examples.NetworkStack.ARPPacket.
Print Assumptions ARP_Packet_Header_decoder.
```

### VUPER: unusually close UPER research candidate

**Authorship and vetting.** Xiaotian Zhou, Kai Tu, Ali Ranjbar, Yilu Dong, Gang Tan and Syed Rafiul Hussain, [*VUPER: Verified ASN.1 UPER Parser*](https://arxiv.org/abs/2608.09094v1). The August 2026 record identifies an extended version of a paper accepted to ACM CCS 2026. Its age and acceptance should both be recorded; this is not a long-maintained production library.

**Artifact.** `SyNSec-den/VUPER` revision `1543c5ab2d19ae803c43436dc17bd82ba2e2e484`. [parser_artifact](https://github.com/SyNSec-den/VUPER/tree/1543c5ab2d19ae803c43436dc17bd82ba2e2e484/parser_artifact) supplies Coq 8.20/OCaml 4.14 setup, an ASN.1-to-Coq compiler, combinators and extraction. `asn1parser/src/Formats/Comb.v` defines `format_correct_surj`, `format_correct_inj_same`, `format_correct_inj_diff` and `format_correct`; `Array/ByteBufferProp.v` proves bit-buffer properties. The NR-RRC, LTE and ITS differential campaigns make it particularly relevant to R-05-048 through R-05-051 and R-18-029.

**Terms and disposition.** No root licence or licence under `parser_artifact` is found in the inspected tracked source listing. The paper's licence does not grant rights to that code; licences attached to vendored differential-test decoders do not cover VUPER. **Reference only, no incorporation.** `AbsArray.v` has module-interface axioms requiring a concrete implementation discharge; their presence is not itself an admission, and no `Print Assumptions` closure is established here. The compiler targets this library and OCaml extraction, so equivalence to the required Narcissus descriptors and bounded Clight path remains work. Version-aware compatibility and bit-slice injectivity need comparison with the project's whole-admissible-byte canonicity statement.

### vasn: licensed PER proof and differential-oracle candidate

**Online reading, 2026-10-23.** VUPER's updated README points to Xiaotian Zhou's Rust rewrite, [`zhouxt1/vasn` at `5db5727c06a3e996be6f87c3f0fa19d37817b739`](https://github.com/zhouxt1/vasn/tree/5db5727c06a3e996be6f87c3f0fa19d37817b739). Its actual [LICENSE](https://github.com/zhouxt1/vasn/blob/5db5727c06a3e996be6f87c3f0fa19d37817b739/LICENSE) is MIT, copyright 2026 Xiaotian Zhou; that grant covers this rewrite, not VUPER's earlier source. The UPER and aligned-PER `format.rs` interfaces distinguish round-trip correctness, injectivity for `SameVer` results, and weaker well-formedness for results that discard unknown extensions. Thus accepting an extensible message does not imply whole-input canonicity.

**Fit and limits.** A useful source and independent oracle for R-18-029's required ASN.1-to-Narcissus front end, which the [proof map](../unassigned-proof-map.md#4-wire-formats-the-wasm-guest-and-the-radio-reference-machines) leaves outside the priced total: compare fragmentation, alignment, extension handling and exact consumed bits with the selected Narcissus descriptor. The [workspace manifest](https://github.com/zhouxt1/vasn/blob/5db5727c06a3e996be6f87c3f0fa19d37817b739/Cargo.toml) binds Verus `0.2026.09.20.aef82ed` and `vbits`/`vsimd` tag `v0.1.0`. Its [trust account](https://github.com/zhouxt1/vasn/blob/5db5727c06a3e996be6f87c3f0fa19d37817b739/OVERVIEW.md) retains the schema compiler, verifier/compiler stack, diagnostic contracts and x86 SSE2 primitive contracts outside proof. **Reference/oracle candidate, no shipped import:** Verus proofs do not supply Rocq terms, RV64 code refinement, descriptor fidelity or the required copy-once bound. Dependency and schema-source terms need their own reading before acquisition; no local replay or performance claim is made here.

### Cheerios: small Coq serialization contracts

**Artifact and authorship.** The Verdi team's [Cheerios](https://github.com/uwplse/cheerios/tree/5c9318c269f9cae1c1c6583a44405969ac0be0dd), revision `5c9318c269f9cae1c1c6583a44405969ac0be0dd`, is a reusable verified serialization library. `theories/Core/Core.v` defines the `Serializer` class and `serialize_deserialize_id_spec`; `BasicSerializers.v` supplies proofs such as `bool_serialize_deserialize_id` and `positive_serialize_deserialize_id`. Its [package metadata](https://github.com/uwplse/cheerios/blob/5c9318c269f9cae1c1c6583a44405969ac0be0dd/coq-cheerios.opam) requests Coq >=8.14 and development `coq-struct-tact`, not a tested local Rocq 9.2 closure.

**Terms and fit.** [LICENSE](https://github.com/uwplse/cheerios/blob/5c9318c269f9cae1c1c6583a44405969ac0be0dd/LICENSE) is BSD-2-Clause, copyright 2014-2020 Verdi Team. Same-language exemplar for CJ-IDL, bounded value encodings and R-13-003 manifests. Its principal round-trip class does not require every accepted byte string to be the unique encoding, and its generic representations do not supply this project's descriptors, resource bounds or Clight lowering. **Adaptation candidate**, not a replacement for R-05-051a.

### Vermillion: total LL(1) parsing in Coq

**Authorship and vetting.** Sam Lasser, Chris Casinghino, Kathleen Fisher and Cody Roux, [*A Verified LL(1) Parser Generator*, ITP 2019](https://tyconmismatch.com/papers/itp2019_ll1.pdf). The proof covers table generation and parsing, including termination on invalid input.

**Artifact and terms.** `slasser/Vermillion` revision `0b60114b27f4f92272129f381ec01e593273e6f2`. [Proofs/EndToEnd.v](https://github.com/slasser/Vermillion/blob/0b60114b27f4f92272129f381ec01e593273e6f2/Proofs/EndToEnd.v) provides `parseTableOf_sound` and `parseTableOf_complete`; `Parser_sound.v`, `Parser_complete.v`, `Parser_safe.v` and `Determinism.v` supply the parser layer. README reports Coq 8.8.1. [LICENSE](https://github.com/slasser/Vermillion/blob/0b60114b27f4f92272129f381ec01e593273e6f2/LICENSE) is BSD-3-Clause, copyright 2017 `slasser`, including the non-endorsement condition.

**Disposition.** Strong same-language proof pattern for bounded textual descriptors or a descriptor compiler and for rejecting malformed content under R-12-024f. The lexer, chosen grammar, numeric conversions, bounded resource theorem and native lowering are separate. Grammar unambiguity does not imply canonical serialization: distinct textual spellings can still denote equal values. No direct integration.

### CoStar: broader grammars and explicit ambiguity

**Authorship and vetting.** Lasser, Casinghino, Fisher and Roux, [*CoStar: A Verified ALL(*) Parser*, PLDI 2021](https://doi.org/10.1145/3453483.3454053). Soundness/completeness and error-free termination apply to non-left-recursive grammars; empirical linear performance is not a general worst-case bound.

**Artifact and terms.** `slasser/CoStar` revision `a213d4d7ef738cc56e5e73e84ca465f0e80f4583`. [parser/Parser_complete.v](https://github.com/slasser/CoStar/blob/a213d4d7ef738cc56e5e73e84ca465f0e80f4583/parser/Parser_complete.v) supplies `parse_complete`; `Parser_sound.v` includes `multistep_sound_unambig` and `multistep_sound_ambig`. README tests Coq 8.11.2, CoLoR 1.7.0 and OCaml 4.11.1. [LICENSE](https://github.com/slasser/CoStar/blob/a213d4d7ef738cc56e5e73e84ca465f0e80f4583/LICENSE) is BSD-3-Clause, copyright 2019 Samuel Lasser.

**Disposition.** JSON/XML experiments and explicit ambiguity are useful references for CJ-FORMAT and input grammar review. [Route review](../../implementation/contracts/service-authoring.md#reviewing-typed-routes) owns handler ambiguity. Fixed pool and WCET proofs remain separate obligations. Port or oracle candidate only; no shipped parser-generator change is made.

### EverParse and LowParse: industrial proof architecture, oracle-only here

**Authorship and vetting.** Tahina Ramananandro, Antoine Delignat-Lavaud, Cédric Fournet, Nikhil Swamy, Tej Chajed, Nadim Kobeissi and Jonathan Protzenko, [*EverParse: Verified Secure Zero-Copy Parsers for Authenticated Message Formats*, USENIX Security 2019](https://www.usenix.org/conference/usenixsecurity19/presentation/delignat-lavaud). The [PLDI 2022 follow-on](https://fstar-lang.org/papers/EverParse3D.pdf), by Swamy, Ramananandro, Aseem Rastogi, Irina Spiridonova, Haobin Ni, Dmitry Malloy, Juan Vazquez, Michael Tang, Omar Cardona and Arti Gupta, describes deployed binary-parser hardening. The 2019 paper covers LowParse and QuackyDucky only: the 3D front end is the 2022 work, and the CBOR and CDDL front ends are later still under the separate account below, so a claim about EverParse names which front end it means or it cites the wrong theorem.

**Artifact and terms.** `project-everest/everparse` revision `e1bfead60deba35db696059c78e77aa406135cdc`; [src/lowparse](https://github.com/project-everest/everparse/tree/e1bfead60deba35db696059c78e77aa406135cdc/src/lowparse) contains `LowParse.Spec.Base.fst`, `LowParse.Low.Base.Spec.fst` and verified combinators. F*/Low*, Z3 and KaRaMeL are the proof and extraction stack; this survey does not qualify a reproducible dependency closure. The actual [LICENSE](https://github.com/project-everest/everparse/blob/e1bfead60deba35db696059c78e77aa406135cdc/LICENSE) is Apache-2.0. Preserve applicable source copyright, licence and change notices if any derivative is later made.

**Disposition.** Directly useful independent test oracle under R-05-045/R-05-051, including NAS or other format descriptors one implements separately. R-05-044 prevents importing its generated parser as the shipping proof path. Zero-copy over a stable buffer is not this project's copy-once protocol against a concurrently mutable delegated buffer.

### ASN1*: actual DER non-malleability

**Authorship and vetting.** Haobin Ni, Delignat-Lavaud, Fournet, Ramananandro and Swamy, [*ASN1*: Provably Correct, Non-Malleable Parsing for ASN.1 DER*, CPP 2023](https://www.normalesup.org/~ramanana/research/everparse/cpp2023/).

**Artifact.** The inspected EverParse revision above contains [src/ASN1](https://github.com/project-everest/everparse/tree/e1bfead60deba35db696059c78e77aa406135cdc/src/ASN1). `ASN1.Spec.Set.fst` includes `tot_parse_byte_sorted_list_correct`, `parse_asn1_set_of` and explicit injective parser kinds; `ASN1.X509.fst` supplies `parse_cert`. Its README specifies verification and OCaml extraction through the EverParse environment. The root Apache-2.0 instrument applies to this source; no different local licence is found.

**Disposition.** A strong exemplar for R-05-051a/b and certificate-related DER parsing, particularly the uniqueness and ordering obligations absent from ordinary round-trip libraries. It covers DER, not UPER or aligned PER. Its F* proof does not pass through the Rocq kernel and R-05-044 still controls shipping. Use the proof structure and an independent oracle; a local Narcissus correspondence and all descriptor-specific cases remain required.

### EverCBOR, PulseParse and EverCDDL: deterministic CBOR

**Authorship and vetting.** Ramananandro, Gabriel Ebner, Guido Martínez and Swamy, [*Secure Parsing and Serializing with Separation Logic Applied to CBOR, CDDL, and COSE*](https://arxiv.org/abs/2505.17335). The paper explicitly distinguishes deterministic CBOR non-malleability and well-formed CDDL from unrestricted formats.

**Artifact.** At the same Apache-2.0 EverParse revision, [src/cbor/spec](https://github.com/project-everest/everparse/tree/e1bfead60deba35db696059c78e77aa406135cdc/src/cbor/spec) contains raw-format, ordering and API contracts. `raw/everparse/CBOR.Spec.Raw.Format.fst` proves `parse_cbor_map_equiv` and ordering properties; `src/lowparse/pulse` holds PulseParse and `src/cddl` the schema tool. F*/Pulse proofs underlie emitted C and Rust. The repository provides separate build commands that consume already emitted source; running those commands alone would not recheck the proof.

**Disposition.** Particularly useful R-05-051a/b exemplar for signed manifests, pack metadata and cache keys **if CBOR is selected**. Deterministic subset choice, duplicate keys, map ordering, numeric representations and exact consumed input must become explicit in the local descriptor. Apache licensing is compatible in form, but F*/Z3 transport is outside the current shipping route. No CBOR format is selected by this inventory.

### Vest: Verus combinators and a format DSL, oracle-only here

**Authorship and vetting.** Yi Cai, Pratap Singh, Zhengyao Lin, Jay Bosamiya, Joshua Gancher, Milijana Surbatovich and Bryan Parno, [*Vest: Verified, Secure, High-Performance Parsing and Serialization for Rust*, USENIX Security 2025](https://www.andrew.cmu.edu/user/bparno/papers/vest.pdf). A format is written in an RFC-like DSL and compiled to safe Rust that Verus verifies against combinator specifications. The paper's three case studies are the Bitcoin block format, TLS 1.3 handshake messages and WebAssembly binaries. The properties it states for every DSL format are safety, correctness as mutual inversion of parser and serializer, which the paper reads as ruling out format confusion and malleability, and side-channel freedom at the level of Rust source, which it says rustc may undermine. Its account that each case study verifies in seconds is a figure of its solver, machine and format sizes, not a rate this project may assume.

**Artifact and terms.** `secure-foundations/vest` revision `f958544c92e30308720e89fef5093f7f8bd8bed9`. The [README](https://github.com/secure-foundations/vest/blob/f958544c92e30308720e89fef5093f7f8bd8bed9/README.md) names four components: `vest_lib`, the verified combinator library; the `vest` DSL and its compiler; `vest_asn1`, an ASN.1 schema compiler emitting verified parsers and serializers for DER and BER; and a generic CBOR codec covering general and deterministic CBOR. It states in its own words that the DSL and the ASN.1 front end are not themselves verified and could contain bugs. The paper's trusted base is Verus, rustc and the under-150-line portion of the library stating the combinators' formal properties, plus, for agreement with an intended format, the developer's DSL definition and the compiler's lowering of it to specification combinators. [verus.json](https://github.com/secure-foundations/vest/blob/f958544c92e30308720e89fef5093f7f8bd8bed9/verus.json) pins Verus `0.2026.09.06.8dea4a2` on Rust 1.98.0 with Z3 4.16.0. [LICENSE](https://github.com/secure-foundations/vest/blob/f958544c92e30308720e89fef5093f7f8bd8bed9/LICENSE) is MIT, copyright 2024 Secure Foundations Lab; retain the notice for any copied source.

**Disposition.** The standing EverParse holds above, reached by the same reasoning: a Verus verdict is a solver's and not a Rocq certificate, so R-05-020's first condition and R-05-044's rule keep it out of the shipped generator route, and the R-05-045 pattern admits it as an untrusted differential oracle. What it adds beside EverParse is independence, a second oracle in a different prover, language and authorship, which is what a differential oracle is for, and its `vest_asn1` DER path reaches the X.509 chain descriptor R-12-032a places in the inventory, where the Verdict validator recorded in [the protocol inventory](protocols.md) builds on it. Its side-channel claim is source-level and is not the artifact-level constant-time obligation R-05-004 states, R-05-063 declining to inherit constant time through any compiler; mutual inversion is not the whole-admissible-byte canonicity R-05-051a owes. No source is imported.

### RecordFlux: SPARK message and state-machine examples

**Authorship and vetting.** Tobias Reiher, Alexander Senier, Jerónimo Castrillón and Thorsten Strufe, [*RecordFlux: Formal Message Specification and Generation of Verifiable Binary Parsers*](https://arxiv.org/abs/1910.02146), with the maintained [AdaCore artifact](https://github.com/AdaCore/RecordFlux/tree/d13da982a2277eda4850fe7875e2a6d723d8bd0f).

**Artifact and terms.** Revision `d13da982a2277eda4850fe7875e2a6d723d8bd0f`. `rflx/templates/rflx_template-rflx_arithmetic.ads` carries SPARK postconditions and `Always_Terminates`; grammar examples and generated-message tests exercise the schema-to-code approach. `doc/user_guide/10-introduction.rst` names SPARK Pro 24.2 or 25.0 for generated-code verification. The actual root [LICENSE](https://github.com/AdaCore/RecordFlux/blob/d13da982a2277eda4850fe7875e2a6d723d8bd0f/LICENSE) is **Apache-2.0**; older accounts calling RecordFlux AGPL do not describe this inspected edition. The VS Code extension has its own licence and is outside the candidate proof surface.

**Disposition.** Useful bounded bitfield/TLV and protocol-state-machine exemplar for R-05-050, CJ-IDL and R-12-024f. A SPARK contract is not a Rocq proof, and a generator that emits verifiable code is not automatically a proved semantics-preserving compiler. Oracle/research reference, with no change to the Narcissus/Lustre routes.

### Verified QOI: an actual image codec correctness example

**Authorship and vetting.** Mario Bucev and Viktor Kunčak, [*Formally Verified Quite OK Image Format*, FMCAD 2022](https://repositum.tuwien.at/bitstream/20.500.12708/81370/1/Bucev-2022-Formally%20Verified%20Quite%20OK%20Image%20Format-vor.pdf).

**Artifact and terms.** `epfl-lara/bolts` revision `a02ca7fdb7c6aa554629007a11f0ddcf4e9f51ee`, [qoi/verified/encoder.scala](https://github.com/epfl-lara/bolts/blob/a02ca7fdb7c6aa554629007a11f0ddcf4e9f51ee/qoi/verified/encoder.scala), `decoder.scala` and `common.scala`. `decodeEncodeIsIdentityThm` states recovery of dimensions, channels and original pixels. Stainless proves Scala contracts, termination and absence of ordinary runtime errors; the README excludes out-of-memory. Current README expects a recent Stainless development edition rather than a pinned prover release. Root [LICENSE](https://github.com/epfl-lara/bolts/blob/a02ca7fdb7c6aa554629007a11f0ddcf4e9f51ee/LICENSE) is Apache-2.0. Benchmark C headers and sample images have distinct provenance and are not included in this source qualification.

**Disposition.** Valuable R-12-024f image-pipeline proof exemplar, especially encoder/decoder loop relations. Neither QOI selection, bounded-memory admission, native code refinement nor canonicity follows. QOI is not a JPEG/PNG/AV1 proof, and Stainless proof obligations are not importable Rocq terms. No direct integration.

### WasmCert-Coq: type safety and interpreter refinement with concrete boundaries

**Authorship and vetting.** Conrad Watt, Xiaojia Rao, Jean Pichon-Pharabod, Martin Bodin and Philippa Gardner, [*Two Mechanisations of WebAssembly 1.0*, FM 2021](https://conrad-watt.github.io/papers/watt2021.pdf), and the subsequent maintained development.

**Artifact.** `WasmCert/WasmCert-Coq` revision `5e6df8d60c94aa5dbeff633f5eb48caa6c64c225`. [theories/type_preservation.v](https://github.com/WasmCert/WasmCert-Coq/blob/5e6df8d60c94aa5dbeff633f5eb48caa6c64c225/theories/type_preservation.v) proves `t_preservation`; `type_progress.v` defines and proves `t_progress_interp_ctx` using `interpreter_ctx.v`'s proof-carrying `run_one_step_ctx`. The progress theorem assumes the provided host-function implementation satisfies its relational host semantics. Package metadata says version 2.2.1, Coq/Rocq >=9.0 and <9.2, Flocq 4.x, MathComp and Parseque dependencies.

**Terms.** [LICENSE.txt](https://github.com/WasmCert/WasmCert-Coq/blob/5e6df8d60c94aa5dbeff633f5eb48caa6c64c225/LICENSE.txt) is MIT for the main development, naming Bodin, Gardner, Pichon, Rao and Watt, with **LGPL-2.1-or-later exceptions** for `compcert/` numerics and `src/Parray/`. The package's single MIT metadata field is not the full source licence decomposition.

**Disposition.** Principal same-language curation candidate for CJ-WASM/CJ-WASM-SOUND. Its README calls the binary parser unverified. `theories/simd_execute.v` uses `Parameter app_vunop_str` and related external operations; `wasm_parray.v` declares array interface properties. These need a target-specific assumption audit and concrete realizations. The development's Wasm 2.0 plus selected extensions and opaque SIMD execution do not by themselves close R-14-013d's complete semantic/refinement obligation. No library pin alone retires robust host confinement, fixed memory planning or local interpreter lowering.

**Q34g source comparison.** U-15 starts from
[WasmCert-Rocq `c57efcb7`](https://github.com/WasmCert/WasmCert-Rocq/tree/c57efcb7d9948e9b4ba557fbf7eb6aa8908dfed9).
Its [manifest](https://github.com/WasmCert/WasmCert-Rocq/blob/c57efcb7d9948e9b4ba557fbf7eb6aa8908dfed9/rocq-wasm.opam)
admits Rocq 9.3, requires CompCert 3.14 or later and pins `wasm` 2.0.2.
The [licence](https://github.com/WasmCert/WasmCert-Rocq/blob/c57efcb7d9948e9b4ba557fbf7eb6aa8908dfed9/LICENSE.txt)
retains the LGPL-2.1-or-later exception for `src/Parray/`. Use the commit
identity because the [CertiRocq trial](../../../tools/opam/certirocq-compatibility.md#bounded-candidate-contract)
used `58a3d3f8` with the same 2.2.1 version string and a different prover bound.
[PR 104](https://github.com/WasmCert/WasmCert-Rocq/pull/104) also changes
`normalise` at the [trial stop](../../../tools/opam/certirocq-compatibility.md#native-trial-verdict).
The recorded trial and production oracle remain unchanged.

Qualify the copied-prefix and update bounds from
[PR 99](https://github.com/WasmCert/WasmCert-Rocq/pull/99), zero-length
updates from [PR 100](https://github.com/WasmCert/WasmCert-Rocq/pull/100)
and the default vector and read-before-write behavior from
[PR 108](https://github.com/WasmCert/WasmCert-Rocq/pull/108). Check the
default suffix, overflow, both overlap directions and persistence of the old
value. Compare the [list-backed memory proposal](../../implementation/upstream-prs.md#upstream-54)
with the array implementation and audit assumptions on the specialized
interpreter theorem. Q34g still owns Core 3.0 coverage, concrete numerics
and SIMD, the parser, host behavior and native refinement.

### Iris-Wasm: the robust-confinement theorem family

**Authorship and vetting.** Xiaojia Rao, Aïna Linn Georges, Maxime Legoupil, Conrad Watt, Jean Pichon-Pharabod, Philippa Gardner and Lars Birkedal, [*Iris-Wasm: Robust and Modular Verification of WebAssembly Programs*, PLDI 2023](https://doi.org/10.1145/3591265).

**Artifact.** `logsem/iriswasm` revision `e37f8387a1171d104d78a2f77f9e637e090cf3d4`. [theories/iris](https://github.com/logsem/iriswasm/tree/e37f8387a1171d104d78a2f77f9e637e090cf3d4/theories/iris) contains `logrel/iris_interp_instance_alloc.v` (`interp_instance_alloc`), `examples/stack/stack_robust.v` (`instantiate_client`), and the verified `valid_push`, `valid_pop`, `valid_new_stack` clients. The README maps paper theorems to these symbols. Its current opam metadata requests Coq >=8.20.1, Iris >=4.3.0 and CompCert >=3.15 among its dependencies; that is not local compatibility evidence.

**Terms and disposition.** [LICENSE](https://github.com/logsem/iriswasm/blob/e37f8387a1171d104d78a2f77f9e637e090cf3d4/LICENSE) is MIT, copyright 2024 Logic and Semantics at Aarhus University. Dependency and inherited-file notices still need decomposition before importing a closure. This is a closer R-14-013a robust guest-confinement exemplar than type safety alone: adversarial modules are constrained by explicit interfaces in its Wasm 1.0 host model. Adapting the logical relation to full pinned Core 3.0, manifest host calls and actual CHERI-bounded interpreter is substantial work. It supplies no proof about `HandlerGraph.v`'s native nodes merely because both systems have modules.

### WasmCert-Isabelle: independently mechanized comparison

Conrad Watt's reviewed [AFP WebAssembly entry](https://isa-afp.org/entries/WebAssembly.html) accompanies the CPP 2018 lineage. Its session includes `Wasm_Soundness`, `Wasm_Checker_Properties`, `Wasm_Interpreter_Properties` and the explicit `Wasm_Axioms` interface. AFP describes a verified type checker and interpreter, with only partial extraction support in this entry. It is an Isabelle/HOL development, not a Rocq library; an exact compatible Isabelle release is not established in this survey.

The entry's actual [AFP licence instrument](https://isa-afp.org/LICENSE) is BSD-3-Clause for BSD-marked files, with contributing-author notices and non-endorsement. **Independent theorem/specification comparison** for R-14-013b and numeric/host assumption review, not a source import. The 2018 entry is not evidence of full current Wasm 3.0, SIMD or the platform's host-confinement theorem. Same-language WasmCert-Coq is the nearer curation route; independent formalization is valuable evidence for checking the agreement gap. R-14-013b requires full Core 3.0, not an assertion that these candidates already prove its GC, typed-reference, exception, memory64 or deterministic numeric cases. Q34g records each gap in the complete-language matrix; incomplete development builds cannot close the release gate. Curation and both engine theorems must cover every feature before that claim.

## Sources that inform the search but are not qualified imports

### Unute session refinement and isolation

[Kashiwa et al., Unute, §§4–5 and 6.4](https://arxiv.org/pdf/2612.42643v1)
relate WasmCert's Wasm 1.0 store to an instance in CompCert C on x86-64.
The proof stops at the C syntax tree. Printing has a separate round-trip
check. The model assumes corresponding host functions and runtime behavior
and stops at the trap handler's entry. The call relation preserves effects
before a trap. Failed instantiation leaves imported memory unconstrained
by that theorem, a gap the [host comparison](../../implementation/contracts/wasm-execution.md#unute-session-comparison)
tests explicitly.

For [Q34g](../../../PLAN.md#wasm-delivery), relate the same memories,
tables, globals and import bindings across start, calls and suspension.
Prove that successful preparation establishes the engine's initial premises
together, then that each return establishes the next call's premises.
Relate effects up to a trap to the pinned semantics before retiring the
binding. Prove confinement at each step, including reads and temporary
writes invisible in the final state. Discharge the host and layout premises
against the actual adapters and backing. Keep the [guest object judgment](../../spec.md#r-14-013i)
separate. A module can stay inside its arena while crossing an object boundary.

### Guest object evidence

**2026-12-14.** Almide's Rocq [`accepts_spatial`](https://github.com/almide/almide/blob/2de4216cb3332a44bd41b4c749b6a314bd6287e0/proofs/SpatialCert.v#L464)
requires well-formed memory, block coverage and a modeled run.
[`certified_memory_safe`](https://github.com/almide/almide/blob/2de4216cb3332a44bd41b4c749b6a314bd6287e0/proofs/Certified.v#L286)
also depends on fresh and valid allocation, ownership, initialization
and agreement of the access traces. The [implementation](https://github.com/almide/almide/blob/2de4216cb3332a44bd41b4c749b6a314bd6287e0/docs/design/MEMORY-SAFETY.md)
emits witnesses with Wasm and independently decodes the bytes in CI.
That comparison is unproved. Direct Rocq checks cover selected shapes.
The project offers [MIT or Apache-2.0](https://github.com/almide/almide/blob/2de4216cb3332a44bd41b4c749b6a314bd6287e0/LICENSE).

The [Iris-RichWasm authors](https://github.com/RichWasm/iris-richwasm/blob/4c538db08f20a1f1c11991482b78ed85d40ae2f1/README.md)
show how to state a typed import contract in [`example_swap_safe`](https://github.com/RichWasm/iris-richwasm/blob/4c538db08f20a1f1c11991482b78ed85d40ae2f1/theories/examples/swap.v).
The reported assumptions of `fundamental_typing` include classical
principles, functional extensionality and `Eq_rect_eq`. Its [MIT license](https://github.com/RichWasm/iris-richwasm/blob/4c538db08f20a1f1c11991482b78ed85d40ae2f1/LICENSE)
leaves dependency review open. Use the proof structure only.

For Q50c, bind detached evidence to each decoded access and its live
object, field extent, rights and initialized bytes. Derive coverage from
the unchanged module independently of producer claims. Reject an omitted
access and an offset into the next field even when the arena check succeeds.
At an import, prove who owns the object through suspension, cancellation and
restore. Reject reuse of the old evidence after an import binding changes.
R-14-013i still requires every reachable execution over the pinned Core
semantics and actual host, including externally produced modules.

### Guest collector proof starting point

Read 2026-09-24: [CertiGraph](https://github.com/CertiGraph/CertiGraph/tree/e42b44f4aad981210d56f9fa228414f09efd687c)
offers finite graph/reachability libraries and the
[`body_mark` proof](https://github.com/CertiGraph/CertiGraph/blob/e42b44f4aad981210d56f9fa228414f09efd687c/mark/verif_mark_bin.v).
Its [MIT licence](https://github.com/CertiGraph/CertiGraph/blob/e42b44f4aad981210d56f9fa228414f09efd687c/LICENSE)
names Hobor, Wang, Cao and Mohan. Q34g should compare its graph and marking laws
before authoring equivalent guest-GC lemmas. The inspected dependency tuple is
Rocq 9.1, VST 2.16 and CompCert 3.17; compatibility with the locked environment
and actual transitive assumptions remain to qualify. Imported proof irrelevance
or functional extensionality cannot enlarge the admitted assumptions.
Binary-graph marking does not establish arbitrary Wasm type graphs, host roots,
reference identity, bounded resumable nonmoving collection, CHERI refinement
or WCET. This is an adaptation candidate with no additional estimate discount
before that bridge is demonstrated. No collector source is incorporated.

**Client-interface reading, 2026-10-12.** Wang, Stark and Appel's
[*Verification of a Generational Garbage Collector*](https://arxiv.org/html/2609.13186v1)
adds a useful method to that reading: verify a real mutator against the
collector API before treating the API as adequate. Its moving, generational
collector and range-comparison semantic extension do not match the selected
nonmoving Wasm arena. Appendix A links `v2.0`, peeled revision
`a2db4cf823730a104ddbde7f170627a47fc2f1b7`; that
[release README](https://github.com/CertiGraph/CertiGraph/blob/a2db4cf823730a104ddbde7f170627a47fc2f1b7/README.md)
advertises Coq 8.13, VST 2.8 and CompCert 3.9, and its tree lacks the paper's
`CertiGC/assumptions.v` and mutable-update proof. The API reading therefore
uses the already-held `e42b44f4aad981210d56f9fa228414f09efd687c`, whose
[licence](https://github.com/CertiGraph/CertiGraph/blob/e42b44f4aad981210d56f9fa228414f09efd687c/LICENSE)
carries the MIT notice above. This qualification selects no older
dependency tuple and establishes no build at the locked prover.

Q34g consumes this reading at its first collector/interface proof, before
expanding the GC proof library. Compare these actual upstream interfaces with
the local nonmoving representation rather than porting the collector:

| Upstream interface at the selected revision | Q34g consumer question |
| --- | --- |
| [`garbage_collect_spec` and `int_mutable_update_spec`](https://github.com/CertiGraph/CertiGraph/blob/e42b44f4aad981210d56f9fa228414f09efd687c/CertiGC/gc_spec.v) | Does the local contract retain every live typed reference across field update and collection, including a host-held root? |
| [`frames_rep_localize` and `roots_rep_update_frames`](https://github.com/CertiGraph/CertiGraph/blob/e42b44f4aad981210d56f9fa228414f09efd687c/CertiGC/spatial_gcgraph.v) | Can a client publish, inspect and retire roots while framing the rest of the arena and preserving reference identity? |
| [`garbage_collect_spec_preconditions_imply_isomorphism`, `mutable_graph_update_sound` and `mutable_update_gc_ready`, collected by the assumption audit](https://github.com/CertiGraph/CertiGraph/blob/e42b44f4aad981210d56f9fa228414f09efd687c/CertiGC/assumptions.v) | Which graph-preservation laws transfer, and which copying/generation premises must be replaced by local nonmoving laws? |

The smallest local client allocates a cyclic graph, updates a field, retains a
host root across a bounded collection suspension, then removes that root and
reclaims only unreachable objects. Its proof connects the pinned Wasm
transitions to the collector contract, demonstrates stable identity and
complete roots, and refutes omitted-root and premature-reuse variants. That
is an acceptance slice of the existing Q34g refinement, with Q34f consuming
the host-root interface; it adds no collector or estimate cell. Before any
source adaptation, audit the selected theorem closure under R-05-164 and
prove the representation bridge. The upstream audit itself distinguishes
legacy external-call results from missing internal body proofs. Neither a
paper nor the audit command supplies local acceptance. Bounded progress,
resumption, CHERI confinement and local source-to-binary refinement stay
Q34g's obligations. Stop at the interface comparison if the bridge is not
useful; the existing local route remains available without a new dependency.

The [shared Wasm corpus](../../implementation/contracts/wasm-execution.md#shared-upstream-corpus)
records the official tests and wasm-tools as untrusted engineering start-froms,
distinct from the semantics and theorem sources above.

### Scry: Wasm abstract domains proved over their own models

**Reading dated 2026-10-02. Authority and artifact.** Ralf Anton Beier and scry contributors, PulseEngine; [pulseengine/scry](https://github.com/pulseengine/scry/tree/8e6bed142052bd94446716a36cd523f663001c20), one commit past its `v3.3.0` tag, a tool repository with no paper of its own. It is a sound abstract interpreter for Core Wasm modules, written in Rust. Its `proofs/rocq/` holds twenty files for Rocq 9.0. They import only Stdlib and declare no `Axiom`, global `Parameter`, `Admitted` or `admit`; their only assumptions are section variables and hypotheses, discharged at each section's end. They prove lattice laws and transfer soundness for its interval, region, reachability, call-graph, octagon, pentagon, polyhedra, known-bits, float, segment and handle-state domains, each over a model the file defines. `Soundness.v`'s interval `add_sound` is stated over unbounded integers. `WrapAdd.v`'s `i32_add_wrap_sound` proves the shipped `i32.add` transfer sound against two's-complement wrapping, which the file models directly; it is the only transfer stated against wrapping semantics. The upstream README lists float rounding, known-bits at 32 and 64 bits and the polyhedra entailment as tested rather than mechanized, and it defers importing WasmCert-Coq as the concrete model.

**Use and limits.** No obligation here asks for an analysis of Wasm. R-14-013a confines a guest by pure interpretation, and R-14-013e admits a bundle by verified validation, so neither reads an analysis verdict. [The selected execution representation](../../implementation/contracts/wasm-execution.md#selected-execution-representation) elides no check on an inferred invariant. Native admission is the CHERI-TAL check over the final RV64 binary, and R-05-085 makes Wasm no native target. The theorems concern scry's own transfer functions over its own models, not WasmCert-Coq or the pinned Core 3.0 semantics, so they would not serve Q34g's refinement even if an elision pass were selected. The interval and wrapping lemmas are short Stdlib arguments that a local proof would restate over its own definitions.

**Terms and disposition.** `MIT OR Apache-2.0`, as [the third-party record](../../../THIRD-PARTY.md#webassembly-toolchain-and-rocq-extraction-readings) reads them; its Apache appendix names a sibling project's contributors. Reference only; nothing is copied.

### Other source leads

**SpecTec and the official specification.** [The official adoption announcement](https://webassembly.org/news/2025-03-27-spectec/) describes generation of Rocq definitions and then-current Wasm 1.0 soundness work. The inspected `WebAssembly/spec` revision `95dffb694caa11c3663203f2756dda9bf24c2021` contains `specification/wasm-3.0` and `wasm-latest`, but no tracked `.v` proof files. Its root [LICENSE](https://github.com/WebAssembly/spec/blob/95dffb694caa11c3663203f2756dda9bf24c2021/LICENSE) delegates by directory, including Apache-2.0 for SpecTec and W3C terms for document material; the inspected tree has no `spectec/LICENSE` to complete that named pointer. No blanket licence conclusion or full soundness-import claim is drawn from it. It is the required tracked **semantic upstream** for R-14-013b/d; locating and checking the exact generated proof artifact and admitted-version frontier remains necessary. The separate SpecTec repository now carries an OCaml Rocq emitter. The merged
tree contains no tracked `.v` files, and the PR lists Rocq CI as outstanding.
Q34g still needs the exact emitted artifact and its proof and version coverage,
including the outstanding slice and update-path bounds. [Rocq emitter PR](https://github.com/Wasm-DSL/spectec/pull/207) · [Bounds follow-up](../../implementation/upstream-prs.md#upstream-44)

**Verified Protocol Buffers.** Qianchuan Ye and Benjamin Delaware's [CPP 2019 paper](https://doi.org/10.1145/3293880.3294105) verifies a realistic Protocol Buffers subset in Coq and validates against official conformance tests. Its deliberately many-to-one accepted encodings make it a useful counterexample to equating codec correctness with R-05-051a. A source revision and applicable source licence are not established here, so this is a published proof reference only, not an import candidate.

**DEFLATE.** Christoph-Simon Senjak and Martin Hofmann's [*An Implementation of Deflate in Coq*, FM 2016](https://arxiv.org/abs/1609.01220) proves canonical prefix-code machinery and encoder/decoder inversion. It is relevant inside some archive/image/document families, but the word *canonical* in a Huffman code construction does not assert a unique compressed representation of each decompressed value. A redistributable source revision, licence and current Coq build are not qualified here. No claim of a whole ZIP, PNG or document parser follows.

**ASN1SCC and Stainless.** Mario Bucev, Samuel Chassot, Simon Felix, Filip Schramka and Viktor Kunčak's [ASN.1/ACN case study](https://arxiv.org/abs/2412.07235) links the generator to `maxime-esa/asn1scc` and generated proofs to `epfl-lara/fovcom`. It proves runtime safety and inversion for the base library and records, with sums/arrays described as further steps. This is valuable R-05-048/R-18-029 reference and oracle work; no blanket compiler correctness, whole-ASN.1 inversion or source-licence qualification is claimed. It uses Stainless/Scala, not the required Coq-to-Narcissus path.

## Format coverage and remaining gaps

These are search dispositions, not new format selections or a substitute for CJ-FORMAT's missing enumeration.

| Required family or consumer | Closest qualified evidence | What is still owed here |
| --- | --- | --- |
| Cellular RRC UPER/aligned PER | VUPER; ASN1SCC case study | Licensed source for VUPER, complete selected ASN.1 semantics, aligned-PER coverage, verified Narcissus front end and bounded copy-once lowering |
| 5G NAS IEI/TLV | Narcissus combinators; RecordFlux/EverParse as independent exemplars | Hand-transcribed TS 24.501 descriptor and the specifically required differential-oracle coverage |
| 802.11 MLME and USB; APDU/TPDU | Narcissus binary combinators | Each actual grammar, legal source material, bounded tables and full descriptor fidelity review; Ethernet is not MLME and DER is not APDU |
| IDL, pack and manifest; content addresses and cache keys | Narcissus; Cheerios; ASN1*/EverCBOR non-malleability | Exact local descriptor, rejection of all alternate encodings, full-input consumption, copy-once memory proof and R-05-051a theorem |
| X.509 certificate chains (DER) for TLS peers | ASN1* non-malleable DER; Vest's ASN.1 path and Verdict's X.509 parsers as independent oracles | The Narcissus chain descriptor, the crown-jewel validation-policy row, the validator's binding to the [§5](../../requirements-register.md#5-languages--verification) core and its admitted-image trust-anchor set (R-12-032a) |
| Image and archive formats | QOI functional proof; DEFLATE published proof | Actual selected format inventory and complete bounded parsers; codec-subalgorithm proofs do not establish container validity |
| Media/audio/video | General binary combinators | No qualified complete Coq codec proof identified for a selected format; codec choice, format grammar, numeric kernels and WCET remain separate |
| Fonts | General binary combinators | No qualified complete font parser/rasterizer proof identified; grammar and rendering safety remain separate |
| Documents and textual schemas | Vermillion and CoStar JSON/XML examples | Selected document formats, lexers, depth/size limits, canonical identity encodings and semantic processing |
| Model-shape descriptors and media graph bindings | Narcissus and canonical-format exemplars | Exact nonrecursive model schema and canonicity; no weight correctness claim, no handler-selection policy chosen |
| Wasm guest content | WasmCert-Coq, Iris-Wasm, independent Isabelle proofs | Complete Core 3.0, verified binary parser, concrete numerics/SIMD and array models, host-manifest relation, bounded native interpreter refinement and robust confinement |

The immediate integration decision is therefore **inventory and cited proof interfaces only**. Importing a new development without a matching consumer theorem would add licensing and dependency burden while leaving the actual obligation unchanged. The first practical adaptation targets are Narcissus descriptor qualification, a licensed UPER correspondence study, and a WasmCert/Iris-Wasm assumption and version audit. Existing local proofs remain intact; none is relabelled complete because an external theorem has a similar name.

## Bounded peer agreement

R-17-016b permits a scoped peer-agreement theorem when both implementations' semantics are available; Q28c owns the bounded pilot. Canonicity of the local descriptor alone supplies no such theorem. Conversely, proving agreement is not categorically impossible: Sénizergues proves decidability of deterministic pushdown language equivalence, and two terminating parsers over a common finite input domain admit exhaustive comparison. A schema-bounded local parser does not establish that an independent peer is bounded or deterministic in the same sense. [*The equivalence problem for deterministic pushdown automata is decidable*, ICALP 1997](https://doi.org/10.1007/3-540-63165-8_221)

The bounded pilot publishes a canonical local descriptor and a cooperating peer's versioned descriptor, with the byte-length ceiling, field/depth bounds, configuration and end-of-input convention explicit. For every byte string in that domain, it compares acceptance, consumed input and decoded values under a declared relation. A disagreement yields a concrete byte string and both outcomes; agreement yields a theorem checked by the existing Rocq kernel, not a new trusted equivalence service. Exhaustion is an incomplete comparison and never agreement. Language equality without the decoded-value relation is insufficient: two parsers can accept exactly the same bytes and assign different lengths, identities or privileges.

Acceptance additionally requires the existing parser/refinement routes to connect each descriptor to the named deployed implementation and configuration, a nonempty accepted witness, and rejection or mismatch witnesses that exercise duplicate fields, alternate encodings, trailing input and boundary lengths where those constructs exist. The report states unmodeled versions, extensions, streaming states and input lengths explicitly. If peer code or correspondence is unavailable, the result remains descriptor-level agreement and grants no deployed-peer claim; differential tests remain the evidence for that boundary. No peer artifact, equivalence proof or source import is supplied by this contract.
