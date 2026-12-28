# Fiat-Crypto emission contract

This document owns M3.4c-ii's derivation recipe, destination, licensing decision and acceptance predicate under R-05-060. The [project plan](../../PLAN.md) owns item completion; the [third-party ledger](../../THIRD-PARTY.md) owns incorporated upstream records.

## Destination and license decision

The selected generator is `mit-plv/fiat-crypto` at `88d4884b1206953d47654a6d91b0fab7849a4866`, the exact `upstream/fiat-crypto` gitlink. Its own `COPYRIGHT` offers MIT, Apache-2.0 or BSD-1-Clause. This project elects Apache-2.0, as its existing ledger does. The selected revision's `LICENSE-APACHE` and `AUTHORS` were read before incorporating its output; generated output retains the upstream authors' notice and all notices emitted by the generator. The generator and its libraries are build-time inputs, not artifacts to distribute from this repository. Every nested dependency used to build it needs its own license receipt; no permission for a dependency is inferred from Fiat-Crypto's election.

Generated field routines belong under `tools/generated/fiat-crypto/` as C inclusion headers, with `// SPDX-License-Identifier: Apache-2.0` in the opening comment. The generator emits static/internal routines suitable for inclusion into a consuming translation unit. The `.h` suffix describes that interface and already has a K-52/K-53 comment-syntax ruling; it does not hide an unruled file kind. The provenance wrapper is an explicit reproducible transformation, not a claim that a wrapped header is byte-identical to raw stdout. No generated field arithmetic belongs in the modified Sail model, whose upstream bytes have their own BSD-2-Clause boundary and `-text -eol` rule. No checker exemption or license-map change is needed.

Each emitted header retains the raw generated body and surrounds it with the recorded SPDX, copyright, immutable-source notice and C inclusion guard. The generator body carries its exact command. A JSON manifest beside it carries the pin, nested revisions and source-archive hashes, invocation, generator identity and raw/wrapped hashes; the companion vector receipt records verification results. A local original Python driver may reproduce/check the envelope; it must reject a different pin, missing generator, failed invocation or mismatching output. Generated code is not manually repaired. Raw stdout, stderr and toolchain/build logs remain under the assigned native lane; retained receipts identify them.

## Field and representation scope

The first recipe covers the two standard prime-field examples the selected upstream documents: `2^255 - 19` and `2^256 - 2^224 + 2^192 + 2^96 - 1`. These are explicit field-arithmetic artifacts, not a decision to admit any complete curve protocol or platform cipher suite. The selected 32-bit limb representation uses ordinary bounded-width C intermediates rather than requiring a new 128-bit primitive from the future purecap backend. Their host compilation is not a target refinement proof.

The intended generator commands are:

```
fiat_crypto unsaturated-solinas 25519 32 10 '2^255 - 19' carry_mul carry_square carry_scmul121666 carry add sub opp selectznz to_bytes from_bytes --static
fiat_crypto word-by-word-montgomery p256 32 '2^256 - 2^224 + 2^192 + 2^96 - 1' --static
```

The exact executable path, flags and all output transformations are frozen by the recorded successful recipe, rather than inferred from these examples. A second party must build or identify the generator at the recorded parent and nested revisions, run each invocation twice, and compare byte-for-byte raw and wrapped output hashes. A binary built at another source revision cannot witness generation at the selected pin.

## Research handoff for future field and code parameters

The emitted arithmetic for 25519 and P256 uses fixed primes. A future field or code generator that chooses new parameters can use the survey's [finite-field factorization results](../background/open-math-conjectures.md#deterministic-polynomial-factorization-over-finite-fields) and [Dirichlet GRH proof](../background/open-math-conjectures.md#generalized-riemann-hypothesis-for-dirichlet-l-functions) to analyze its search cost.

For a future field or code construction, make the finite representation explicit: a prime `p`, and, for an extension, an irreducible defining polynomial over `F_p`. Supply checked finite primality/irreducibility evidence and prove any factorization output reconstructs the input with the claimed multiplicities and irreducible factors. A reducible defining polynomial, a composite modulus or an omitted repeated factor is a useful negative witness. The March 2026 structured factorization progress for Reed-Solomon decoding only applies after proving its particular input structure. For general inputs, the survey reduces extension-field factorization to the claimed prime-field algorithm. A generator using that route must implement the fixed-space calculation over the prime field, handle zero derivatives and account for the chosen basis and bit costs. Its time guarantee depends on the prime-field claim and its analytic input. Include a repeated factor in characteristic two to exercise multiplicity recovery. The [decoder proof handoff](../assurance/proof-reuse/hardware.md#research-handoff-for-future-code-and-decoder-proofs) owns the subsequent code-specific bridge.

For example, a generator that needs a square root modulo a new odd prime `p` can use Tonelli–Shanks with a quadratic nonresidue found by a deterministic search. Dirichlet GRH supplies the analytic premise that bounds this search to `O((log p)^2)` candidates. Cogentic reports a direct deterministic construction with a subexponential bit bound independent of that analytic argument. For a proposed workload, specify the modulus size, count modular operations and scratch, and verify the selected nonresidue `z` by checking `z^((p-1)/2) = -1 mod p`. A consumer can check a proposed root by squaring it. These checks need only the selected prime field. [Nonresidue bound](https://arxiv.org/html/2404.08380v2#S1.SS1) · [Cogentic, Theorem 1.2](https://github.com/google-research/google-research/blob/4a7bc8ab0bc770e71a259b7966c500496b99010a/cogentic_research_papers/deterministic_factoring_l34/README.md)

The [extended Riemann and Hecke results](../background/open-math-conjectures.md#extended-riemann-hypothesis-and-hecke-l-functions)
provide a candidate argument for the uniform zero-free strip used to find
auxiliary primes. Alpöge–Anonymous–Claude's verified `ExtendedRiemannHypothesis.Statement`
covers `Re(s) > 0` for Dedekind zeta (removing the pole via `(s - 1)`) and
closes Artin holomorphy. For family 142's finite-order Hecke characters, match
the characters and omitted factors and check the boundary at `Re(s) = 1`
separately, allowing the principal pole; a zero-free open strip alone leaves
that boundary undecided. Retain the finite primality and reconstruction checks
regardless of the search method.

## Acceptance predicate

The generation half is accepted only when:

1. The parent and every used nested source revision, own license files and intended distribution are recorded. The fixed proof switch is unchanged.
2. The recorded pinned generator is actually executed successfully for each named field; the manifest identifies its executable and build environment. Existing pre-generated upstream C alone is insufficient.
3. Two runs of each exact command produce identical raw bytes; the deterministic envelope produces the checked-in header bytes. The manifest and tracked outputs agree by hash.
4. The headers compile as the declared inclusion interface. Bounded arithmetic/serialization tests agree with an independent integer reference at representative edges. These checks establish a local artifact, not whole-curve correctness, constant-time target execution, WCET or backend refinement.
5. K-52/K-53 and the scoped artifact check pass. Any source change invalidates the recorded result and requires regeneration. Licensing/provenance records are integrated by the owner before item completion is recorded.

If the current generator cannot be built or run, record the exact failed tuple and command. The destination and acceptance contract remain an authored checkpoint; no emission or reproducibility result may be fabricated from the historical build, upstream checked-in output or a successful package installation.

## Current emission and replay <a id="current-2026-12-24-emission-and-replay"></a>

[Hosted qualification](https://github.com/symbiogenesis/FreeHold/actions/runs/52224590044)
at `41b52483276dd34511fc2bfb47cef31d03b70a76`, attempt 1, rebuilt
`88d4884b1206953d47654a6d91b0fab7849a4866` with its exact nested revisions
in a fresh Rocq 9.3.1 and OCaml 5.4.1 switch. The before and after exports
matched the [replay lock](../../tools/opam/rocq.lock) byte for byte
(SHA-256 `c7cfe26d2f93d755ae37b4eeccb6265adb5605380494083ac5b7a7a7a1a3da31`).
The generator executable has SHA-256
`50b8882751dee6ba69cf5187e23f9ddd3903d31977ecb2c128389b7b49fc9e57`.
The [source check](../../tools/fiat_crypto_emit.py#verify_source_tree)
requires the pinned parent Git index and unchanged archive contents after
the build. The parent and nested license instruments match the 2026-10-19
[license receipt](retained-evidence/dependencies-20261019/fiat/licenses.json)
byte for byte.

The [generated manifest](../../tools/generated/fiat-crypto/manifest.json) binds
the raw and wrapped hashes, exact archives, executable, recipes and emitter
identity for the tracked headers. Both raw field bodies match the 2026-10-19
emission byte for byte (`25519_32.h`:
`0600b8d461d3bf94199efced49097c7682623ed27a4c146d7dde103859338ef0`; `p256_32.h`:
`1cce0302f067c020553c06eae6547430bd6f1ff8d9198cd1258de2c8888ea0ca`). Repeated
emission, `--check`, and the [native vector check](../../tools/fiat_crypto_vectors.py)
passed all 6,786 operation results across 377 pairs per field. This makes no
divstep, target-refinement or timing claim.

The earlier 2026-10-19 emission at `1e721c6f18c43b90922e7bc57fd64848e5cff2be`
remains in `retained-evidence/dependencies-20261019/fiat/` with its
[build receipt](retained-evidence/dependencies-20261019/fiat/build.json),
[before and after export hashes](retained-evidence/dependencies-20261019/fiat/switch-exports.json),
[independent source and build review](retained-evidence/dependencies-20261019/fiat/independent-review.json),
[isolated emission replay](retained-evidence/dependencies-20261019/fiat/independent-emission.json),
[vector receipt](retained-evidence/dependencies-20261019/fiat/vectors.json.archive.gz)
and [license receipt](retained-evidence/dependencies-20261019/fiat/licenses.json).

## Reproduction procedure

Initialize the exact parent and nested gitlinks in an isolated checkout.
The [hosted archive step](../../tools/ci/fiat_qualification.py#sources)
uses `git -C <repository> -c core.autocrlf=false -c core.eol=lf archive --format=tar HEAD`
for each repository to preserve script line endings. Clone the pinned parent
with `--no-checkout` and run `git read-tree HEAD` in the new tree before
unpacking the archives at their recorded relative paths. The generator build
queries that index. From the unpacked Fiat root run

```
opam exec --switch=verifiedos-rocq-9.3.1-ocaml-5.4.1 -- make -j2 SKIP_BEDROCK2=1 'COQC=/root/.opam/verifiedos-rocq-9.3.1-ocaml-5.4.1/bin/rocq c' standalone-unified-ocaml
```

The explicit `COQC` applies to recursive builds too. The manifest names the actual executable and the full build recipe; the environment binds the measured prover and OCaml versions to the current proof lock and both export hashes. The host inspector refuses missing or changed identities, a changed lock, unequal exports and a build recipe that does not use that compiler explicitly. A build receipt records an observed build rather than attesting that an arbitrary executable came from a claimed archive.

The selected [license receipt](retained-evidence/dependencies-20261019/fiat/licenses.json)
records the exact parent and nested instruments. Fiat-Crypto and Rewriter offer
MIT / Apache-2.0 / BSD-1-Clause, with Apache-2.0 elected. Coqprime's own instrument
is LGPL-2.1; Coqutil, Rupicola, Bedrock2, Kami and the coq-scripts copies carry MIT
terms; riscv-coq carries BSD-3-Clause. The generator, archives, libraries and proof
objects are external build inputs. Only the two generated field headers are
incorporated; no nested input's terms are inferred from another grant.

For a preserved or rebuilt generator, run these in the guest, replacing `<checkout>` and `<native>` with the assigned checkout and its native `/root/build` lane. Create the emission/replay directories before using them:

```
python3 <checkout>/tools/fiat_crypto_emit.py --emit --generator <native>/fiat-a/source/src/ExtractionOCaml/fiat_crypto --work-dir <native>/fiat-emit --source-receipt <native>/fiat-a/archives/manifest.json --build-receipt <native>/fiat-a/build-receipt.json
python3 <checkout>/tools/fiat_crypto_emit.py --check --generator <native>/fiat-a/source/src/ExtractionOCaml/fiat_crypto --work-dir <native>/fiat-check --source-receipt <native>/fiat-a/archives/manifest.json
python3 <checkout>/tools/fiat_crypto_vectors.py --work-dir <native>/fiat-vectors
```

The source receipt is a JSON array of `path`, full `revision` and sibling tar `archive` basename, in the tracked manifest's order; the driver hashes each archive itself. A fresh `--emit` requires a successful build receipt naming this source pin, executable and digest, the exact reviewed build command and the measured unchanged locked environment. A rebuilt executable with a different digest is refused by `--check` until its build provenance is reviewed. Generator binaries need not themselves be reproducible across build environments. Each run retains stdout and stderr under the caller's own native work directory.

The [vector receipt](retained-evidence/dependencies-20261019/fiat/vectors.json.archive.gz) records GCC 15.2.0 compiling the inclusion interface with `-std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-function -shared -fPIC`. Each field passes 377 canonical-input pairs: the cross-product of 11 edges plus 256 reproducible pseudorandom pairs. Multiplication, squaring, addition, subtraction, negation, both selections, byte round trip and scalar-121666 multiplication or Montgomery one produce 3,393 checked results per field, 6,786 total, against Python integer arithmetic. P256's `divstep`, `divstep_precomp`, `msat` and `nonzero` routines remain outside that campaign; no target timing, constant-time execution, complete curve protocol or compiler-refinement claim follows.

The focused host tests reject altered/missing headers, an incomplete output set, the wrong parent pin, changed source archives, a non-sibling archive path, changed owner bytes, a missing generator path, the wrong prover or OCaml identity, a stale proof lock or export hash and a different build recipe. K-88 checks the host-readable record and hashes without running Fiat; native replay executes the recorded generator twice per recipe. The third-party ledger owns the incorporated source and license records. The retained JSON files contain original observations and identities, with no upstream source, compiled proof library or generator executable.
