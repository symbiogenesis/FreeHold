# Post-quantum functional reference contract

This contract opens the shared-helper and scheme work in M3.4b. The normative algorithm editions are [FIPS 203, published 2024-08-13](https://doi.org/10.6028/NIST.FIPS.203) and [FIPS 204, published 2024-08-13](https://doi.org/10.6028/NIST.FIPS.204). Their publication pages and errata must be checked when qualifying a vector campaign. The selected parameter sets are ML-KEM-1024 and ML-DSA-87. This document does not change R-05-058, R-05-059, R-05-004a or the frozen suite.

The shared interface is a degree, modulus, root, transform layer count and inverse scale, together with canonical modular coefficients, polynomial addition, multiplication in the negacyclic ring, complete and incomplete transforms, little-endian bit packing, compression and centered reduction. ML-KEM uses seven transform layers and quadratic residue factors; ML-DSA uses eight layers and linear factors. A polynomial identity must state its degree and coefficient bounds. Equal results on selected polynomials are examples, not a general inverse theorem. General transform inversion requires the shape and inverse-root premises to be proved for each selected ring. General encoding roundtrips require width, coefficient bounds and alignment premises. Fixed-width fields reject malformed input instead of silently truncating a zip or padding a missing field.

The hash interface binds SHA3-256, SHA3-512, SHAKE128 and SHAKE256 to the local Keccak reference. Matrix sampling uses rejection sampling, not reduction modulo the ring modulus. Noise sampling consumes the prescribed bit groups. A finite sampling budget may report exhaustion; it must not fabricate a coefficient, reuse a byte or emit a partial polynomial. A fuelled signing loop reports exhaustion separately from success and makes no claim that every input terminates within that budget.

ML-KEM key generation, encapsulation and decapsulation preserve FIPS 203's byte encodings, matrix index order, seed domain separation, public-key modulus check and decapsulation-key hash check. Decapsulation compares the complete re-encryption with the received ciphertext and selects the rejection key on mismatch. ML-DSA key generation, signing and verification preserve FIPS 204's seed expansion, matrix and mask sampling, decomposition, challenge, hint encoding and strict response bound. Its Fiat-Shamir-with-aborts loop is distinct from ML-KEM's Fujisaki-Okamoto re-encryption check. The public signing wrapper binds the context and requires supplied hedging randomness under R-05-004a; an internal deterministic test input does not authorize deterministic production signing.

Acceptance requires compiled, assumption-audited definitions and theorems per file; positive cases with fully instantiated premises; an actual transform inverse theorem over arbitrary bounded coefficients; a codec inverse theorem at its stated domain; independent standard-vector campaigns for each executable scheme; and refusals for failed re-encryption, an over-bound signature response, noncanonical encodings and malformed lengths. Each vector record identifies an official source revision and bytes, operations covered, comparison method and any hash or extraction boundary. Locally generated examples are labeled as such and never described as standard vectors. Mutation results distinguish compilation failures, detected changes and unexplained survivors.

Acceptance is conjunctive. A structural scheme with abstract oracles, finite examples or an incomplete standard adapter does not close M3.4b. Any remaining arithmetic, sampler, signature or campaign work stays explicitly open. Computational reductions, target code refinement, binary constant time, masked hardware, entropy quality and production side-channel security are separate obligations.

## Executable-oracle dependency refresh

The independent oracle uses OpenSSL 3.5.9 on the 3.5 LTS line. The
[hosted qualification workflow](../../tools/ci/README.md#openssl-oracle-refresh)
can select 3.5.10 for the three campaigns below. Focused native checks alone
do not qualify the candidate. Each release has its own
[archive, revision and license record](../../THIRD-PARTY.md#post-quantum-validation-inputs).
A single source/build identity owner governs the boot-signature,
ML-KEM, ML-DSA and image-signing consumers. Private source installation leaves
the system package unchanged. A source-built receipt identifies its source
license and successful build; it must not claim the distribution package's
copyright file, version or fixed architecture-specific library path.

Before invoking the oracle, verify the selected release, source/build manifest,
executable and actually loaded crypto library. Refuse an unknown version, foreign
loaded library or stale build identity. Retain the same default-provider APIs,
parameter sets, test entropy, message/context conventions and success/refusal
interpretation. Version refresh never relaxes a positive or refusal predicate.

Acceptance requires a real private build and focused positive, corruption and
malformed-length controls. Renew the complete boot-signature campaign with its
Gallina comparison, the ML-KEM oracle population against a matching complete
vector baseline, and the ML-DSA exact/cross/refusal population against its matching
extracted baseline on hosted CI. Full suites remain CI-only. Host CI and Guest CI
do not execute these separate campaigns and supply no substitute verdict. Retain
the run, tested revision, source and producer identities and actual results;
historical observations retain their tested editions. Target streams need no
restaging solely for this external oracle refresh when their authored source,
model, compiler and required staging identities remain valid.

## Security-premise qualification

The [Signal binary proof](proof-reuse/protocols.md#signal-session-security-at-the-binary) gives a concrete example of a rejection sampler introducing an exceptional event in a session-security bound. In this reference, finite sampler fuel can return exhaustion before completing a polynomial. A future ML-KEM reduction must account for that observable outcome under its own input distribution and budget, including any influence an adversary has on the seed.

R-17-049 and R-17-049e/f govern a separate qualification record, not an extra claim made by the functional-reference milestone. The record identifies the selected FIPS edition, parameter set, executable reference and reduction theorem, with a correspondence for every algorithmic difference from the theorem's subject. ML-KEM's Fujisaki-Okamoto construction and ML-DSA's Fiat-Shamir-with-aborts construction have separate records. Each states its exact security game, adversary and oracle access, quantitative loss, computational assumptions, randomness requirements, and any ROM, QROM or ideal-permutation premise. An ML-DSA record spells out the selected MSIS/SelfTargetMSIS formulation and any reduction used to relate it to MLWE; a generic lattice-hardness label does not decide that choice.

The concrete parameter justification identifies its attack survey, estimator revision, cost units, time/memory tradeoff, success probability, lattice and block dimensions, finite-size extrapolations, and omissions. A core-SVP estimate supplies evidence about a modeled attack, not an all-attacks lower bound. No estimator premise is added to a theorem that does not consume the estimate. The [crypto source inventory](proof-reuse/crypto.md#cryptographic-premises-and-parameter-evidence) records why computational conjectures, idealized models, concrete hash properties and attack-cost estimates need separate treatment.

Before a release or parameter amendment, assess the November module-lattice quantum results and the December quantum Ring-LWE and exact-CVP evidence for ML-KEM-1024 and ML-DSA-87 under R-17-049e, including concrete applicability and finite costs. If the review calls for a replacement, use R-17-049b's signed generation migration. [Module-lattice evidence](../background/math-evidence.md#module-lattice-quantum) · [December lattice evidence](../background/math-evidence.md#rlwe-cvp-december)

The qualification also inventories the concrete SHA-3/SHAKE interfaces consumed by each game, with domains, lengths and query bounds; a functional Keccak equality proves no oracle-instantiation premise. It maps each assumption to its R-05-162a ledger class and R-17 residual, reading explicit theorem hypotheses and model definitions alongside the kernel-assumption report. Acceptance includes a case whose game is implemented without new global axioms yet still requires an ideal-oracle instantiation premise, so an empty report cannot erase the model boundary. Unproved correspondence, unassessed attacks and unauthored reductions remain open in the record.

The record is re-read before release and on algorithm or parameter amendment. Its stored-secret analysis applies R-17-049g's 20-year policy, records longer application requirements, and distinguishes migration of controlled copies from previously captured ciphertext. This review does not close the implementation, side-channel, entropy or protocol-composition obligations above.

**Research handoff for the unauthored reductions.** The [crypto research handoff](proof-reuse/crypto.md#research-handoff-for-unfinished-security-proofs) connects the survey's MLWE attack/refutation evidence, constant-rank search reduction, MSIS/SelfTargetMSIS reduction and reduced-round hash attacks to this record. Their precise games and parameters decide applicability. In particular, reproducing a refutation of one dihedral-coset attack supplies no MLWE hardness theorem, and a submission-era reduction supplies no FIPS correspondence without a proof of the differences. Use matching and mismatched ring, norm, oracle and hash-instance examples when reviewing that correspondence. The survey's [SLH-DSA multi-target entry](../background/open-math-conjectures.md#tight-multi-target-bounds-for-slh-dsa-hashing) bears on the SLH-DSA-SHAKE-256s record under R-17-049f, because NIST's tight figures for that parameter set rest on a multi-target second-preimage bound conjectured, not proven, in the QROM, whose best proven form grows with the number of targets, so that record states the bound on signatures issued under the key the immutable ROM verifier checks. These are research inputs to the existing qualification, not added assumptions or a completed security claim.
